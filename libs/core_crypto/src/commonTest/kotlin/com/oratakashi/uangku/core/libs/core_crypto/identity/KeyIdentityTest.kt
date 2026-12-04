package com.oratakashi.uangku.core.libs.core_crypto.identity

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.storage.InMemorySecureStorage
import com.oratakashi.uangku.core.libs.core_crypto.support.KdfVectors
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Fingerprints and key pinning: the client-side defence against a server that swaps another
 * user's public key (e.g. the member key the family owner is about to wrap the family key to).
 */
class KeyIdentityTest {

    private val rsa = RsaOaepCryptor()

    @Test
    fun the_fingerprint_is_deterministic_and_ignores_pem_formatting() = runTest {
        val key = rsa.generateKeyPair().publicKeyBase64
        val a = KeyFingerprint.of(key)
        val b = KeyFingerprint.of(key)
        assertEquals(a, b)
        assertEquals(a.safetyNumber, b.safetyNumber)

        // CRLF line endings and a trailing newline: same key, same fingerprint (DER-normalised).
        val pem = EncodingUtils.decodeBase64(key).decodeToString()
        val reformatted = EncodingUtils.encodeBase64((pem.trimEnd().replace("\n", "\r\n") + "\r\n").encodeToByteArray())
        assertEquals(a, KeyFingerprint.of(reformatted))
    }

    @Test
    fun different_keys_give_different_fingerprints() = runTest {
        val a = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)
        val b = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)
        assertNotEquals(a, b)
        assertNotEquals(a.safetyNumber, b.safetyNumber)
    }

    @Test
    fun the_signing_key_is_part_of_the_fingerprint() = runTest {
        val key = rsa.generateKeyPair().publicKeyBase64
        assertNotEquals(KeyFingerprint.of(key), KeyFingerprint.of(key, ByteArray(32) { 1 }))
    }

    /** Pins the digest layout, so every client (and a future server helper) computes the same value. */
    @Test
    fun the_fingerprint_of_a_fixed_key_is_stable() = runTest {
        val fingerprint = KeyFingerprint.of(KdfVectors.setDPublicKeyB64)
        assertEquals(64, fingerprint.bytes.size)
        assertTrue(Regex("""^(\d{5} ){11}\d{5}$""").matches(fingerprint.safetyNumber), fingerprint.safetyNumber)
        assertEquals(fingerprint, KeyFingerprint.fromQrPayload(fingerprint.qrPayload))
        assertEquals(fingerprint, KeyFingerprint.fromBytes(fingerprint.bytes))
    }

    @Test
    fun a_foreign_qr_payload_is_not_a_fingerprint() {
        assertNull(KeyFingerprint.fromQrPayload("https://example.com"))
        assertNull(KeyFingerprint.fromQrPayload("uangku-fp-v1:AAAA"))
    }

    @Test
    fun an_unparseable_key_is_rejected() = runTest {
        assertFailsWith<CryptoException.DecryptionFailure> { KeyFingerprint.of("bm90LWEta2V5") }
    }

    @Test
    fun pins_follow_trust_on_first_use() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val original = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)
        val swapped = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)

        assertEquals(KeyTrust.Unverified, pins.check("user-1", original))
        assertEquals(KeyTrust.Unverified, pins.check("user-1", original))

        // A different key for the same user never silently replaces the pin.
        assertEquals(KeyTrust.Changed, pins.check("user-1", swapped))
        assertEquals(KeyTrust.Unverified, pins.check("user-1", original))

        pins.markVerified("user-1", original)
        assertEquals(KeyTrust.Verified, pins.check("user-1", original))
        assertEquals(KeyTrust.Changed, pins.check("user-1", swapped))
    }

    @Test
    fun only_a_verified_key_may_be_trusted_with_the_family_key() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val original = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)
        val swapped = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)

        assertEquals("unverified", assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("u", original) }.reason)

        pins.markVerified("u", original)
        pins.requireVerified("u", original)

        assertEquals("changed", assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("u", swapped) }.reason)

        // After a legitimate reset the user acknowledges the change, then has to verify again.
        pins.acceptChange("u", swapped)
        assertEquals("unverified", assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("u", swapped) }.reason)
        pins.markVerified("u", swapped)
        pins.requireVerified("u", swapped)
    }

    @Test
    fun pins_are_per_user_and_can_be_forgotten() = runTest {
        val storage = InMemorySecureStorage()
        val pins = KeyPinStore(storage)
        val key = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)
        val other = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)

        pins.markVerified("a", key)
        assertEquals(KeyTrust.Unverified, pins.check("b", other))

        pins.forget("a")
        assertEquals(KeyTrust.Unverified, pins.check("a", other))

        // A corrupt entry is treated as absent, not as verified.
        storage.put("KEY_PIN.c", "Verified:not-base64!")
        assertEquals(KeyTrust.Unverified, pins.check("c", key))
    }
}
