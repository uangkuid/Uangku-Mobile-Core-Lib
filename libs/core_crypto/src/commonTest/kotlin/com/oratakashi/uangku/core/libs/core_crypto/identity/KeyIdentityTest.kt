package com.oratakashi.uangku.core.libs.core_crypto.identity

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.exception.SecureStorageException
import com.oratakashi.uangku.core.libs.core_crypto.storage.InMemorySecureStorage
import com.oratakashi.uangku.core.libs.core_crypto.storage.SecureStorage
import com.oratakashi.uangku.core.libs.core_crypto.storage.SecureStorageKey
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
        // Changed with the contract: the signing key is now parsed, so it has to be a real P-256 SPKI.
        val signKey = EncodingUtils.decodeBase64(KdfVectors.setFSignPublicKeyB64)
        assertNotEquals(KeyFingerprint.of(key), KeyFingerprint.of(key, signKey))
    }

    @Test
    fun a_malformed_signing_key_is_rejected() = runTest {
        val key = rsa.generateKeyPair().publicKeyBase64
        assertFailsWith<CryptoException.DecryptionFailure> { KeyFingerprint.of(key, ByteArray(32) { 1 }) }
    }

    /**
     * Pins the digest layout with literal values computed independently in PHP (SHA-512 over the
     * documented input), so every client computes the same value.
     */
    @Test
    fun the_fingerprint_of_a_fixed_key_is_stable() = runTest {
        val fingerprint = KeyFingerprint.of(KdfVectors.setDPublicKeyB64)
        assertEquals(64, fingerprint.bytes.size)
        assertEquals(
            "uangku-fp-v1:eO+G96tfq6D7gO8NyLZ74vAMzn02i/bRBrD42Y4+GUNzMEeCfR2BJmO1g9xnzFMtMTqx3FfLWNvUwYKQIo5/BA==",
            fingerprint.qrPayload,
        )
        assertEquals("75371 47200 41467 80029 42374 51390 04871 34086 80039 99034 52600 89488", fingerprint.safetyNumber)
        assertEquals(fingerprint, KeyFingerprint.fromQrPayload(fingerprint.qrPayload))
        assertEquals(fingerprint, KeyFingerprint.fromBytes(fingerprint.bytes))

        val withSign = KeyFingerprint.of(
            KdfVectors.setDPublicKeyB64,
            EncodingUtils.decodeBase64(KdfVectors.setFSignPublicKeyB64),
        )
        assertEquals(
            "uangku-fp-v1:yvxXZRBQfI+mOO51H9Mtt9Qrwvn+FmSqhqmzUJWyqnR75/3zMCXTMvN/emKB2wfLHXkS+dX5u+uQtB3MOvPn1w==",
            withSign.qrPayload,
        )
        assertEquals("79728 72664 36397 52921 89190 75890 17693 38194 79969 89689 61211 37772", withSign.safetyNumber)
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
    fun a_verification_never_replaces_a_different_pinned_key() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val pinned = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)
        val other = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)

        assertEquals(KeyTrust.Unverified, pins.check("u", pinned))
        assertEquals("changed", assertFailsWith<CryptoException.UntrustedKey> { pins.markVerified("u", other) }.reason)
        assertEquals(KeyTrust.Unverified, pins.check("u", pinned))
        assertEquals(KeyTrust.Changed, pins.check("u", other))

        // Acknowledging the change first makes the new key verifiable.
        pins.acceptChange("u", other)
        pins.markVerified("u", other)
        assertEquals(KeyTrust.Verified, pins.check("u", other))
    }

    @Test
    fun accepting_the_already_pinned_key_keeps_it_verified() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val key = KeyFingerprint.of(rsa.generateKeyPair().publicKeyBase64)

        pins.markVerified("u", key)
        pins.acceptChange("u", key)
        assertEquals(KeyTrust.Verified, pins.check("u", key))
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

    // ---- Retained signing keys (re-seal after a password reset, docs/encryption.md §7.3)

    private val signer = com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner()

    private class Keys(val enc: String, val sign: String)

    private suspend fun keys() = Keys(rsa.generateKeyPair().publicKeyBase64, signer.generateKeyPair().publicKeyBase64)

    private suspend fun fingerprintOf(keys: Keys) = KeyFingerprint.of(keys.enc, EncodingUtils.decodeBase64(keys.sign))

    @Test
    fun a_pinned_signing_key_is_retained_across_an_accepted_reset() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val beforeReset = keys()
        val afterReset = keys()

        assertTrue(pins.retainSignKey("u", beforeReset.enc, beforeReset.sign))
        assertTrue(pins.retainSignKey("u", beforeReset.enc, beforeReset.sign))
        pins.markVerified("u", fingerprintOf(beforeReset))
        assertEquals(listOf(beforeReset.sign), pins.retainedSignKeys("u"))

        // The reset key is Changed until acknowledged, and is not retained before that.
        assertEquals(false, pins.retainSignKey("u", afterReset.enc, afterReset.sign))
        assertEquals(listOf(beforeReset.sign), pins.retainedSignKeys("u", includeUnverified = true))

        pins.acceptChange("u", fingerprintOf(afterReset))
        assertTrue(pins.retainSignKey("u", afterReset.enc, afterReset.sign))
        pins.markVerified("u", fingerprintOf(afterReset))
        assertEquals(listOf(beforeReset.sign, afterReset.sign), pins.retainedSignKeys("u"))
    }

    @Test
    fun a_swapped_key_is_never_retained() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val real = keys()
        val swapped = keys()

        pins.markVerified("u", fingerprintOf(real))
        assertEquals(false, pins.retainSignKey("u", swapped.enc, swapped.sign))
        // A signing key paired with the pinned encryption key is a different fingerprint, too.
        assertEquals(false, pins.retainSignKey("u", real.enc, swapped.sign))
        assertEquals(emptyList(), pins.retainedSignKeys("u"))
    }

    @Test
    fun own_keys_are_pinned_verified_and_the_previous_signing_key_kept() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val beforeReset = keys()
        val afterReset = keys()

        pins.pinOwnKeys("me", beforeReset.enc, beforeReset.sign)
        assertEquals(KeyTrust.Verified, pins.check("me", fingerprintOf(beforeReset)))

        // Logging in after a reset on this device replaces the pin and keeps the old signing key.
        pins.pinOwnKeys("me", afterReset.enc, afterReset.sign)
        assertEquals(KeyTrust.Verified, pins.check("me", fingerprintOf(afterReset)))
        assertEquals(listOf(beforeReset.sign, afterReset.sign), pins.retainedSignKeys("me"))
    }

    /** Re-sealing vouches for what the old key signed, so a first-use key is not enough. */
    @Test
    fun a_first_use_key_is_retained_but_offered_for_resealing_only_once_verified() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val k = keys()

        assertTrue(pins.retainSignKey("u", k.enc, k.sign))
        assertEquals(emptyList(), pins.retainedSignKeys("u"))
        assertEquals(listOf(k.sign), pins.retainedSignKeys("u", includeUnverified = true))

        pins.markVerified("u", fingerprintOf(k))
        assertEquals(listOf(k.sign), pins.retainedSignKeys("u"))
        // Retaining again never lowers the trust.
        assertTrue(pins.retainSignKey("u", k.enc, k.sign))
        assertEquals(listOf(k.sign), pins.retainedSignKeys("u"))
    }

    /** Resets are rare and a dropped key may be the last verifier of a record: nothing is evicted. */
    @Test
    fun verifying_a_replacement_key_does_not_promote_older_unverified_keys() = runTest {
        val storage = InMemorySecureStorage()
        val pins = KeyPinStore(storage)
        val encryptionKey = KdfVectors.setDPublicKeyB64
        val previous = Keys(encryptionKey, signer.generateKeyPair().publicKeyBase64)
        val replacement = Keys(encryptionKey, signer.generateKeyPair().publicKeyBase64)

        assertTrue(pins.retainSignKey("u", previous.enc, previous.sign))
        val replacementFingerprint = fingerprintOf(replacement)
        pins.acceptChange("u", replacementFingerprint)
        assertTrue(pins.retainSignKey("u", replacement.enc, replacement.sign))
        pins.markVerified("u", replacementFingerprint)

        val reloaded = KeyPinStore(storage)
        assertEquals(KeyTrust.Verified, reloaded.check("u", replacementFingerprint))
        assertEquals(listOf(replacement.sign), reloaded.retainedSignKeys("u"))
        assertEquals(listOf(previous.sign, replacement.sign), reloaded.retainedSignKeys("u", includeUnverified = true))
    }

    @Test
    // Contract change: an interrupted forget() used to leave the Verified pin in place. Now it withholds
    // trust at once, and the next call finishes the removal, so neither half survives on its own.
    fun an_interrupted_forget_withholds_trust_and_is_finished_by_the_next_call() = runTest {
        val storage = InMemorySecureStorage()
        val pins = KeyPinStore(storage)
        val key = Keys(KdfVectors.setDPublicKeyB64, signer.generateKeyPair().publicKeyBase64)
        val fingerprint = fingerprintOf(key)
        pins.pinOwnKeys("u", key.enc, key.sign)
        val failingStorage = object : SecureStorage by storage {
            override suspend fun remove(key: String) {
                if (key == SecureStorageKey.SIGN_KEY_ARCHIVE_PREFIX + "u") {
                    throw SecureStorageException.DeleteFailure()
                }
                storage.remove(key)
            }
        }

        assertFailsWith<SecureStorageException.DeleteFailure> { KeyPinStore(failingStorage).forget("u") }

        assertEquals(
            "unverified",
            assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("u", fingerprint) }.reason,
        )
        assertEquals(emptyList(), pins.retainedSignKeys("u", includeUnverified = true))
        assertEquals(null, storage.get(SecureStorageKey.SIGN_KEY_ARCHIVE_PREFIX + "u"))
    }

    @Test
    fun an_interrupted_forget_never_brings_old_keys_back_under_a_new_pin() = runTest {
        val storage = InMemorySecureStorage()
        val pins = KeyPinStore(storage)
        val old = keys()
        pins.pinOwnKeys("u", old.enc, old.sign)
        val failingStorage = object : SecureStorage by storage {
            override suspend fun remove(key: String) {
                if (key == SecureStorageKey.SIGN_KEY_ARCHIVE_PREFIX + "u") throw SecureStorageException.DeleteFailure()
                storage.remove(key)
            }
        }
        assertFailsWith<SecureStorageException.DeleteFailure> { KeyPinStore(failingStorage).forget("u") }

        val fresh = keys()
        assertTrue(pins.retainSignKey("u", fresh.enc, fresh.sign))
        assertEquals(listOf(fresh.sign), pins.retainedSignKeys("u", includeUnverified = true))
    }

    @Test
    fun a_verified_pin_is_never_stored_without_its_retained_key() = runTest {
        val storage = InMemorySecureStorage()
        val pins = KeyPinStore(storage)
        val failingPinWrite = object : SecureStorage by storage {
            override suspend fun put(key: String, value: String) {
                if (key == SecureStorageKey.KEY_PIN_PREFIX + "u") throw SecureStorageException.WriteFailure()
                storage.put(key, value)
            }
        }
        val own = keys()
        assertFailsWith<SecureStorageException.WriteFailure> { KeyPinStore(failingPinWrite).pinOwnKeys("u", own.enc, own.sign) }
        assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("u", fingerprintOf(own)) }

        val peer = keys()
        val peerFingerprint = fingerprintOf(peer)
        assertTrue(pins.retainSignKey("p", peer.enc, peer.sign))
        assertFailsWith<SecureStorageException.WriteFailure> {
            KeyPinStore(object : SecureStorage by storage {
                override suspend fun put(key: String, value: String) {
                    if (key == SecureStorageKey.KEY_PIN_PREFIX + "p") throw SecureStorageException.WriteFailure()
                    storage.put(key, value)
                }
            }).markVerified("p", peerFingerprint)
        }
        assertEquals("unverified", assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("p", peerFingerprint) }.reason)
        pins.markVerified("p", peerFingerprint)
        assertEquals(listOf(peer.sign), pins.retainedSignKeys("p"))
    }

    @Test
    fun a_failed_archive_write_leaves_the_key_unverified_everywhere() = runTest {
        val storage = InMemorySecureStorage()
        val pins = KeyPinStore(storage)
        fun failingArchive(userId: String) = KeyPinStore(object : SecureStorage by storage {
            override suspend fun put(key: String, value: String) {
                if (key == SecureStorageKey.SIGN_KEY_ARCHIVE_PREFIX + userId) throw SecureStorageException.WriteFailure()
                storage.put(key, value)
            }
        })

        val own = keys()
        assertFailsWith<SecureStorageException.WriteFailure> { failingArchive("u").pinOwnKeys("u", own.enc, own.sign) }
        assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("u", fingerprintOf(own)) }
        assertEquals(emptyList(), pins.retainedSignKeys("u"))

        val peer = keys()
        val peerFingerprint = fingerprintOf(peer)
        assertTrue(pins.retainSignKey("p", peer.enc, peer.sign))
        assertFailsWith<SecureStorageException.WriteFailure> { failingArchive("p").markVerified("p", peerFingerprint) }
        assertEquals("unverified", assertFailsWith<CryptoException.UntrustedKey> { pins.requireVerified("p", peerFingerprint) }.reason)
        assertEquals(emptyList(), pins.retainedSignKeys("p"))

        pins.markVerified("p", peerFingerprint)
        pins.requireVerified("p", peerFingerprint)
        assertEquals(listOf(peer.sign), pins.retainedSignKeys("p"))
    }

    @Test
    fun retained_keys_are_never_evicted() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        // One more than the cap an earlier draft had (8).
        val all = (1..9).map { keys() }

        for (k in all) pins.pinOwnKeys("me", k.enc, k.sign)

        assertEquals(all.map { it.sign }, pins.retainedSignKeys("me"))
    }

    @Test
    fun forgetting_a_user_drops_their_retained_keys() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        val k = keys()
        pins.retainSignKey("u", k.enc, k.sign)

        pins.forget("u")
        assertEquals(emptyList(), pins.retainedSignKeys("u", includeUnverified = true))
    }

    @Test
    fun a_signing_key_that_is_not_base64_is_rejected() = runTest {
        val pins = KeyPinStore(InMemorySecureStorage())
        assertFailsWith<CryptoException.DecryptionFailure> { pins.retainSignKey("u", keys().enc, "") }
        assertFailsWith<CryptoException.DecryptionFailure> { pins.pinOwnKeys("u", keys().enc, "%%%") }
    }
}
