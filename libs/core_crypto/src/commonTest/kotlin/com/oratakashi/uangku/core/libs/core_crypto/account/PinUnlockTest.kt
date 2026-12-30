package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

/** Runs at 1000 iterations for speed, except the known answer at the real count. */
class PinUnlockTest {

    private val iterations = 1000
    private val rsa = RsaOaepCryptor()
    private val cipher = AesGcmCipher()
    private val account = DefaultAccountCrypto(Pbkdf2HkdfKeyDerivationEngine(), rsa, cipher, minimumIterations = iterations)
    private val pinUnlock = PinUnlock(account, cipher, iterations)

    private val pin = "123456"
    private val secret = secretOf { it }
    private val otherSecret = secretOf { it + 1 }

    private fun secretOf(size: Int = 32, byte: (Int) -> Int) = EncodingUtils.encodeBase64(ByteArray(size) { byte(it).toByte() })

    private suspend fun register() = account.prepareRegistration("correcthorse", UangkuSecretKey.generate(), iterations)

    private fun vaultOf(m: RegistrationMaterial, publicKeyBase64: String = m.publicKeyBase64) = EncryptedVault(
        m.wrappedPrivateKeyBase64, publicKeyBase64, m.wrappedSignPrivateKeyBase64, m.signPublicKeyBase64,
    )

    @Test
    fun the_pin_recovers_the_whole_session() = runTest {
        val registered = register()

        val sealed = pinUnlock.seal(registered.session, pin, secret)
        val session = pinUnlock.open(sealed, pin, secret, vaultOf(registered))

        assertContentEquals(registered.session.unlockKey?.copyBytes(), session.unlockKey?.copyBytes())
        assertContentEquals(registered.session.privateKeyPem.copyBytes(), session.privateKeyPem.copyBytes())
        assertContentEquals(registered.session.signPrivateKeyDer.copyBytes(), session.signPrivateKeyDer.copyBytes())
        assertEquals(registered.publicKeyBase64, session.publicKeyBase64)
        assertEquals(registered.signPublicKeyBase64, session.signPublicKeyBase64)
    }

    @Test
    fun both_the_pin_and_the_server_secret_are_needed() = runTest {
        val registered = register()
        val sealed = pinUnlock.seal(registered.session, pin, secret)

        assertFailsWith<CryptoException.IntegrityCheckFailure> { pinUnlock.open(sealed, "123457", secret, vaultOf(registered)) }
        assertFailsWith<CryptoException.IntegrityCheckFailure> { pinUnlock.open(sealed, pin, otherSecret, vaultOf(registered)) }
    }

    @Test
    fun keys_re_wrapped_by_a_credential_change_no_longer_open() = runTest {
        val registered = register()
        val sealed = pinUnlock.seal(registered.session, pin, secret)
        val change = account.changeCredentials(registered.session, "newpass", UangkuSecretKey.generate(), iterations)
        val vault = EncryptedVault(
            change.wrappedPrivateKeyBase64, registered.publicKeyBase64,
            change.wrappedSignPrivateKeyBase64, registered.signPublicKeyBase64,
        )

        assertFailsWith<CryptoException.IntegrityCheckFailure> { pinUnlock.open(sealed, pin, secret, vault) }
    }

    /** The unlock response comes from the server too, so it gets the same check as a login. */
    @Test
    fun a_public_key_that_is_not_the_accounts_own_is_refused() = runTest {
        val registered = register()
        val sealed = pinUnlock.seal(registered.session, pin, secret)
        val attackerKey = rsa.generateKeyPair().publicKeyBase64

        assertFailsWith<CryptoException.KeyMismatch> {
            pinUnlock.open(sealed, pin, secret, vaultOf(registered, publicKeyBase64 = attackerKey))
        }
    }

    @Test
    fun a_malformed_pin_or_secret_is_refused() = runTest {
        for (malformed in listOf("", "12345", "1234567", "12345a", "123456\n", "١٢٣٤٥٦")) {
            assertFailsWith<IllegalArgumentException> { pinUnlock.deriveKey(malformed, secret) }
        }
        for (size in listOf(0, 31, 33)) {
            assertFailsWith<IllegalArgumentException> { pinUnlock.deriveKey(pin, secretOf(size) { it }) }
        }
    }

    /**
     * Computed with Python's hashlib/hmac, not this library. A change here means every enrolled
     * device loses its PIN unlock.
     */
    @Test
    fun a_destroyed_session_cannot_be_sealed() = runTest {
        val session = register().session
        session.destroy()

        assertFailsWith<IllegalStateException> { pinUnlock.seal(session, "123456", secretOf { it }) }
    }

    @Test
    fun the_key_matches_the_known_answer_at_the_real_iteration_count() = runTest {
        val key = PinUnlock(account, cipher).deriveKey(pin, secret)

        assertEquals(
            "9158fc91f191f87c8d3af9337df331a7065dc252ad6ca2081a77ab9769b2a7d9",
            key.copyBytes().joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') },
        )
        assertNotEquals(key.copyBytes().toList(), pinUnlock.deriveKey(pin, secret).copyBytes().toList())
    }
}
