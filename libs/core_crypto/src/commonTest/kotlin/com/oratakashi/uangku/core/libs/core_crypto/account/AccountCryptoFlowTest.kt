package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeContext
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfParameters
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

/**
 * End-to-end account lifecycle against an in-memory stand-in for the server. Runs at 1000
 * iterations for speed — byte-identity with the real 600k contract is the separate vector gate.
 */
class AccountCryptoFlowTest {

    private val iterations = 1000
    private val rsa = RsaOaepCryptor()
    private val cipher = AesGcmCipher()
    private val signer = EcdsaSigner()
    private val account = DefaultAccountCrypto(Pbkdf2HkdfKeyDerivationEngine(), rsa, cipher, minimumIterations = iterations)
    private val hybrid = HybridEnvelopeCryptor(rsa, cipher, signer)

    private val userId = "3f1e2d3c-4b5a-4697-8877-665544332211"
    private val walletId = "5d2c1f0e-3b4a-4f6e-8d7c-9a0b1c2d3e4f"
    private val amount = EnvelopeContext("wallets", walletId, "amount", walletId, 1)

    /** Minimal stand-in for what the server persists per account. */
    private class ServerRecord(
        var saltBase64: String,
        var iterations: Int,
        var authKey: String,
        var publicKeyBase64: String,
        var wrappedPrivateKeyBase64: String,
        var signPublicKeyBase64: String,
        var wrappedSignPrivateKeyBase64: String,
    ) {
        fun vault() = EncryptedVault(wrappedPrivateKeyBase64, publicKeyBase64, wrappedSignPrivateKeyBase64, signPublicKeyBase64)
    }

    private fun store(m: RegistrationMaterial) = ServerRecord(
        m.saltBase64, m.iterations, m.authKey, m.publicKeyBase64, m.wrappedPrivateKeyBase64,
        m.signPublicKeyBase64, m.wrappedSignPrivateKeyBase64,
    )

    private suspend fun sealOwn(session: UnlockedSession, text: String) =
        hybrid.seal(session.publicKeyBase64, amount, session.signer(userId), text.encodeToByteArray())

    @Test
    fun register_then_login_recovers_the_same_private_keys() = runTest {
        val pw = "correcthorse"
        val sk = UangkuSecretKey.generate()
        val reg = account.prepareRegistration(pw, sk, iterations)
        val server = store(reg)

        val prep = account.prepareLogin(pw, sk, SaltChallenge(server.saltBase64, server.iterations))
        assertEquals(server.authKey, prep.authKey, "authKey proof must match what the server stored")

        val session = account.completeLogin(prep, server.vault())
        assertContentEquals(
            reg.session.privateKeyPem.copyBytes(),
            session.privateKeyPem.copyBytes(),
            "login must recover the exact private key from registration",
        )
        assertContentEquals(reg.session.signPrivateKeyDer.copyBytes(), session.signPrivateKeyDer.copyBytes())
        assertEquals(reg.signPublicKeyBase64, session.signPublicKeyBase64)
    }

    @Test
    fun wrong_password_fails_to_unlock() = runTest {
        val sk = UangkuSecretKey.generate()
        val reg = account.prepareRegistration("rightpass", sk, iterations)
        val server = store(reg)

        val badPrep = account.prepareLogin("wrongpass", sk, SaltChallenge(server.saltBase64, server.iterations))
        assertNotEquals(server.authKey, badPrep.authKey, "wrong password must not produce the stored authKey")
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            account.completeLogin(badPrep, server.vault())
        }
    }

    @Test
    fun change_credentials_preserves_the_keypairs_and_data() = runTest {
        val sk = UangkuSecretKey.generate()
        val reg = account.prepareRegistration("oldpass", sk, iterations)
        val server = store(reg)

        // Encrypt some financial data to the account's public key, signed by the account.
        val envelope = sealOwn(reg.session, "150000")

        val newSk = UangkuSecretKey.generate()
        val change = account.changeCredentials(reg.session, "newpass", newSk, iterations)
        server.saltBase64 = change.saltBase64
        server.authKey = change.authKey
        server.wrappedPrivateKeyBase64 = change.wrappedPrivateKeyBase64
        server.wrappedSignPrivateKeyBase64 = change.wrappedSignPrivateKeyBase64
        // Both public keys unchanged by design.

        // Log in with the NEW credentials and confirm old data still opens and verifies.
        val prep = account.prepareLogin("newpass", newSk, SaltChallenge(server.saltBase64, server.iterations))
        assertEquals(server.authKey, prep.authKey)
        val session = account.completeLogin(prep, server.vault())
        assertEquals(
            "150000",
            hybrid.open(session.privateKeyPem, envelope, amount, session.signPublicKeyBase64).decodeToString(),
        )
        // And it can still sign: a fresh envelope verifies under the unchanged sign_public_key.
        val fresh = sealOwn(session, "175000")
        assertEquals("175000", hybrid.open(session.privateKeyPem, fresh, amount, reg.signPublicKeyBase64).decodeToString())
    }

    /**
     * A server that swaps `public_key` in the login response would receive everything the client
     * seals "to itself" afterwards. Login must refuse a key that is not the account's own.
     */
    @Test
    fun login_rejects_a_public_key_that_is_not_the_accounts_own() = runTest {
        val sk = UangkuSecretKey.generate()
        val server = store(account.prepareRegistration("pw", sk, iterations))
        val attackerKey = rsa.generateKeyPair().publicKeyBase64

        val prep = account.prepareLogin("pw", sk, SaltChallenge(server.saltBase64, server.iterations))
        for (swapped in listOf(attackerKey, "bm90LWEta2V5")) {
            server.publicKeyBase64 = swapped
            assertFailsWith<CryptoException.KeyMismatch> { account.completeLogin(prep, server.vault()) }
        }
    }

    /**
     * The same for `sign_public_key`: a swapped one would let the server have others accept its
     * signatures as this user's (and make the user's own signatures look invalid).
     */
    @Test
    fun login_rejects_a_sign_public_key_that_is_not_the_accounts_own() = runTest {
        val sk = UangkuSecretKey.generate()
        val server = store(account.prepareRegistration("pw", sk, iterations))
        val prep = account.prepareLogin("pw", sk, SaltChallenge(server.saltBase64, server.iterations))
        for (swapped in listOf(signer.generateKeyPair().publicKeyBase64, server.publicKeyBase64, "AAAA")) {
            server.signPublicKeyBase64 = swapped
            assertFailsWith<CryptoException.KeyMismatch> { account.completeLogin(prep, server.vault()) }
        }
    }

    /** The signing key is wrapped under its own HKDF key: the RSA wrap cannot stand in for it. */
    @Test
    fun the_two_wrapped_keys_are_not_interchangeable() = runTest {
        val sk = UangkuSecretKey.generate()
        val server = store(account.prepareRegistration("pw", sk, iterations))
        val prep = account.prepareLogin("pw", sk, SaltChallenge(server.saltBase64, server.iterations))
        server.wrappedSignPrivateKeyBase64 = server.wrappedPrivateKeyBase64
        assertFailsWith<CryptoException.IntegrityCheckFailure> { account.completeLogin(prep, server.vault()) }
    }

    @Test
    fun the_session_carries_the_verified_public_keys() = runTest {
        val sk = UangkuSecretKey.generate()
        val reg = account.prepareRegistration("pw", sk, iterations)
        assertEquals(reg.publicKeyBase64, reg.session.publicKeyBase64)
        assertEquals(reg.signPublicKeyBase64, reg.session.signPublicKeyBase64)

        val prep = account.prepareLogin("pw", sk, SaltChallenge(reg.saltBase64, reg.iterations))
        val session = account.completeLogin(prep, store(reg).vault())
        assertEquals(reg.publicKeyBase64, session.publicKeyBase64)

        val change = account.changeCredentials(session, "pw2", UangkuSecretKey.generate(), iterations)
        assertEquals(reg.publicKeyBase64, change.session.publicKeyBase64, "a credential change keeps the keypair")
        assertEquals(reg.signPublicKeyBase64, change.session.signPublicKeyBase64)
    }

    /** A server handing out a low iteration count would make a stolen authKey cheap to brute-force. */
    @Test
    fun iteration_counts_below_the_minimum_are_refused() = runTest {
        val strict = DefaultAccountCrypto(Pbkdf2HkdfKeyDerivationEngine(), rsa, cipher)
        val sk = UangkuSecretKey.generate()
        val salt = "AAAAAAAAAAAAAAAAAAAAAA=="

        val error = assertFailsWith<CryptoException.WeakKdfParameters> {
            strict.prepareLogin("pw", sk, SaltChallenge(salt, 100_000))
        }
        assertEquals(100_000, error.iterations)
        assertEquals(KdfParameters.MIN_ITERATIONS, error.minimum)

        assertFailsWith<CryptoException.WeakKdfParameters> { strict.prepareRegistration("pw", sk, 1000) }
        assertFailsWith<CryptoException.WeakKdfParameters> { strict.resetCredentials("pw", sk, 1000) }
        assertFailsWith<CryptoException.WeakKdfParameters> {
            account.prepareLogin("pw", sk, SaltChallenge(salt, iterations - 1))
        }
    }

    @Test
    fun reset_credentials_makes_old_data_unreadable_and_rotates_the_signing_key() = runTest {
        val sk = UangkuSecretKey.generate()
        val reg = account.prepareRegistration("oldpass", sk, iterations)

        val oldEnvelope = sealOwn(reg.session, "150000")

        val reset = account.resetCredentials("brandnew", UangkuSecretKey.generate(), iterations)
        assertNotEquals(reg.publicKeyBase64, reset.publicKeyBase64, "reset must generate a fresh keypair")
        assertNotEquals(reg.signPublicKeyBase64, reset.signPublicKeyBase64, "and a fresh signing keypair")

        // The new keys can neither verify nor decrypt what was sealed under the old ones.
        assertFailsWith<CryptoException> {
            hybrid.open(reset.session.privateKeyPem, oldEnvelope, amount, reset.signPublicKeyBase64)
        }
        assertFailsWith<CryptoException> {
            hybrid.open(reset.session.privateKeyPem, oldEnvelope, amount, reg.signPublicKeyBase64)
        }
    }
}
