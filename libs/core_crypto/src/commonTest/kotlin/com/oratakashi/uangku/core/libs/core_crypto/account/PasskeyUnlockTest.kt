package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cache.LocalCacheKeyring
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import com.oratakashi.uangku.core.libs.core_crypto.support.KdfVectors
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Runs at 1000 iterations for speed; Set G comes from the backend. */
class PasskeyUnlockTest {

    private val iterations = 1000
    private val rsa = RsaOaepCryptor()
    private val cipher = AesGcmCipher()
    private val account = DefaultAccountCrypto(Pbkdf2HkdfKeyDerivationEngine(), rsa, cipher, minimumIterations = iterations)
    private val passkeyUnlock = PasskeyUnlock(rsa, cipher)

    /** A new array each time: every call consumes the one it is given. */
    private fun prf(offset: Int = 1, size: Int = 32) = ByteArray(size) { (it + offset).toByte() }

    private suspend fun register() = account.prepareRegistration("correcthorse", UangkuSecretKey.generate(), iterations)

    private fun vaultOf(wraps: PasskeyWraps, publicKeyBase64: String, signPublicKeyBase64: String) = EncryptedVault(
        wraps.wrappedPrivateKeyBase64, publicKeyBase64, wraps.wrappedSignPrivateKeyBase64, signPublicKeyBase64,
    )

    private fun vaultOf(wraps: PasskeyWraps, owner: UnlockedSession) =
        vaultOf(wraps, owner.publicKeyBase64, owner.signPublicKeyBase64)

    @Test
    fun set_g_derives_the_same_keys_as_the_backend() = runTest {
        assertEquals(KdfVectors.setGPrfInputHex, EncodingUtils.encodeHex(PasskeyUnlock.prfInput()))
        assertEquals(KdfVectors.setGWrapInfo, KdfConstants.INFO_PASSKEY_WRAP)
        assertEquals(KdfVectors.setGSignWrapInfo, KdfConstants.INFO_PASSKEY_SIGN_WRAP)

        val prfOutput = SecretBytes.wrap(EncodingUtils.decodeHex(KdfVectors.setGPrfOutputHex))
        val wrapKey = WrapKeys.derive(prfOutput, KdfConstants.INFO_PASSKEY_WRAP)
        val signWrapKey = WrapKeys.derive(prfOutput, KdfConstants.INFO_PASSKEY_SIGN_WRAP)

        assertEquals(KdfVectors.setGWrapKeyHex, EncodingUtils.encodeHex(wrapKey.copyBytes()))
        assertEquals(KdfVectors.setGSignWrapKeyHex, EncodingUtils.encodeHex(signWrapKey.copyBytes()))
    }

    @Test
    fun set_g_wraps_made_by_the_backend_open() = runTest {
        val vault = EncryptedVault(
            KdfVectors.setGPasskeyWrappedPrivateKey, KdfVectors.setGPublicKeyB64,
            KdfVectors.setGPasskeyWrappedSignPrivateKey, KdfVectors.setGSignPublicKeyB64,
        )

        val session = passkeyUnlock.open(EncodingUtils.decodeHex(KdfVectors.setGPrfOutputHex), vault)

        assertContentEquals(EncodingUtils.decodeBase64(KdfVectors.setGPrivateKeyPemB64), session.privateKeyPem.copyBytes())
        assertContentEquals(EncodingUtils.decodeBase64(KdfVectors.setGSignPrivateKeyPkcs8B64), session.signPrivateKeyDer.copyBytes())
    }

    @Test
    fun a_passkey_recovers_both_private_keys_but_no_unlock_key() = runTest {
        val registered = register().session

        val session = passkeyUnlock.open(prf(), vaultOf(passkeyUnlock.seal(registered, prf()), registered))

        assertContentEquals(registered.privateKeyPem.copyBytes(), session.privateKeyPem.copyBytes())
        assertContentEquals(registered.signPrivateKeyDer.copyBytes(), session.signPrivateKeyDer.copyBytes())
        assertEquals(registered.publicKeyBase64, session.publicKeyBase64)
        assertEquals(registered.signPublicKeyBase64, session.signPublicKeyBase64)
        assertNull(session.unlockKey)
    }

    @Test
    fun another_passkeys_output_does_not_open_the_wraps() = runTest {
        val registered = register().session
        val wraps = passkeyUnlock.seal(registered, prf())

        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            passkeyUnlock.open(prf(offset = 2), vaultOf(wraps, registered))
        }
    }

    @Test
    fun public_keys_that_are_not_the_accounts_own_are_refused() = runTest {
        val registered = register().session
        val other = register().session
        val wraps = passkeyUnlock.seal(registered, prf())

        assertFailsWith<CryptoException.KeyMismatch> {
            passkeyUnlock.open(prf(), vaultOf(wraps, other.publicKeyBase64, registered.signPublicKeyBase64))
        }
        assertFailsWith<CryptoException.KeyMismatch> {
            passkeyUnlock.open(prf(), vaultOf(wraps, registered.publicKeyBase64, other.signPublicKeyBase64))
        }
    }

    @Test
    fun the_wraps_outlive_a_credential_change_but_not_a_reset() = runTest {
        val registered = register().session
        val wraps = passkeyUnlock.seal(registered, prf())

        val changed = account.changeCredentials(registered, "newpass", UangkuSecretKey.generate(), iterations).session
        val session = passkeyUnlock.open(prf(), vaultOf(wraps, changed))
        assertContentEquals(changed.privateKeyPem.copyBytes(), session.privateKeyPem.copyBytes())

        val reset = account.resetCredentials("newpass", UangkuSecretKey.generate(), iterations).session
        assertFailsWith<CryptoException.KeyMismatch> { passkeyUnlock.open(prf(), vaultOf(wraps, reset)) }
    }

    /** What a user who signed in with a passkey can still do, and the one thing they cannot. */
    @Test
    fun a_passkey_session_changes_credentials_and_adds_a_passkey_but_seals_no_pin() = runTest {
        val registered = register().session
        val session = passkeyUnlock.open(prf(), vaultOf(passkeyUnlock.seal(registered, prf()), registered))

        val secondPasskey = passkeyUnlock.seal(session, prf(offset = 9))
        passkeyUnlock.open(prf(offset = 9), vaultOf(secondPasskey, registered))

        val pinUnlock = PinUnlock(account, cipher, iterations)
        val serverSecret = EncodingUtils.encodeBase64(prf())
        assertFailsWith<IllegalArgumentException> { pinUnlock.seal(session, "123456", serverSecret) }

        val secretKey = UangkuSecretKey.generate()
        val change = account.changeCredentials(session, "newpass", secretKey, iterations)
        val login = account.prepareLogin("newpass", secretKey, SaltChallenge(change.saltBase64, iterations))
        assertEquals(change.authKey, login.authKey)
        val afterChange = account.completeLogin(
            login,
            EncryptedVault(
                change.wrappedPrivateKeyBase64, registered.publicKeyBase64,
                change.wrappedSignPrivateKeyBase64, registered.signPublicKeyBase64,
            ),
        )
        pinUnlock.seal(afterChange, "123456", serverSecret)
    }

    @Test
    fun a_local_cache_opens_in_password_and_passkey_sessions_alike() = runTest {
        val password = register().session
        val passkey = passkeyUnlock.open(prf(), vaultOf(passkeyUnlock.seal(password, prf()), password))
        val keyring = LocalCacheKeyring(cipher)

        val fromPassword = keyring.create(password)
        assertContentEquals(
            fromPassword.cacheKey.copyBytes(), keyring.open(passkey, fromPassword.wrappedCacheKeyBase64).copyBytes(),
        )
        val fromPasskey = keyring.create(passkey)
        assertContentEquals(
            fromPasskey.cacheKey.copyBytes(), keyring.open(password, fromPasskey.wrappedCacheKeyBase64).copyBytes(),
        )
    }

    @Test
    fun the_prf_output_is_zeroed_after_success_and_failure_and_refused_when_reused() = runTest {
        val registered = register().session

        val used = prf()
        val wraps = passkeyUnlock.seal(registered, used)
        assertTrue(used.all { it == 0.toByte() })
        assertFailsWith<IllegalArgumentException> { passkeyUnlock.seal(registered, used) }

        val wrong = prf(offset = 2)
        assertFailsWith<CryptoException.IntegrityCheckFailure> { passkeyUnlock.open(wrong, vaultOf(wraps, registered)) }
        assertTrue(wrong.all { it == 0.toByte() })
    }

    @Test
    fun a_prf_output_of_another_size_is_refused() = runTest {
        val registered = register().session
        for (size in listOf(0, 31, 33, 64)) {
            assertFailsWith<IllegalArgumentException> { passkeyUnlock.seal(registered, prf(size = size)) }
        }
    }
}
