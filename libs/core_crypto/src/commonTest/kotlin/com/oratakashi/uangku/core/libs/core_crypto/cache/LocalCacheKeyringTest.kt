package com.oratakashi.uangku.core.libs.core_crypto.cache

import com.oratakashi.uangku.core.libs.core_crypto.account.DefaultAccountCrypto
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.HKDF
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * Device-local cache key lifecycle. Runs at 1000 iterations for speed, like AccountCryptoFlowTest.
 */
class LocalCacheKeyringTest {

    private val iterations = 1000
    private val cipher = AesGcmCipher()
    private val engine = Pbkdf2HkdfKeyDerivationEngine()
    private val account = DefaultAccountCrypto(engine, RsaOaepCryptor(), cipher, minimumIterations = iterations)
    private val keyring = LocalCacheKeyring(cipher)

    private suspend fun register(password: String = "pw") =
        account.prepareRegistration(password, UangkuSecretKey.generate(), iterations)

    @Test
    fun create_then_open_recovers_the_same_cache_key() = runTest {
        val session = register().session
        val material = keyring.create(session)
        assertEquals(32, material.cacheKey.size)
        assertContentEquals(material.cacheKey.copyBytes(), keyring.open(session, material.wrappedCacheKeyBase64).copyBytes())
    }

    @Test
    fun a_different_account_cannot_open_the_cache_key() = runTest {
        val material = keyring.create(register("a").session)
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.open(register("b").session, material.wrappedCacheKeyBase64)
        }
    }

    @Test
    fun change_credentials_rewrap_keeps_the_cache_key_and_retires_the_old_wrap() = runTest {
        val reg = register("old")
        val material = keyring.create(reg.session)
        val sealedChunk = cipher.seal(material.cacheKey, "chunk".encodeToByteArray()).toBase64()

        val change = account.changeCredentials(reg.session, "new", UangkuSecretKey.generate(), iterations)
        val rewrapped = keyring.rewrap(material.cacheKey, change.session)

        val reopened = keyring.open(change.session, rewrapped)
        assertContentEquals(material.cacheKey.copyBytes(), reopened.copyBytes())
        assertEquals("chunk", cipher.open(reopened, SealedData.fromBase64(sealedChunk)).decodeToString())
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.open(change.session, material.wrappedCacheKeyBase64)
        }
    }

    @Test
    fun reset_credentials_cannot_open_the_old_cache_key() = runTest {
        val material = keyring.create(register("old").session)
        val reset = account.resetCredentials("new", UangkuSecretKey.generate(), iterations)
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.open(reset.session, material.wrappedCacheKeyBase64)
        }
    }

    /**
     * Pins the documented derivation (HKDF-SHA256, salt=null, info=uangku-local-cache-wrap-v1) and
     * proves it is domain-separated from the authKey derived from the same unlockKey.
     */
    @Test
    fun wrap_key_follows_the_documented_derivation_and_differs_from_auth_key() = runTest {
        val session = register().session
        val material = keyring.create(session)

        val wrapKey = CryptographyProvider.Default.get(HKDF).secretDerivation(
            digest = SHA256,
            outputSize = 256.bits,
            salt = null,
            info = KdfConstants.INFO_LOCAL_CACHE_WRAP.encodeToByteArray(),
        ).deriveSecretToByteArray(session.unlockKey.copyBytes())

        val unwrapped = cipher.open(SecretBytes.wrap(wrapKey.copyOf()), SealedData.fromBase64(material.wrappedCacheKeyBase64))
        assertContentEquals(material.cacheKey.copyBytes(), unwrapped)

        val authKeyBytes = EncodingUtils.decodeBase64(engine.deriveAuthKey(session.unlockKey))
        assertFalse(wrapKey.contentEquals(authKeyBytes), "cache wrap key must not equal the authKey")
    }
}
