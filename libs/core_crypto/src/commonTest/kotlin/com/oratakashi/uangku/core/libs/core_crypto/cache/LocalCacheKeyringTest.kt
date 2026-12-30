package com.oratakashi.uangku.core.libs.core_crypto.cache

import com.oratakashi.uangku.core.libs.core_crypto.account.DefaultAccountCrypto
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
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
import kotlin.test.assertNotNull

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
    fun the_cache_key_opens_after_change_credentials_with_or_without_a_rewrap() = runTest {
        val reg = register("old")
        val material = keyring.create(reg.session)
        val sealedChunk = cipher.seal(material.cacheKey, "chunk".encodeToByteArray()).toBase64()

        val change = account.changeCredentials(reg.session, "new", UangkuSecretKey.generate(), iterations)
        val rewrapped = keyring.rewrap(material.cacheKey, change.session)

        val reopened = keyring.open(change.session, rewrapped)
        assertContentEquals(material.cacheKey.copyBytes(), reopened.copyBytes())
        assertEquals("chunk", cipher.open(reopened, SealedData.fromBase64(sealedChunk)).decodeToString())
        assertContentEquals(
            material.cacheKey.copyBytes(), keyring.open(change.session, material.wrappedCacheKeyBase64).copyBytes(),
        )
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
     * Pins the documented derivation: HKDF-SHA256 over the signing private key, salt=null,
     * info=uangku-local-cache-wrap-v2.
     */
    @Test
    fun wrap_key_follows_the_documented_derivation() = runTest {
        val session = register().session
        val material = keyring.create(session)

        val wrapKey = CryptographyProvider.Default.get(HKDF).secretDerivation(
            digest = SHA256,
            outputSize = 256.bits,
            salt = null,
            info = "uangku-local-cache-wrap-v2".encodeToByteArray(),
        ).deriveSecretToByteArray(session.signPrivateKeyDer.copyBytes())

        val unwrapped = cipher.open(SecretBytes.wrap(wrapKey.copyOf()), SealedData.fromBase64(material.wrappedCacheKeyBase64))
        assertContentEquals(material.cacheKey.copyBytes(), unwrapped)
    }

    /** Caches from before the wrap key moved to the signing key fail cleanly, so the app rebuilds them. */
    @Test
    fun a_cache_key_wrapped_by_v1_does_not_open() = runTest {
        val session = register().session
        val v1WrapKey = WrapKeys.derive(assertNotNull(session.unlockKey), "uangku-local-cache-wrap-v1")
        val wrapped = cipher.seal(v1WrapKey, ByteArray(32) { it.toByte() }).toBase64()

        assertFailsWith<CryptoException.IntegrityCheckFailure> { keyring.open(session, wrapped) }
    }
}
