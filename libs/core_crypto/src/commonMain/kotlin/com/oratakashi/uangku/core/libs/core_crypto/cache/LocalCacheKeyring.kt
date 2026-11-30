package com.oratakashi.uangku.core.libs.core_crypto.cache

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.HKDF
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.random.CryptographyRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** A fresh cache key plus its wrapped form, which is what the caller persists. */
class CacheKeyMaterial(val cacheKey: SecretBytes, val wrappedCacheKeyBase64: String)

/**
 * Manages the key for a device-local encrypted cache of already-decrypted data (e.g. transactions
 * kept for offline search). Device-local only: nothing here is part of the backend contract.
 *
 * ```
 * cacheKey = random(32)
 * wrapKey  = HKDF-SHA256(ikm=unlockKey, salt=null, info="uangku-local-cache-wrap-v1", 32)
 * wrapped  = SealedData(AES-GCM(wrapKey, cacheKey))
 * ```
 *
 * The cache key is random rather than derived straight from the unlockKey so that a credential
 * change only re-wraps it ([rewrap]) instead of re-encrypting the whole cache — the same pattern
 * as `wrapped_private_key`. Data is then sealed with the cache key through [SymmetricCipher],
 * reusing the [SealedData] container (no AAD: callers that store several chunks must bind a chunk
 * identifier inside the plaintext and check it after opening, or chunks can be swapped on disk).
 *
 * @since 29 November 2026
 */
class LocalCacheKeyring(
    private val symmetricCipher: SymmetricCipher = AesGcmCipher(),
    private val provider: CryptographyProvider = CryptographyProvider.Default,
) {

    /** Generates a new cache key and wraps it under [session]'s unlockKey. */
    suspend fun create(session: UnlockedSession): CacheKeyMaterial {
        val cacheKey = SecretBytes.wrap(CryptographyRandom.nextBytes(CACHE_KEY_SIZE))
        return CacheKeyMaterial(cacheKey, rewrap(cacheKey, session))
    }

    /**
     * Unwraps a stored cache key.
     * @throws CryptoException.IntegrityCheckFailure if [session] is not the one (or a successor
     *   via [rewrap]) that wrapped it.
     */
    suspend fun open(session: UnlockedSession, wrappedCacheKeyBase64: String): SecretBytes =
        withWrapKey(session) { wrapKey ->
            SecretBytes.wrap(symmetricCipher.open(wrapKey, SealedData.fromBase64(wrappedCacheKeyBase64)))
        }

    /** Wraps [cacheKey] under [session]'s unlockKey. Use after a credential change. */
    suspend fun rewrap(cacheKey: SecretBytes, session: UnlockedSession): String =
        withWrapKey(session) { wrapKey -> symmetricCipher.seal(wrapKey, cacheKey.copyBytes()).toBase64() }

    private suspend fun <T> withWrapKey(session: UnlockedSession, block: suspend (SecretBytes) -> T): T {
        val wrapKey = deriveWrapKey(session.unlockKey)
        try {
            return block(wrapKey)
        } finally {
            wrapKey.destroy()
        }
    }

    private suspend fun deriveWrapKey(unlockKey: SecretBytes): SecretBytes =
        withContext(Dispatchers.Default) {
            val ikm = unlockKey.copyBytes()
            try {
                SecretBytes.wrap(
                    provider.get(HKDF).secretDerivation(
                        digest = SHA256,
                        outputSize = 256.bits,
                        salt = null,
                        info = KdfConstants.INFO_LOCAL_CACHE_WRAP.encodeToByteArray(),
                    ).deriveSecretToByteArray(ikm),
                )
            } catch (e: Throwable) {
                throw CryptoException.KeyDerivationFailure(e)
            } finally {
                ikm.fill(0)
            }
        }

    private companion object {
        const val CACHE_KEY_SIZE = 32
    }
}
