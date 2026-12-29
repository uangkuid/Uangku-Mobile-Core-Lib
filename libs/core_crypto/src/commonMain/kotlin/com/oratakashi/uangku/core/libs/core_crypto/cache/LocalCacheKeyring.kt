package com.oratakashi.uangku.core.libs.core_crypto.cache

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.random.CryptographyRandom

/** A fresh cache key plus its wrapped form, which is what the caller persists. */
class CacheKeyMaterial(val cacheKey: SecretBytes, val wrappedCacheKeyBase64: String)

/**
 * Manages the key for a device-local encrypted cache of already-decrypted data (e.g. transactions
 * kept for offline search). Device-local only: nothing here is part of the backend contract.
 *
 * ```
 * cacheKey = random(32)
 * wrapKey  = HKDF-SHA256(ikm=signPrivateKeyDer, salt=null, info="uangku-local-cache-wrap-v2", 32)
 * wrapped  = SealedData(AES-GCM(wrapKey, cacheKey))
 * ```
 *
 * The signing private key is the same however the account was unlocked (password, PIN or passkey), so
 * a cache made in one session opens in the next, also after a credential change. A credential reset
 * makes new keys and orphans the cache, and so did the move from `v1` (derived from the unlockKey):
 * delete a cache that does not open and fill it again from the server.
 *
 * Data is then sealed with the cache key through [SymmetricCipher],
 * reusing the [SealedData] container (no AAD: callers that store several chunks must bind a chunk
 * identifier inside the plaintext and check it after opening, or chunks can be swapped on disk).
 *
 * @since 29 November 2026
 */
class LocalCacheKeyring(
    private val symmetricCipher: SymmetricCipher = AesGcmCipher(),
    private val provider: CryptographyProvider = CryptographyProvider.Default,
) {

    /** Generates a new cache key and wraps it for [session]'s account. */
    suspend fun create(session: UnlockedSession): CacheKeyMaterial {
        val cacheKey = SecretBytes.wrap(CryptographyRandom.nextBytes(CACHE_KEY_SIZE))
        return CacheKeyMaterial(cacheKey, rewrap(cacheKey, session))
    }

    /**
     * Unwraps a stored cache key.
     * @throws CryptoException.IntegrityCheckFailure if it was wrapped for another account, before a
     *   credential reset, or by a version that derived the wrap key from the unlockKey.
     */
    suspend fun open(session: UnlockedSession, wrappedCacheKeyBase64: String): SecretBytes =
        withWrapKey(session) { wrapKey ->
            SecretBytes.wrap(symmetricCipher.open(wrapKey, SealedData.fromBase64(wrappedCacheKeyBase64)))
        }

    /** Wraps [cacheKey] for [session]'s account. */
    suspend fun rewrap(cacheKey: SecretBytes, session: UnlockedSession): String =
        withWrapKey(session) { wrapKey -> symmetricCipher.seal(wrapKey, cacheKey.copyBytes()).toBase64() }

    private suspend fun <T> withWrapKey(session: UnlockedSession, block: suspend (SecretBytes) -> T): T {
        val wrapKey = WrapKeys.derive(session.signPrivateKeyDer, KdfConstants.INFO_LOCAL_CACHE_WRAP, provider)
        try {
            return block(wrapKey)
        } finally {
            wrapKey.destroy()
        }
    }

    private companion object {
        const val CACHE_KEY_SIZE = 32
    }
}
