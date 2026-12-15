package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.identity.rsaPublicKeyDer
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA256

/**
 * The family key fingerprint an invitation QR carries as `family_key` (`docs/encryption.md` §9.3): standard base64 of
 * `SHA-256(SPKI DER of the family public_key)`. The server never sees the QR, so it cannot change it.
 */
internal object FamilyKeyFingerprint {
    private const val SIZE = 32

    /** @throws CryptoException.DecryptionFailure if [publicKeyBase64] is not a parseable RSA public key. */
    suspend fun of(publicKeyBase64: String): String = EncodingUtils.encodeBase64(digest(publicKeyBase64))

    /** Whether [fingerprint] is base64 of 32 bytes. */
    fun isValid(fingerprint: String): Boolean = decode(fingerprint) != null

    /**
     * @throws CryptoException.UntrustedKey if [publicKeyBase64] is not the key of [expected].
     * @throws CryptoException.InvalidCiphertextFormat if [expected] is not a fingerprint.
     */
    suspend fun requireMatch(expected: String, publicKeyBase64: String) {
        val digest = decode(expected) ?: throw CryptoException.InvalidCiphertextFormat("family_key")
        if (!digest(publicKeyBase64).contentEquals(digest)) throw CryptoException.UntrustedKey("family_key")
    }

    private suspend fun digest(publicKeyBase64: String): ByteArray =
        CryptographyProvider.Default.get(SHA256).hasher().hash(rsaPublicKeyDer(publicKeyBase64))

    private fun decode(fingerprint: String): ByteArray? =
        try {
            EncodingUtils.decodeBase64(fingerprint).takeIf { it.size == SIZE }
        } catch (_: Throwable) {
            null
        }
}
