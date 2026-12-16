package com.oratakashi.uangku.core.libs.core_crypto.identity

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.ecdsaProvider
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA512

/**
 * A short, human-comparable identity for a user's public key(s): the basis of the defence against
 * a server that substitutes someone's `public_key` (for instance in `/family/{id}/pending-keys`,
 * so the owner would wrap the family key to the attacker).
 *
 * Two people compare [safetyNumber] in person or scan [qrPayload]; once they match, the key is
 * pinned as verified in [KeyPinStore].
 *
 * Digest: `SHA-512("uangku-fp-v1" ‖ 0x00 ‖ len32(encDer) ‖ encDer ‖ len32(sign) ‖ sign)`, where
 * `encDer` is the RSA public key re-encoded as SPKI DER (so PEM line breaks or headers never
 * change the result) and `sign` is the signing public key as SPKI DER (the base64-decoded
 * `sign_public_key`), empty if none is given. `len32` is
 * a 4-byte big-endian length.
 *
 * @since 3 December 2026
 */
class KeyFingerprint private constructor(private val digest: ByteArray) {

    /** The 64-byte digest. A copy; mutating it changes nothing. */
    val bytes: ByteArray get() = digest.copyOf()

    /**
     * 12 groups of 5 digits, e.g. `"05219 77431 …"`. Each group is a 5-byte big-endian chunk of
     * the digest modulo 100 000 (bytes 0..59).
     */
    val safetyNumber: String
        get() = (0 until GROUPS).joinToString(" ") { group ->
            var value = 0L
            for (i in 0 until GROUP_BYTES) {
                value = (value shl 8) or (digest[group * GROUP_BYTES + i].toLong() and 0xFF)
            }
            (value % 100_000).toString().padStart(5, '0')
        }

    /** Payload for a QR code: `uangku-fp-v1:` + base64 of the full digest. */
    val qrPayload: String get() = QR_PREFIX + EncodingUtils.encodeBase64(digest)

    override fun equals(other: Any?): Boolean =
        this === other || (other is KeyFingerprint && digest.contentEquals(other.digest))

    override fun hashCode(): Int = digest.contentHashCode()

    override fun toString(): String = "KeyFingerprint($safetyNumber)"

    companion object {
        private const val DOMAIN = "uangku-fp-v1"
        private const val QR_PREFIX = "$DOMAIN:"
        private const val GROUPS = 12
        private const val GROUP_BYTES = 5
        private const val DIGEST_BYTES = 64

        /**
         * Fingerprint of [encPublicKeyBase64] (`base64(PEM SPKI)`, the server's `public_key`)
         * and the signing public key [signPublicKey] as SPKI DER (base64-decoded `sign_public_key`).
         *
         * An empty [signPublicKey] means "no signing key" (only for keys that predate one).
         *
         * @throws CryptoException.DecryptionFailure if the RSA key, or a non-empty [signPublicKey],
         *   is not a parseable key (the signing key must be a P-256 SPKI DER), so a fingerprint is
         *   never shown, and then marked verified, for something that is not a key.
         */
        suspend fun of(
            encPublicKeyBase64: String,
            signPublicKey: ByteArray = ByteArray(0),
            provider: CryptographyProvider = CryptographyProvider.Default,
        ): KeyFingerprint {
            val der = rsaPublicKeyDer(encPublicKeyBase64, provider)
            if (signPublicKey.isNotEmpty()) {
                try {
                    ecdsaProvider().get(ECDSA).publicKeyDecoder(EC.Curve.P256)
                        .decodeFromByteArray(EC.PublicKey.Format.DER, signPublicKey)
                } catch (e: Throwable) {
                    throw CryptoException.DecryptionFailure(e)
                }
            }

            val input = DOMAIN.encodeToByteArray() + byteArrayOf(0) +
                lengthPrefixed(der) + lengthPrefixed(signPublicKey)

            return KeyFingerprint(provider.get(SHA512).hasher().hash(input))
        }

        /** Rebuilds a fingerprint from [bytes] (e.g. read back from storage or a QR code). */
        fun fromBytes(bytes: ByteArray): KeyFingerprint {
            require(bytes.size == DIGEST_BYTES) { "A fingerprint is $DIGEST_BYTES bytes" }
            return KeyFingerprint(bytes.copyOf())
        }

        /** Parses a [qrPayload]; null if it is not one. */
        fun fromQrPayload(payload: String): KeyFingerprint? {
            if (!payload.startsWith(QR_PREFIX)) return null
            val bytes = runCatching { EncodingUtils.decodeBase64(payload.removePrefix(QR_PREFIX)) }.getOrNull()
            return bytes?.takeIf { it.size == DIGEST_BYTES }?.let(::KeyFingerprint)
        }

        private fun lengthPrefixed(value: ByteArray): ByteArray {
            val n = value.size
            return byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte()) + value
        }
    }
}

/**
 * [publicKeyBase64] (`base64(PEM SPKI)`) re-encoded as SPKI DER, so PEM line breaks or headers never change a
 * fingerprint of it.
 *
 * @throws CryptoException.DecryptionFailure if it is not a parseable RSA public key.
 */
internal suspend fun rsaPublicKeyDer(
    publicKeyBase64: String,
    provider: CryptographyProvider = CryptographyProvider.Default,
): ByteArray = try {
    provider.get(RSA.OAEP)
        .publicKeyDecoder(SHA256)
        .decodeFromByteArray(RSA.PublicKey.Format.PEM, EncodingUtils.decodeBase64(publicKeyBase64))
        .encodeToByteArray(RSA.PublicKey.Format.DER)
} catch (e: Throwable) {
    throw CryptoException.DecryptionFailure(e)
}
