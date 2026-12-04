package com.oratakashi.uangku.core.libs.core_crypto.asymmetric

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * A freshly generated signing key pair in the backend wire encodings.
 *
 * @property publicKeyBase64 `base64(SPKI DER)` — what the server stores as `sign_public_key`.
 * @property privateKeyDer the PKCS#8 **DER** bytes (secret); wrapped as `wrapped_sign_private_key`.
 */
class SigningKeyPairMaterial(val publicKeyBase64: String, val privateKeyDer: SecretBytes)

/**
 * ECDSA P-256 with SHA-256 and raw `r‖s` (64-byte) signatures — the envelope v3 signature
 * algorithm (`docs/encryption.md` §4.3). Chosen over Ed25519 because Android only ships Ed25519
 * from API 33, while every platform here (JCA at any API level, Apple, WebCrypto, PHP openssl)
 * has P-256.
 *
 * @since 3 December 2026
 */
class EcdsaSigner(
    private val provider: CryptographyProvider = CryptographyProvider.Default,
) {

    suspend fun generateKeyPair(): SigningKeyPairMaterial = withContext(Dispatchers.Default) {
        try {
            val pair = provider.get(ECDSA).keyPairGenerator(EC.Curve.P256).generateKey()
            SigningKeyPairMaterial(
                publicKeyBase64 = EncodingUtils.encodeBase64(pair.publicKey.encodeToByteArray(EC.PublicKey.Format.DER)),
                privateKeyDer = SecretBytes.wrap(pair.privateKey.encodeToByteArray(EC.PrivateKey.Format.DER)),
            )
        } catch (e: Throwable) {
            throw CryptoException.KeyGenerationFailure(e)
        }
    }

    /** Signs [message] with the PKCS#8 DER key in [privateKeyDer]; returns 64 raw bytes. */
    suspend fun sign(privateKeyDer: SecretBytes, message: ByteArray): ByteArray = withContext(Dispatchers.Default) {
        try {
            provider.get(ECDSA).privateKeyDecoder(EC.Curve.P256)
                .decodeFromByteArray(EC.PrivateKey.Format.DER, privateKeyDer.copyBytes())
                .signatureGenerator(SHA256, ECDSA.SignatureFormat.RAW)
                .generateSignature(message)
        } catch (e: Throwable) {
            throw CryptoException.EncryptionFailure(e)
        }
    }

    /**
     * True only if [signature] is a valid raw P-256 signature of [message] by [publicKeyBase64].
     * A key or signature that does not parse is simply invalid — never an exception — so a
     * malicious envelope cannot turn verification into a different error path.
     */
    suspend fun verify(publicKeyBase64: String, message: ByteArray, signature: ByteArray): Boolean =
        withContext(Dispatchers.Default) {
            if (signature.size != SIGNATURE_SIZE_BYTES) return@withContext false
            try {
                provider.get(ECDSA).publicKeyDecoder(EC.Curve.P256)
                    .decodeFromByteArray(EC.PublicKey.Format.DER, EncodingUtils.decodeBase64(publicKeyBase64))
                    .signatureVerifier(SHA256, ECDSA.SignatureFormat.RAW)
                    .tryVerifySignature(message, signature)
            } catch (_: Throwable) {
                false
            }
        }

    companion object {
        /** Raw `r‖s` for P-256: two 32-byte big-endian integers. */
        const val SIGNATURE_SIZE_BYTES = 64
    }
}
