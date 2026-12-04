package com.oratakashi.uangku.core.libs.core_crypto.envelope

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.AsymmetricCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.random.CryptographyRandom

/**
 * Envelope v3 (`docs/encryption.md` §4.3): a random per-message 32-byte data key encrypts the
 * payload with AES-256-GCM (AAD = the [EnvelopeContext]); the data key is wrapped to the
 * recipient's RSA public key; the writer signs context, `kid`, `ek` and `ct` with ECDSA P-256.
 *
 * Same helper for financial fields (§8) and family private-key wrapping (§9).
 *
 * Signed message: `"uangku-sig-v3" ‖ 0x00 ‖ lp(aad) ‖ lp(kid) ‖ lp(ek) ‖ lp(ct)` with `ek`/`ct` as
 * raw bytes and `lp(x) = uint32_be(len(x)) ‖ x`.
 *
 * @since 17 July 2026
 */
class HybridEnvelopeCryptor(
    private val asymmetricCryptor: AsymmetricCryptor,
    private val symmetricCipher: SymmetricCipher,
    private val signer: EcdsaSigner = EcdsaSigner(),
) {

    /** Encrypts [plaintext] to [recipientPublicKeyBase64] (`base64(PEM SPKI)`) for [context], signed by [by]. */
    suspend fun seal(
        recipientPublicKeyBase64: String,
        context: EnvelopeContext,
        by: EnvelopeSigner,
        plaintext: ByteArray,
    ): HybridEnvelope {
        val aad = context.aad()
        val dataKey = SecretBytes.wrap(CryptographyRandom.nextBytes(DATA_KEY_SIZE))
        try {
            val ct = symmetricCipher.seal(dataKey, plaintext, aad).bytes
            val ek = asymmetricCryptor.encrypt(recipientPublicKeyBase64, dataKey.copyBytes())
            val sig = signer.sign(by.signPrivateKeyDer, signedMessage(aad, by.userId, ek, ct))
            return HybridEnvelope(
                version = HybridEnvelope.VERSION,
                signerId = by.userId,
                encryptedKey = EncodingUtils.encodeBase64(ek),
                ciphertext = EncodingUtils.encodeBase64(ct),
                signature = EncodingUtils.encodeBase64(sig),
            )
        } finally {
            dataKey.destroy()
        }
    }

    /**
     * Verifies, then decrypts [envelope] for [context].
     *
     * [signerPublicKeyBase64] is the `sign_public_key` of [HybridEnvelope.signerId], taken from
     * the reader's verified pins — not from the response that carried the envelope. The signature
     * is checked before anything is decrypted.
     *
     * @throws CryptoException.SignatureInvalid if the signature does not match this context/key.
     * @throws CryptoException.InvalidCiphertextFormat if `ek`/`ct`/`sig` are not base64.
     */
    suspend fun open(
        privateKeyPem: SecretBytes,
        envelope: HybridEnvelope,
        context: EnvelopeContext,
        signerPublicKeyBase64: String,
    ): ByteArray {
        if (envelope.version != HybridEnvelope.VERSION) throw CryptoException.UnsupportedVersion(envelope.version)
        val ek = decode(envelope.encryptedKey, "ek")
        val ct = decode(envelope.ciphertext, "ct")
        val sig = decode(envelope.signature, "sig")
        val aad = context.aad()

        if (!signer.verify(signerPublicKeyBase64, signedMessage(aad, envelope.signerId, ek, ct), sig)) {
            throw CryptoException.SignatureInvalid
        }

        val dataKey = SecretBytes.wrap(asymmetricCryptor.decrypt(privateKeyPem, ek))
        try {
            return symmetricCipher.open(dataKey, SealedData.fromRaw(ct), aad)
        } finally {
            dataKey.destroy()
        }
    }

    private fun decode(value: String, field: String): ByteArray =
        try {
            EncodingUtils.decodeBase64(value)
        } catch (_: Throwable) {
            throw CryptoException.InvalidCiphertextFormat("'$field' is not base64")
        }

    companion object {
        private const val DATA_KEY_SIZE = 32
        private const val SIGNATURE_DOMAIN = "uangku-sig-v3"

        /** The exact bytes v3 signs. Internal so tests and vectors can rebuild them. */
        internal fun signedMessage(aad: ByteArray, kid: String, ek: ByteArray, ct: ByteArray): ByteArray =
            SIGNATURE_DOMAIN.encodeToByteArray() + byteArrayOf(0) +
                lp(aad) + lp(kid.encodeToByteArray()) + lp(ek) + lp(ct)

        private fun lp(value: ByteArray): ByteArray {
            val n = value.size
            return byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte()) + value
        }
    }
}
