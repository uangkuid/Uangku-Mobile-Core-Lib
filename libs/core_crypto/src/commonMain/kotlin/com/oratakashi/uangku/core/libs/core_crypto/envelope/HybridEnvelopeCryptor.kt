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
    ): ByteArray = openWithAnyKey(privateKeyPem, envelope, context, listOf(signerPublicKeyBase64))

    /**
     * [open], accepting a signature by any of [signerPublicKeysBase64]: the writer's current key
     * and the keys of theirs this device retained before they reset their password
     * (`KeyPinStore.retainedSignKeys`). Every candidate must come from the reader's own pins.
     *
     * @throws CryptoException.SignatureInvalid if no candidate verifies (or there is none).
     */
    suspend fun openWithAnyKey(
        privateKeyPem: SecretBytes,
        envelope: HybridEnvelope,
        context: EnvelopeContext,
        signerPublicKeysBase64: List<String>,
    ): ByteArray {
        if (envelope.version != HybridEnvelope.VERSION) throw CryptoException.UnsupportedVersion(envelope.version)
        val ek = decode(envelope.encryptedKey, "ek")
        val ct = decode(envelope.ciphertext, "ct")
        val sig = decode(envelope.signature, "sig")
        val aad = context.aad()
        val message = signedMessage(aad, envelope.signerId, ek, ct)

        if (signerPublicKeysBase64.none { signer.verify(it, message, sig) }) {
            throw CryptoException.SignatureInvalid
        }

        val dataKey = SecretBytes.wrap(asymmetricCryptor.decrypt(privateKeyPem, ek))
        try {
            return symmetricCipher.open(dataKey, SealedData.fromRaw(ct), aad)
        } finally {
            dataKey.destroy()
        }
    }

    /**
     * Re-seal (`docs/encryption.md` §7.3): after a writer reset their password, their old
     * signing key is gone from the server, so devices without it can no longer verify what they
     * signed. A device that still holds that old key verifies [envelope] against it, then seals
     * the same plaintext again as [by] for [newContext] (the record's next revision). The new
     * envelope's `kid` is the re-sealer.
     *
     * Never re-seal what does not verify: signing it would vouch for whatever the server served.
     * That is why the old signature is checked against [retainedSignerKeysBase64] — verified keys
     * from the re-sealer's own pins (`KeyPinStore.retainedSignKeys()` with its default, verified
     * only), never from a server response — and a failure stops everything.
     *
     * @param context where [envelope] lives now (its current revision).
     * @param newContext the same record, table, field and scope, at a revision > [context]'s.
     * @throws CryptoException.InvalidEnvelopeContext `reseal` if [newContext] points at another
     *   record/field/scope, `revision` if it does not move forward.
     * @throws CryptoException.SignatureInvalid if no retained key verifies [envelope].
     */
    suspend fun reseal(
        privateKeyPem: SecretBytes,
        envelope: HybridEnvelope,
        context: EnvelopeContext,
        retainedSignerKeysBase64: List<String>,
        recipientPublicKeyBase64: String,
        newContext: EnvelopeContext,
        by: EnvelopeSigner,
    ): HybridEnvelope {
        if (newContext.table != context.table || newContext.recordId != context.recordId ||
            newContext.field != context.field || newContext.scope != context.scope
        ) {
            throw CryptoException.InvalidEnvelopeContext("reseal")
        }
        // Strictly forward: two valid envelopes at one revision could not be told apart by a reader.
        if (newContext.revision <= context.revision) throw CryptoException.InvalidEnvelopeContext("revision")

        val plaintext = openWithAnyKey(privateKeyPem, envelope, context, retainedSignerKeysBase64)
        try {
            return seal(recipientPublicKeyBase64, newContext, by, plaintext)
        } finally {
            plaintext.fill(0)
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
