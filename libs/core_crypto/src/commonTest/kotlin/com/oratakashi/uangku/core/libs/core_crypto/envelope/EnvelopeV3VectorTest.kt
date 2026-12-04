package com.oratakashi.uangku.core.libs.core_crypto.envelope

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.support.KdfVectors
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Set F: envelope v3 against the backend's reference vectors (`setF_envelope_v3` of
 * `php artisan uangku:kdf-vectors`). PHP and this library must agree byte for byte on the AAD and
 * the signed message, accept each other's signatures and signing-key wrap, and both reject every
 * tampered envelope.
 *
 * `ek` is placeholder bytes (PHP openssl only does OAEP with SHA-1), so the RSA step is not
 * covered here: the data key is given directly, and HybridEnvelopeTest covers the RSA round trip.
 */
class EnvelopeV3VectorTest {

    private val signer = EcdsaSigner()
    private val cipher = AesGcmCipher()

    private fun KdfVectors.SetFContext.toContext() = EnvelopeContext(table, recordId, field, scope, revision)

    private suspend fun verifies(json: String, context: EnvelopeContext): Boolean {
        val envelope = HybridEnvelopeCodec.decode(json)
        val message = HybridEnvelopeCryptor.signedMessage(
            context.aad(),
            envelope.signerId,
            EncodingUtils.decodeBase64(envelope.encryptedKey),
            EncodingUtils.decodeBase64(envelope.ciphertext),
        )
        return signer.verify(KdfVectors.setFSignPublicKeyB64, message, EncodingUtils.decodeBase64(envelope.signature))
    }

    @Test
    fun canonicalContextsMatchPhp() {
        for (case in KdfVectors.setFContexts) {
            assertEquals(case.canonical, case.context.toContext().canonical)
            assertContentEquals(case.canonical.encodeToByteArray(), case.context.toContext().aad())
        }
    }

    @Test
    fun contextsPhpRefusesAreRefusedForTheSamePart() {
        for (case in KdfVectors.setFInvalidContexts) {
            val error = assertFailsWith<CryptoException.InvalidEnvelopeContext>(case.toString()) {
                case.context.toContext()
            }
            // PHP names the part record_id; Kotlin names it after the property.
            assertEquals(if (case.part == "record_id") "recordId" else case.part, error.part)
        }
    }

    @Test
    fun signedMessageLayoutMatchesPhp() {
        val message = HybridEnvelopeCryptor.signedMessage(
            KdfVectors.setFSignedAad.encodeToByteArray(),
            KdfVectors.setFSignedKid,
            EncodingUtils.decodeHex(KdfVectors.setFSignedEkHex),
            EncodingUtils.decodeHex(KdfVectors.setFSignedCtHex),
        )
        assertEquals(KdfVectors.setFSignedMessageHex, EncodingUtils.encodeHex(message))
    }

    @Test
    fun phpEnvelopeVerifiesAndOpensUnderItsContext() = runTest {
        val context = KdfVectors.setFEnvelopeContext.toContext()
        val envelope = HybridEnvelopeCodec.decode(KdfVectors.setFEnvelopeJson)

        assertEquals(HybridEnvelope.VERSION, envelope.version)
        assertEquals(KdfVectors.setFSignerId, envelope.signerId)
        assertTrue(verifies(KdfVectors.setFEnvelopeJson, context))

        val dataKey = SecretBytes.wrap(EncodingUtils.decodeHex(KdfVectors.setFDataKeyHex))
        val plain = cipher.open(dataKey, SealedData.fromBase64(envelope.ciphertext), context.aad())
        assertEquals(KdfVectors.setFPlaintext, plain.decodeToString())

        // Without the AAD, or under another revision, GCM refuses the same ciphertext.
        assertFailsWith<CryptoException> { cipher.open(dataKey, SealedData.fromBase64(envelope.ciphertext), null) }
        val next = KdfVectors.setFEnvelopeContext.copy(revision = KdfVectors.setFEnvelopeContext.revision + 1).toContext()
        assertFailsWith<CryptoException> { cipher.open(dataKey, SealedData.fromBase64(envelope.ciphertext), next.aad()) }
    }

    @Test
    fun everyTamperedEnvelopeFailsVerification() = runTest {
        for (case in KdfVectors.setFTampered) {
            assertFalse(verifies(case.json, case.context.toContext()), case.name)
        }
    }

    @Test
    fun phpWrappedSigningKeyOpensUnderTheSignWrapKey() = runTest {
        assertEquals(KdfConstants.INFO_SIGN_WRAP, KdfVectors.setFSignWrapInfo)

        val unlockKey = SecretBytes.wrap(EncodingUtils.decodeHex(KdfVectors.setFUnlockKeyHex))
        val wrapKey = WrapKeys.derive(unlockKey, KdfConstants.INFO_SIGN_WRAP)
        val pkcs8 = cipher.open(wrapKey, SealedData.fromBase64(KdfVectors.setFWrappedSignPrivateKey), null)
        assertContentEquals(EncodingUtils.decodeBase64(KdfVectors.setFSignPrivateKeyPkcs8B64), pkcs8)

        // Not under the unlockKey itself (that one wraps the RSA private key).
        assertFailsWith<CryptoException> {
            cipher.open(unlockKey, SealedData.fromBase64(KdfVectors.setFWrappedSignPrivateKey), null)
        }
    }

    @Test
    fun phpSigningKeySignsWhatPhpPublicKeyVerifies() = runTest {
        // The other direction: the PKCS#8 that PHP wraps loads here and signs verifiably.
        val privateKey = SecretBytes.wrap(EncodingUtils.decodeBase64(KdfVectors.setFSignPrivateKeyPkcs8B64))
        val message = "uangku interop".encodeToByteArray()
        val signature = signer.sign(privateKey, message)

        assertEquals(EcdsaSigner.SIGNATURE_SIZE_BYTES, signature.size)
        assertTrue(signer.verify(KdfVectors.setFSignPublicKeyB64, message, signature))
    }
}
