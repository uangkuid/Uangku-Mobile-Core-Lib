package com.oratakashi.uangku.core.libs.core_crypto.envelope

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaKeyPairMaterial
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.SigningKeyPairMaterial
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.support.KdfVectors
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Envelope v3: confidentiality (RSA-OAEP + AES-GCM) plus integrity bound to a context and a
 * writer. The negative cases are the attacks a compromised server could otherwise mount.
 */
class HybridEnvelopeTest {

    private val rsa = RsaOaepCryptor()
    private val signer = EcdsaSigner()
    private val cryptor = HybridEnvelopeCryptor(rsa, AesGcmCipher(), signer)

    private val writerId = "0b8f6a3e-6f3b-4c55-9a7e-2f0d1c9b8a71"
    private val walletId = "5d2c1f0e-3b4a-4f6e-8d7c-9a0b1c2d3e4f"
    private val otherWalletId = "7e6d5c4b-3a29-4180-9f8e-7d6c5b4a3928"
    private val balance = EnvelopeContext("wallets", walletId, "amount", walletId, 4)

    private class Party(val enc: RsaKeyPairMaterial, val sign: SigningKeyPairMaterial)

    private suspend fun party() = Party(rsa.generateKeyPair(), signer.generateKeyPair())

    private suspend fun sealAs(writer: Party, recipient: Party, context: EnvelopeContext, text: String) =
        cryptor.seal(recipient.enc.publicKeyBase64, context, EnvelopeSigner(writerId, writer.sign.privateKeyDer), text.encodeToByteArray())

    @Test
    fun seal_open_round_trip() = runTest {
        val me = party()
        val envelope = sealAs(me, me, balance, "150000")
        assertEquals(HybridEnvelope.VERSION, envelope.version)
        assertEquals(writerId, envelope.signerId)
        assertEquals(EcdsaSigner.SIGNATURE_SIZE_BYTES, EncodingUtils.decodeBase64(envelope.signature).size)
        val plain = cryptor.open(me.enc.privateKeyPem, envelope, balance, me.sign.publicKeyBase64)
        assertEquals("150000", plain.decodeToString())
    }

    @Test
    fun round_trips_a_payload_far_larger_than_the_rsa_limit() = runTest {
        // A family private key PEM (~3.2 KB) — the whole reason hybrid exists. Direct RSA
        // caps at 446 bytes, so this proves the envelope handles the real family case.
        val owner = party()
        val member = party()
        val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
        val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
        val wrap = EnvelopeContext("family_member_keys", memberId, "wrapped_private_key", familyId, 1)
        val bigPayload = owner.enc.privateKeyPem.copyBytes()
        val envelope = cryptor.seal(
            member.enc.publicKeyBase64, wrap, EnvelopeSigner(writerId, owner.sign.privateKeyDer), bigPayload,
        )
        assertContentEquals(bigPayload, cryptor.open(member.enc.privateKeyPem, envelope, wrap, owner.sign.publicKeyBase64))
    }

    /** Server copies wallet A's balance onto wallet B: the reader computes B's context, so it fails. */
    @Test
    fun an_envelope_moved_to_another_record_or_field_is_rejected() = runTest {
        val me = party()
        val envelope = sealAs(me, me, balance, "150000")
        val elsewhere = listOf(
            EnvelopeContext("wallets", otherWalletId, "amount", otherWalletId, 4),
            EnvelopeContext("wallets", walletId, "name", walletId, 4),
            EnvelopeContext("transactions", walletId, "amount", walletId, 4),
            EnvelopeContext("wallets", walletId, "amount", otherWalletId, 4),
        )
        for (context in elsewhere) {
            assertFailsWith<CryptoException.SignatureInvalid>(context.canonical) {
                cryptor.open(me.enc.privateKeyPem, envelope, context, me.sign.publicKeyBase64)
            }
        }
    }

    /** Server serves revision 3 where the reader expects 4: the stale value does not open. */
    @Test
    fun an_old_revision_is_rejected() = runTest {
        val me = party()
        val old = sealAs(me, me, EnvelopeContext("wallets", walletId, "amount", walletId, 3), "100000")
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.open(me.enc.privateKeyPem, old, balance, me.sign.publicKeyBase64)
        }
    }

    /**
     * Anyone can encrypt to a public key. A server forging "my" balance seals it to my key and
     * claims my id as `kid`, but cannot sign as me.
     */
    @Test
    fun a_forgery_signed_with_another_key_is_rejected() = runTest {
        val me = party()
        val attacker = party()
        val forged = sealAs(attacker, me, balance, "999999999")
        assertEquals(writerId, forged.signerId, "the forger claims to be the writer")
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.open(me.enc.privateKeyPem, forged, balance, me.sign.publicKeyBase64)
        }
    }

    @Test
    fun tampering_with_any_signed_part_is_rejected_before_decryption() = runTest {
        val me = party()
        val other = party()
        val envelope = sealAs(me, me, balance, "150000")
        val swappedEk = sealAs(me, other, balance, "150000").encryptedKey
        val tampered = listOf(
            HybridEnvelope(3, envelope.signerId, envelope.encryptedKey, flipLastByte(envelope.ciphertext), envelope.signature),
            HybridEnvelope(3, envelope.signerId, swappedEk, envelope.ciphertext, envelope.signature),
            HybridEnvelope(3, envelope.signerId, envelope.encryptedKey, envelope.ciphertext, flipLastByte(envelope.signature)),
            HybridEnvelope(3, otherWalletId, envelope.encryptedKey, envelope.ciphertext, envelope.signature),
        )
        for (candidate in tampered) {
            assertFailsWith<CryptoException.SignatureInvalid> {
                cryptor.open(me.enc.privateKeyPem, candidate, balance, me.sign.publicKeyBase64)
            }
        }
        assertFailsWith<CryptoException.InvalidCiphertextFormat> {
            cryptor.open(
                me.enc.privateKeyPem,
                HybridEnvelope(3, envelope.signerId, "not base64!", envelope.ciphertext, envelope.signature),
                balance,
                me.sign.publicKeyBase64,
            )
        }
    }

    @Test
    fun a_garbage_signer_key_fails_verification_not_parsing() = runTest {
        val me = party()
        val envelope = sealAs(me, me, balance, "150000")
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.open(me.enc.privateKeyPem, envelope, balance, "bm90LWEta2V5")
        }
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.open(me.enc.privateKeyPem, envelope, balance, me.enc.publicKeyBase64) // an RSA key
        }
    }

    @Test
    fun the_context_is_canonical_and_strict() {
        assertEquals(
            "uangku-env-v3|wallets|$walletId|amount|$walletId|4",
            balance.canonical,
        )
        val bad = listOf(
            "table" to { EnvelopeContext("Wallets", walletId, "amount", walletId, 1) },
            "table" to { EnvelopeContext("wal|lets", walletId, "amount", walletId, 1) },
            "recordId" to { EnvelopeContext("wallets", walletId.uppercase(), "amount", walletId, 1) },
            "recordId" to { EnvelopeContext("wallets", "x|y", "amount", walletId, 1) },
            "field" to { EnvelopeContext("wallets", walletId, "", walletId, 1) },
            "scope" to { EnvelopeContext("wallets", walletId, "amount", "not-a-uuid", 1) },
            "revision" to { EnvelopeContext("wallets", walletId, "amount", walletId, 0) },
        )
        for ((part, build) in bad) {
            assertEquals(part, assertFailsWith<CryptoException.InvalidEnvelopeContext> { build() }.part)
        }
    }

    @Test
    fun the_signer_rejects_malformed_inputs_quietly() = runTest {
        val pair = signer.generateKeyPair()
        val message = "m".encodeToByteArray()
        val sig = signer.sign(pair.privateKeyDer, message)
        assertEquals(true, signer.verify(pair.publicKeyBase64, message, sig))
        assertEquals(false, signer.verify(pair.publicKeyBase64, "n".encodeToByteArray(), sig))
        assertEquals(false, signer.verify(pair.publicKeyBase64, message, sig.copyOf(63)))
        assertEquals(false, signer.verify("AAAA", message, sig))
    }

    @Test
    fun set_e_ct_opens_with_data_key() = runTest {
        // The ct is the same ver|iv|ct|tag container — decode with the vector data key.
        val dataKey = SecretBytes.wrap(EncodingUtils.decodeHex(KdfVectors.setEDataKeyHex))
        val plain = AesGcmCipher().open(dataKey, SealedData.fromBase64(KdfVectors.setEEnvelopeCtB64))
        assertEquals(KdfVectors.setEPlaintext, plain.decodeToString())
    }

    @Test
    fun codec_round_trip() {
        val envelope = HybridEnvelope(3, writerId, "ekBase64==", "ctBase64==", "sigBase64==")
        val decoded = HybridEnvelopeCodec.decode(HybridEnvelopeCodec.encode(envelope))
        assertEquals(envelope.version, decoded.version)
        assertEquals(envelope.signerId, decoded.signerId)
        assertEquals(envelope.encryptedKey, decoded.encryptedKey)
        assertEquals(envelope.ciphertext, decoded.ciphertext)
        assertEquals(envelope.signature, decoded.signature)
    }

    @Test
    fun codec_tolerates_whitespace_field_order_and_unknown_fields() {
        val messy = """
            {
              "ct": "ctValue",
              "extra": "ignored",
              "sig": "sigValue",
              "v": 3,
              "kid": "$writerId",
              "ek": "ekValue"
            }
        """.trimIndent()
        val decoded = HybridEnvelopeCodec.decode(messy)
        assertEquals(3, decoded.version)
        assertEquals(writerId, decoded.signerId)
        assertEquals("ekValue", decoded.encryptedKey)
        assertEquals("ctValue", decoded.ciphertext)
        assertEquals("sigValue", decoded.signature)
    }

    /** Greenfield: the unsigned v2 envelope is gone, not accepted as a fallback. */
    @Test
    fun codec_rejects_unsupported_versions_including_v2() {
        for (old in listOf("""{"v":1,"ek":"e","ct":"c"}""", """{"v":2,"ek":"e","ct":"c"}""")) {
            assertFailsWith<CryptoException.UnsupportedVersion> { HybridEnvelopeCodec.decode(old) }
        }
    }

    @Test
    fun codec_rejects_missing_fields_and_bad_json() {
        val missing = listOf(
            """{"v":3,"ek":"e","ct":"c","sig":"s"}""",
            """{"v":3,"kid":"k","ct":"c","sig":"s"}""",
            """{"v":3,"kid":"k","ek":"e","sig":"s"}""",
            """{"v":3,"kid":"k","ek":"e","ct":"c"}""",
            "not json at all",
        )
        for (text in missing) {
            assertFailsWith<CryptoException.InvalidCiphertextFormat>(text) { HybridEnvelopeCodec.decode(text) }
        }
    }

    private fun flipLastByte(base64: String): String {
        val bytes = EncodingUtils.decodeBase64(base64)
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        return EncodingUtils.encodeBase64(bytes)
    }

    // ---- Re-seal (docs/encryption.md §7.3): a writer reset their password, so their old signing
    // key is gone; a device that retained it verifies, then signs the same content anew.

    private val resealerId = "2c3d4e5f-6a7b-4c8d-9e0f-1a2b3c4d5e6f"

    @Test
    fun reseal_verifies_with_a_retained_key_and_signs_as_the_resealer() = runTest {
        val family = party()
        val writerBeforeReset = party()
        val writerAfterReset = party()
        val resealer = party()
        val envelope = sealAs(writerBeforeReset, family, balance, "150000")
        val next = EnvelopeContext("wallets", walletId, "amount", walletId, 5)

        val resealed = cryptor.reseal(
            family.enc.privateKeyPem, envelope, balance,
            listOf(writerAfterReset.sign.publicKeyBase64, writerBeforeReset.sign.publicKeyBase64),
            family.enc.publicKeyBase64, next, EnvelopeSigner(resealerId, resealer.sign.privateKeyDer),
        )

        assertEquals(resealerId, resealed.signerId)
        assertEquals("150000", cryptor.open(family.enc.privateKeyPem, resealed, next, resealer.sign.publicKeyBase64).decodeToString())
        // Bound to the new revision: it does not pass for the old one.
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.open(family.enc.privateKeyPem, resealed, balance, resealer.sign.publicKeyBase64)
        }
    }

    /** Without the old key the content cannot be vouched for, so nothing is re-signed. */
    @Test
    fun reseal_refuses_an_envelope_no_retained_key_verifies() = runTest {
        val family = party()
        val writer = party()
        val stranger = party()
        val resealer = EnvelopeSigner(resealerId, party().sign.privateKeyDer)
        val envelope = sealAs(writer, family, balance, "150000")
        val next = EnvelopeContext("wallets", walletId, "amount", walletId, 5)

        for (keys in listOf(emptyList(), listOf(stranger.sign.publicKeyBase64), listOf("not-a-key"))) {
            assertFailsWith<CryptoException.SignatureInvalid> {
                cryptor.reseal(family.enc.privateKeyPem, envelope, balance, keys, family.enc.publicKeyBase64, next, resealer)
            }
        }
        // A forgery the server made (signed by someone else under the writer's kid) is refused too.
        val forged = sealAs(stranger, family, balance, "999999")
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.reseal(family.enc.privateKeyPem, forged, balance, listOf(writer.sign.publicKeyBase64), family.enc.publicKeyBase64, next, resealer)
        }
    }

    @Test
    // Contract change: re-sealing at the same revision used to be allowed. Two valid envelopes for one
    // revision cannot be told apart by a reader (newest revision wins), so a re-seal must move forward.
    fun reseal_can_change_the_recipient_but_only_at_a_later_revision() = runTest {
        val original = party()
        val recipient = rsa.generateKeyPair()
        val resealer = signer.generateKeyPair()
        val envelope = sealAs(original, original, balance, "150000")
        val by = EnvelopeSigner(resealerId, resealer.privateKeyDer)
        val keys = listOf(original.sign.publicKeyBase64)
        val next = EnvelopeContext("wallets", walletId, "amount", walletId, 5)

        assertEquals("revision", assertFailsWith<CryptoException.InvalidEnvelopeContext> {
            cryptor.reseal(original.enc.privateKeyPem, envelope, balance, keys, recipient.publicKeyBase64, balance, by)
        }.part)

        val resealed = cryptor.reseal(original.enc.privateKeyPem, envelope, balance, keys, recipient.publicKeyBase64, next, by)

        assertEquals(resealerId, resealed.signerId)
        assertEquals("150000", cryptor.open(recipient.privateKeyPem, resealed, next, resealer.publicKeyBase64).decodeToString())
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.open(recipient.privateKeyPem, resealed, next, original.sign.publicKeyBase64)
        }
    }

    @Test
    fun reseal_stays_on_the_same_record_and_never_goes_back() = runTest {
        val family = party()
        val writer = party()
        val resealer = EnvelopeSigner(resealerId, party().sign.privateKeyDer)
        val envelope = sealAs(writer, family, balance, "150000")
        val keys = listOf(writer.sign.publicKeyBase64)
        val elsewhere = listOf(
            EnvelopeContext("wallets", otherWalletId, "amount", walletId, 5),
            EnvelopeContext("wallets", walletId, "name", walletId, 5),
            EnvelopeContext("transactions", walletId, "amount", walletId, 5),
            EnvelopeContext("wallets", walletId, "amount", otherWalletId, 5),
        )
        for (context in elsewhere) {
            assertEquals("reseal", assertFailsWith<CryptoException.InvalidEnvelopeContext>(context.canonical) {
                cryptor.reseal(family.enc.privateKeyPem, envelope, balance, keys, family.enc.publicKeyBase64, context, resealer)
            }.part)
        }
        val older = EnvelopeContext("wallets", walletId, "amount", walletId, 3)
        assertEquals("revision", assertFailsWith<CryptoException.InvalidEnvelopeContext> {
            cryptor.reseal(family.enc.privateKeyPem, envelope, balance, keys, family.enc.publicKeyBase64, older, resealer)
        }.part)
    }

    @Test
    fun open_with_any_key_accepts_a_retained_key_and_nothing_else() = runTest {
        val me = party()
        val old = party()
        val envelope = sealAs(old, me, balance, "150000")

        val keys = listOf(me.sign.publicKeyBase64, old.sign.publicKeyBase64)
        assertEquals("150000", cryptor.openWithAnyKey(me.enc.privateKeyPem, envelope, balance, keys).decodeToString())
        assertFailsWith<CryptoException.SignatureInvalid> {
            cryptor.openWithAnyKey(me.enc.privateKeyPem, envelope, balance, listOf(me.sign.publicKeyBase64))
        }
    }
}
