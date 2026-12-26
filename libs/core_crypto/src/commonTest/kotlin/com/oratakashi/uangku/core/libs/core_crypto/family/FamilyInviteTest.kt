package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import com.oratakashi.uangku.core.libs.core_crypto.support.FamilyVectors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Time-based family invitations (`docs/encryption.md` §9.3): codes, the sealed preview and secret, the QR frame. */
class FamilyInviteTest {

    private val invites = FamilyInvites()

    private val familyKey = FamilyKey(
        FamilyVectors.FSK_FAMILY, FamilyVectors.FSK_KEY_VERSION, FamilyVectors.fskPublicKeyBase64, SecretBytes.wrap(ByteArray(32)),
    )

    /**
     * RFC 6238 Appendix B (SHA-256, 8 digits), as `FamilyInviteTotpTest` in the backend checks it: the code keeps
     * the RFC's HMAC and dynamic offset and takes 40 bits instead of 31, so its top 32 bits give back the RFC value.
     */
    @Test
    fun codes_follow_the_rfc_6238_hmac_and_truncation() = runTest {
        val seed = "12345678901234567890123456789012".encodeToByteArray()
        val vectors = mapOf(
            59L to 46119246L, 1111111109L to 68084774L, 1111111111L to 67062674L,
            1234567890L to 91819424L, 2000000000L to 90698825L, 20000000000L to 77737706L,
        )
        for ((time, expected) in vectors) {
            val code = invites.code(seed.copyOf(), FamilyInvites.step(time))
            assertEquals(FamilyInvites.CODE_LENGTH, code.length)
            var value = 0L
            for (c in code) value = (value shl 5) or FamilyInvites.ALPHABET.indexOf(c).toLong()
            assertEquals(expected, ((value shr 8) and 0x7FFFFFFF) % 100_000_000, "T = $time")
        }
    }

    @Test
    fun typed_codes_are_normalized() {
        assertEquals("1100ABCD", FamilyInvites.normalizeCode(" il-o0 abcd "))
        assertNull(FamilyInvites.normalizeCode("ABCDEFG"))
        assertNull(FamilyInvites.normalizeCode("ABCDEFGU"))
        assertNull(FamilyInvites.normalizeCode(""))
    }

    @Test
    fun the_qr_carries_what_opens_the_preview_and_after_the_join_the_secret() = runTest {
        val secretKey = UangkuSecretKey.generate()
        val invitation = invites.create("Keluarga \"Budi\"", "Ayah", secretKey, familyKey)
        assertTrue(Regex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").matches(invitation.id))
        assertEquals(32, EncodingUtils.decodeBase64(invitation.totpSeedBase64).size)
        assertEquals(32, EncodingUtils.decodeBase64(invitation.unsealKeyBase64).size)

        val now = 1_765_000_000L
        val frame = invites.qrFrame(invitation, now)
        assertFalse(frame.contains(invitation.totpSeedBase64), "the seed never goes into the QR")
        assertFalse(frame.contains(invitation.unsealKeyBase64), "the unseal key never goes into the QR")

        val qr = invites.parseQrFrame(frame)
        assertEquals(invitation.id, qr.id)
        assertEquals(invites.code(invitation, now), qr.code)
        val preview = invites.openPreview(qr, invitation.sealedPreview)
        assertEquals("Keluarga \"Budi\"", preview.familyName)
        assertEquals("Ayah", preview.inviterName)
        assertEquals(secretKey, invites.openSecret(qr, invitation.unsealKeyBase64))

        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            invites.openSecret(qr, EncodingUtils.encodeBase64(ByteArray(32)))
        }
        // A preview of another invitation does not open under this QR.
        val other = invites.create("Lain", "Ibu", null, familyKey)
        assertFailsWith<CryptoException.IntegrityCheckFailure> { invites.openPreview(qr, other.sealedPreview) }
        invitation.destroy()
        assertTrue(invitation.isDestroyed)
    }

    @Test
    fun the_qr_seals_an_orata_secret_key() = runTest {
        val secretKey = UangkuSecretKey.parse("ORATA-7QK2M9-XW4RTB-8HNPD-3GVZC-6YJ0A")
        val invitation = invites.create("Keluarga", "Ayah", secretKey, familyKey)

        val qr = invites.parseQrFrame(invites.qrFrame(invitation, 0))

        assertEquals(secretKey, invites.openSecret(qr, invitation.unsealKeyBase64))
    }

    @Test
    fun a_code_lasts_one_step() = runTest {
        val invitation = invites.create("Keluarga", "Ayah", null, familyKey)
        val start = 1_765_000_020L
        assertEquals(invites.code(invitation, start), invites.code(invitation, start + 29))
        assertNotEquals(invites.code(invitation, start), invites.code(invitation, start + 30))
        assertEquals(58_833_334L, FamilyInvites.step(1_765_000_029L))
    }

    @Test
    fun a_family_without_a_secret_key_sends_no_sealed_secret() = runTest {
        val invitation = invites.create("Keluarga", "Ayah", null, familyKey)
        assertNull(invitation.sealedSecret)
        val qr = invites.parseQrFrame(invites.qrFrame(invitation, 0))
        assertNull(qr.sealedSecret)
        assertFailsWith<IllegalArgumentException> { invites.openSecret(qr, invitation.unsealKeyBase64) }
    }

    @Test
    fun a_frame_that_is_not_an_invitation_is_refused() {
        val key = EncodingUtils.encodeBase64(ByteArray(32))
        val id = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"
        fun frame(type: String = "uangku-invite-v1", frameId: String = id, code: String = "ABCD1234", previewKey: String = key) =
            """{"type":"$type","id":"$frameId","code":"$code","preview_key":"$previewKey"}"""

        assertEquals(id, invites.parseQrFrame(frame()).id)
        for (bad in listOf(
            "not json", "[]", frame(type = "other"), frame(frameId = id.uppercase()), frame(code = "ABCDEFGU"),
            frame(previewKey = EncodingUtils.encodeBase64(ByteArray(16))),
        )) {
            assertFailsWith<CryptoException.InvalidCiphertextFormat>(bad) { invites.parseQrFrame(bad) }
        }
    }

    @Test
    fun a_malformed_sealed_secret_is_refused_at_the_scan() = runTest {
        val key = EncodingUtils.encodeBase64(ByteArray(32))
        fun frame(sealedSecret: String) =
            """{"type":"uangku-invite-v1","id":"$ID","code":"ABCD1234","preview_key":"$key","sealed_secret":$sealedSecret,"family_key":"$key"}"""
        fun container(size: Int, version: Byte = 2) =
            "\"" + EncodingUtils.encodeBase64(ByteArray(size).also { it[0] = version }) + "\""

        for (bad in listOf("\"\"", "\"not base64!\"", "null", "7", "{}", container(28), container(29), container(65), container(68), container(67, version = 1))) {
            assertFailsWith<CryptoException.InvalidCiphertextFormat>(bad) { invites.parseQrFrame(frame(bad)) }
        }
        // Well-formed but not authentic: the scan takes it, openSecret refuses it. 66 bytes is an ORATA- key.
        for (size in listOf(66, 67)) {
            val qr = invites.parseQrFrame(frame(container(size)))
            assertFailsWith<CryptoException.IntegrityCheckFailure> { invites.openSecret(qr, key) }
        }
    }

    @Test
    fun the_qr_names_the_family_key() = runTest {
        val invitation = invites.create("Keluarga", "Ayah", UangkuSecretKey.generate(), familyKey)
        assertEquals(FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT, invitation.familyKeyFingerprint)
        val qr = invites.parseQrFrame(invites.qrFrame(invitation, 0))
        assertEquals(FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT, qr.familyKeyFingerprint)
        // Other line breaks in the PEM are the same key.
        val rewrapped = EncodingUtils.decodeBase64(familyKey.publicKeyBase64).decodeToString().trim().replace("\n", "\r\n")
        assertEquals(
            FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT,
            FamilyKeyFingerprint.of(EncodingUtils.encodeBase64(rewrapped.encodeToByteArray())),
        )

        val closed = FamilyKey(familyKey.familyId, 2, familyKey.publicKeyBase64, SecretBytes.wrap(ByteArray(32))).also { it.destroy() }
        assertFailsWith<IllegalArgumentException> { invites.create("Keluarga", "Ayah", null, closed) }
    }

    @Test
    fun a_secret_without_a_valid_family_key_is_refused_at_the_scan() = runTest {
        val frame = invites.qrFrame(invites.create("Keluarga", "Ayah", UangkuSecretKey.generate(), familyKey), 0)
        val field = "\"family_key\":\"${FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT}\""
        assertTrue(frame.contains(field))

        val short = EncodingUtils.encodeBase64(ByteArray(31))
        for (bad in listOf(
            frame.replace(",$field", ""), frame.replace(field, "\"family_key\":\"\""), frame.replace(field, "\"family_key\":null"),
            frame.replace(field, "\"family_key\":\"$short\""), frame.replace(field, "\"family_key\":\"not base64!\""),
        )) {
            assertFailsWith<CryptoException.InvalidCiphertextFormat>(bad) { invites.parseQrFrame(bad) }
        }
    }

    @Test
    fun create_wipes_its_secrets_when_it_fails_or_is_cancelled() = runTest {
        val inviteSecret = ByteArray(32) { 1 }
        val unsealKey = ByteArray(32) { 2 }
        assertFailsWith<CryptoException.InvalidEnvelopeContext> {
            invites.create("not-a-uuid", inviteSecret, unsealKey, "{}", null, FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT)
        }
        assertTrue(inviteSecret.all { it == 0.toByte() })
        assertTrue(unsealKey.all { it == 0.toByte() })

        val cancelledSecret = ByteArray(32) { 1 }
        val cancelledKey = ByteArray(32) { 2 }
        var failure: Throwable? = null
        launch {
            cancel()
            try {
                invites.create(ID, cancelledSecret, cancelledKey, "{}", null, FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT)
            } catch (e: Throwable) {
                failure = e
            }
        }.join()
        assertTrue(failure is CancellationException, "was $failure")
        assertTrue(cancelledSecret.all { it == 0.toByte() })
        assertTrue(cancelledKey.all { it == 0.toByte() })

        val usedSecret = ByteArray(32) { 1 }
        val keptKey = ByteArray(32) { 2 }
        val invitation = invites.create(ID, usedSecret, keptKey, "{}", null, FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT)
        assertTrue(usedSecret.all { it == 0.toByte() })
        assertEquals(EncodingUtils.encodeBase64(ByteArray(32) { 2 }), invitation.unsealKeyBase64)
    }

    @Test
    fun a_time_before_the_epoch_is_refused() = runTest {
        val invitation = invites.create("Keluarga", "Ayah", null, familyKey)
        assertFailsWith<IllegalArgumentException> { invites.code(invitation, -1) }
        assertFailsWith<IllegalArgumentException> { invites.qrFrame(invitation, -1) }
    }

    private companion object {
        const val ID = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"
    }
}
