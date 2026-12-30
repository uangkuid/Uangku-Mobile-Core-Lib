package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.support.KdfVectors
import kotlinx.coroutines.await
import kotlinx.coroutines.test.runTest
import org.khronos.webgl.Uint8Array
import org.khronos.webgl.get
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * Exercises the TypeScript-facing facade end to end on WebCrypto. Flow tests run at 1000
 * iterations; byte-identity at 600k is asserted once through the facade (Set A) on top of the
 * commonTest vector gate.
 */
class UangkuCryptoTest {

    private val iterations = 1000
    private val crypto = UangkuCrypto().apply { minimumIterations = iterations }
    private val timeout = 90.seconds

    private val userId = "3f1e2d3c-4b5a-4697-8877-665544332211"
    private val walletId = "5d2c1f0e-3b4a-4f6e-8d7c-9a0b1c2d3e4f"
    private fun amount(revision: Int = 1) = EnvelopeContextInput("wallets", walletId, "amount", walletId, revision)

    private suspend fun rejectionOf(promise: Promise<*>): UangkuCryptoError =
        try {
            promise.await()
            fail("expected the promise to reject")
        } catch (e: UangkuCryptoError) {
            e
        }

    private fun login(start: LoginStart, wrapped: String, publicKey: String, wrappedSign: String, signPublicKey: String) =
        crypto.completeLogin(start.preparation, wrapped, publicKey, wrappedSign, signPublicKey)

    private fun login(start: LoginStart, reg: RegistrationResult) =
        login(start, reg.wrappedPrivateKeyBase64, reg.publicKeyBase64, reg.wrappedSignPrivateKeyBase64, reg.signPublicKeyBase64)

    private fun seal(session: UnlockedSession, text: String, revision: Int = 1) =
        crypto.sealEnvelope(session, userId, session.publicKeyBase64, amount(revision), text)

    private fun open(session: UnlockedSession, envelope: String, signPublicKey: String, revision: Int = 1) =
        crypto.openEnvelope(session, envelope, amount(revision), signPublicKey)

    @Test
    fun register_login_and_envelope_round_trip() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("correcthorse", null, iterations).await()
        assertTrue(reg.secretKey.startsWith("ORATA-"))

        val start = crypto.prepareLogin("correcthorse", reg.secretKey, reg.saltBase64, reg.iterations).await()
        assertEquals(reg.authKey, start.authKey, "login authKey must match the registered one")

        val session = login(start, reg).await()
        assertFalse(session.isDestroyed)
        assertEquals(reg.publicKeyBase64, session.publicKeyBase64)
        assertEquals(reg.signPublicKeyBase64, session.signPublicKeyBase64)
        assertTrue(start.preparation.isDestroyed, "completeLogin must consume the preparation")

        val envelope = seal(session, "Rp150.000 — café").await()
        assertTrue(envelope.contains("\"v\":3"), "envelope must be the signed v3 JSON")
        assertEquals(userId, crypto.envelopeSigner(envelope).await())
        assertEquals("Rp150.000 — café", open(session, envelope, reg.signPublicKeyBase64).await())
        // The registration session holds the same keys.
        assertEquals("Rp150.000 — café", open(reg.session, envelope, reg.signPublicKeyBase64).await())

        session.destroy()
        reg.session.destroy()
    }

    @Test
    fun a_moved_rolled_back_or_forged_envelope_rejects_with_signature_invalid() = runTest(timeout = timeout) {
        val me = crypto.prepareRegistration("me", null, iterations).await()
        val attacker = crypto.prepareRegistration("attacker", null, iterations).await()
        val envelope = seal(me.session, "150000", revision = 2).await()

        assertEquals("SIGNATURE_INVALID", rejectionOf(open(me.session, envelope, me.signPublicKeyBase64, revision = 1)).code)
        val otherRecord = EnvelopeContextInput("wallets", userId, "amount", userId, 2)
        assertEquals(
            "SIGNATURE_INVALID",
            rejectionOf(crypto.openEnvelope(me.session, envelope, otherRecord, me.signPublicKeyBase64)).code,
        )
        // Anyone can encrypt to my key and claim my id, but only I can sign as me.
        val forged = crypto.sealEnvelope(attacker.session, userId, me.publicKeyBase64, amount(2), "999999").await()
        assertEquals("SIGNATURE_INVALID", rejectionOf(open(me.session, forged, me.signPublicKeyBase64, revision = 2)).code)
        assertEquals(
            "INVALID_ENVELOPE_CONTEXT",
            rejectionOf(crypto.openEnvelope(me.session, envelope, EnvelopeContextInput("wallets", "x", "amount", walletId, 2), me.signPublicKeyBase64)).code,
        )
        listOf(me.session, attacker.session).forEach { it.destroy() }
    }

    private fun prf(offset: Int = 1) = Uint8Array(Array(32) { (it + offset).toByte() })

    @Test
    fun passkey_unlock_round_trip_and_error_codes() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("correcthorse", null, iterations).await()
        assertTrue(reg.session.canSealPin)
        val used = prf()
        val sealing = crypto.sealPasskeyUnlock(reg.session, used)
        // Taken over at once, before the promise settles.
        assertTrue((0 until used.length).all { used[it] == 0.toByte() })
        val wraps = sealing.await()
        fun unlock(prfOutput: Uint8Array, publicKey: String = reg.publicKeyBase64) = crypto.openPasskeyUnlock(
            prfOutput, wraps.wrappedPrivateKeyBase64, publicKey, wraps.wrappedSignPrivateKeyBase64, reg.signPublicKeyBase64,
        )

        val envelope = seal(reg.session, "150000").await()
        val session = unlock(prf()).await()
        assertFalse(session.isDestroyed)
        assertFalse(session.canSealPin)
        assertEquals("150000", open(session, envelope, session.signPublicKeyBase64).await())

        val secret = EncodingUtils.encodeBase64(ByteArray(32) { it.toByte() })
        assertEquals("INVALID_ARGUMENT", rejectionOf(crypto.sealPinUnlock(session, "123456", secret)).code)
        assertEquals("INTEGRITY_CHECK_FAILURE", rejectionOf(unlock(prf(offset = 2))).code)
        val other = crypto.prepareRegistration("other", null, iterations).await()
        assertEquals("KEY_MISMATCH", rejectionOf(unlock(prf(), other.publicKeyBase64)).code)
        assertEquals("INVALID_ARGUMENT", rejectionOf(unlock(Uint8Array(31))).code)
        assertEquals("INVALID_ARGUMENT", rejectionOf(crypto.sealPasskeyUnlock(session, used)).code)

        session.destroy()
        assertTrue(session.isDestroyed)
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.sealPasskeyUnlock(session, prf())).code)
        reg.session.destroy()
        assertFalse(reg.session.canSealPin)
    }

    @Test
    fun set_g_opens_through_the_facade() = runTest(timeout = timeout) {
        val input = crypto.passkeyPrfInput
        assertEquals(KdfVectors.setGPrfInput, ByteArray(input.length) { input[it] }.decodeToString())

        val prfOutput = Uint8Array(EncodingUtils.decodeHex(KdfVectors.setGPrfOutputHex).toTypedArray())
        val session = crypto.openPasskeyUnlock(
            prfOutput, KdfVectors.setGPasskeyWrappedPrivateKey, KdfVectors.setGPublicKeyB64,
            KdfVectors.setGPasskeyWrappedSignPrivateKey, KdfVectors.setGSignPublicKeyB64,
        ).await()
        assertEquals(KdfVectors.setGPublicKeyB64, session.publicKeyBase64)
        session.destroy()
    }

    @Test
    fun pin_unlock_round_trip_and_error_codes() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("correcthorse", null, iterations).await()
        val secret = EncodingUtils.encodeBase64(ByteArray(32) { it.toByte() })
        fun unlock(blob: String, pin: String) = crypto.openPinUnlock(
            blob, pin, secret,
            reg.wrappedPrivateKeyBase64, reg.publicKeyBase64, reg.wrappedSignPrivateKeyBase64, reg.signPublicKeyBase64,
        )

        val blob = crypto.sealPinUnlock(reg.session, "123456", secret).await()
        val envelope = seal(reg.session, "150000").await()
        reg.session.destroy()

        val session = unlock(blob, "123456").await()
        assertEquals("150000", open(session, envelope, session.signPublicKeyBase64).await())

        assertEquals("INTEGRITY_CHECK_FAILURE", rejectionOf(unlock(blob, "654321")).code)
        assertEquals("INVALID_CIPHERTEXT_FORMAT", rejectionOf(unlock("broken", "123456")).code)
        assertEquals("INVALID_ARGUMENT", rejectionOf(unlock(blob, "12345")).code)
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.sealPinUnlock(reg.session, "123456", secret)).code)
        session.destroy()
    }

    @Test
    fun wrong_password_rejects_with_integrity_code_and_no_secret_in_message() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("rightpass", null, iterations).await()
        val start = crypto.prepareLogin("wrongpass", reg.secretKey, reg.saltBase64, iterations).await()
        assertNotEquals(reg.authKey, start.authKey)

        val error = rejectionOf(login(start, reg))
        assertEquals("INTEGRITY_CHECK_FAILURE", error.code)
        assertTrue(js("error instanceof Error") as Boolean, "must reject with a real JS Error")
        val message = error.message.orEmpty()
        assertFalse(message.contains("wrongpass") || message.contains(reg.secretKey))
        assertTrue(start.preparation.isDestroyed, "a failed completeLogin still consumes the preparation")
        reg.session.destroy()
    }

    @Test
    fun destroyed_handles_are_rejected() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("pw", null, iterations).await()
        val envelope = seal(reg.session, "x").await()

        reg.session.destroy()
        assertTrue(reg.session.isDestroyed)
        assertEquals("SESSION_DESTROYED", rejectionOf(open(reg.session, envelope, reg.signPublicKeyBase64)).code)
        assertEquals("SESSION_DESTROYED", rejectionOf(seal(reg.session, "y")).code)
        assertEquals(
            "SESSION_DESTROYED",
            rejectionOf(crypto.changeCredentials(reg.session, "new", reg.secretKey, iterations)).code,
        )

        val start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        login(start, reg).await().destroy()
        assertEquals(
            "SESSION_DESTROYED",
            rejectionOf(login(start, reg)).code,
            "a consumed preparation cannot be replayed",
        )
    }

    @Test
    fun change_credentials_keeps_data_and_reset_loses_it() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("old", null, iterations).await()
        val envelope = seal(reg.session, "150000").await()

        val newSk = crypto.generateSecretKey().await()
        val change = crypto.changeCredentials(reg.session, "new", newSk, iterations).await()
        val start = crypto.prepareLogin("new", newSk, change.saltBase64, change.iterations).await()
        assertEquals(change.authKey, start.authKey)
        val session = login(
            start, change.wrappedPrivateKeyBase64, reg.publicKeyBase64,
            change.wrappedSignPrivateKeyBase64, reg.signPublicKeyBase64,
        ).await()
        assertEquals("150000", open(session, envelope, reg.signPublicKeyBase64).await())

        val reset = crypto.resetCredentials("brandnew", crypto.generateSecretKey().await(), iterations).await()
        assertNotEquals(reg.publicKeyBase64, reset.publicKeyBase64)
        assertNotEquals(reg.signPublicKeyBase64, reset.signPublicKeyBase64)
        assertTrue(rejectionOf(open(reset.session, envelope, reg.signPublicKeyBase64)).code.isNotEmpty())
        listOf(reg.session, change.session, session, reset.session).forEach { it.destroy() }
    }

    @Test
    fun malformed_inputs_map_to_codes() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("pw", null, iterations).await()
        for (old in listOf("""{"v":1,"ek":"e","ct":"c"}""", """{"v":2,"ek":"e","ct":"c"}""")) {
            assertEquals("UNSUPPORTED_VERSION", rejectionOf(open(reg.session, old, reg.signPublicKeyBase64)).code)
        }
        assertEquals("INVALID_CIPHERTEXT_FORMAT", rejectionOf(open(reg.session, "not json", reg.signPublicKeyBase64)).code)
        val start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        assertEquals(
            "INVALID_CIPHERTEXT_FORMAT",
            rejectionOf(login(start, "AAAA", reg.publicKeyBase64, reg.wrappedSignPrivateKeyBase64, reg.signPublicKeyBase64)).code,
        )
        assertEquals(
            "INVALID_SECRET_KEY_FORMAT",
            rejectionOf(crypto.prepareLogin("pw", "not-a-key", reg.saltBase64, iterations)).code,
        )
        assertEquals(
            "WEAK_KDF_PARAMETERS",
            rejectionOf(crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations - 1)).code,
            "a server must not be able to lower the iteration count",
        )
        reg.session.destroy()
    }

    @Test
    fun zero_revision_is_rejected_by_envelope_operations() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("pw", null, iterations).await()
        try {
            val envelope = seal(reg.session, "150000").await()

            assertEquals("INVALID_ENVELOPE_CONTEXT", rejectionOf(seal(reg.session, "150000", 0)).code)
            assertEquals(
                "INVALID_ENVELOPE_CONTEXT",
                rejectionOf(open(reg.session, envelope, reg.signPublicKeyBase64, revision = 0)).code,
            )
        } finally {
            reg.session.destroy()
        }
    }

    @Test
    fun cache_key_seals_chunks_and_survives_a_simulated_reload() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("pw", null, iterations).await()
        val created = crypto.createCacheKey(reg.session).await()
        val chunkJson = """{"chunkId":"2026-11","rows":[{"note":"Kopi ☕ café","amount":25000}]}"""
        val sealed = crypto.sealCacheChunk(created.cacheKey, chunkJson).await()
        created.cacheKey.destroy()
        reg.session.destroy()

        // "Reload": log in again from the persisted pieces, then reopen the stored wrapped key.
        val start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        val session = login(start, reg).await()
        val cacheKey = crypto.openCacheKey(session, created.wrappedCacheKeyBase64).await()
        assertEquals(chunkJson, crypto.openCacheChunk(cacheKey, sealed).await())

        assertEquals(
            "INTEGRITY_CHECK_FAILURE",
            rejectionOf(crypto.openCacheChunk(cacheKey, sealed.dropLast(4) + "AAA=")).code,
            "a tampered chunk must not open",
        )
        cacheKey.destroy()
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.openCacheChunk(cacheKey, sealed)).code)
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.sealCacheChunk(cacheKey, "x")).code)
        session.destroy()
    }

    @Test
    fun cache_key_of_another_account_is_rejected_and_rewrap_follows_credential_change() = runTest(timeout = timeout) {
        val a = crypto.prepareRegistration("a", null, iterations).await()
        val b = crypto.prepareRegistration("b", null, iterations).await()
        val created = crypto.createCacheKey(a.session).await()
        assertEquals(
            "INTEGRITY_CHECK_FAILURE",
            rejectionOf(crypto.openCacheKey(b.session, created.wrappedCacheKeyBase64)).code,
        )

        val sealed = crypto.sealCacheChunk(created.cacheKey, "data").await()
        val change = crypto.changeCredentials(a.session, "a2", crypto.generateSecretKey().await(), iterations).await()
        val rewrapped = crypto.rewrapCacheKey(created.cacheKey, change.session).await()
        val reopened = crypto.openCacheKey(change.session, rewrapped).await()
        assertEquals("data", crypto.openCacheChunk(reopened, sealed).await())
        listOf(a.session, b.session, change.session).forEach { it.destroy() }
        listOf(created.cacheKey, reopened).forEach { it.destroy() }
    }

    @Test
    fun swapped_public_keys_reject_with_key_mismatch() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("pw", null, iterations).await()
        val other = crypto.prepareRegistration("other", null, iterations).await()

        var start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        assertEquals(
            "KEY_MISMATCH",
            rejectionOf(login(start, reg.wrappedPrivateKeyBase64, other.publicKeyBase64, reg.wrappedSignPrivateKeyBase64, reg.signPublicKeyBase64)).code,
        )
        assertTrue(start.preparation.isDestroyed)

        start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        assertEquals(
            "KEY_MISMATCH",
            rejectionOf(login(start, reg.wrappedPrivateKeyBase64, reg.publicKeyBase64, reg.wrappedSignPrivateKeyBase64, other.signPublicKeyBase64)).code,
        )
        listOf(reg.session, other.session).forEach { it.destroy() }
    }

    @Test
    fun the_default_floor_refuses_weak_iteration_counts() = runTest(timeout = timeout) {
        val strict = UangkuCrypto()
        assertEquals(
            "WEAK_KDF_PARAMETERS",
            rejectionOf(strict.prepareLogin("pw", strict.generateSecretKey().await(), "AAAAAAAAAAAAAAAAAAAAAA==", 100_000)).code,
        )
    }

    @Test
    fun key_fingerprint_covers_both_keys_and_distinguishes_accounts() = runTest(timeout = timeout) {
        val a = crypto.prepareRegistration("a", null, iterations).await()
        val b = crypto.prepareRegistration("b", null, iterations).await()
        val fa = crypto.keyFingerprint(a.publicKeyBase64, a.signPublicKeyBase64).await()
        assertEquals(fa.safetyNumber, crypto.keyFingerprint(a.publicKeyBase64, a.signPublicKeyBase64).await().safetyNumber)
        assertTrue(Regex("""^(\d{5} ){11}\d{5}$""").matches(fa.safetyNumber), fa.safetyNumber)
        assertTrue(fa.qrPayload.startsWith("uangku-fp-v1:"))
        // Same encryption key, someone else's signing key: a different identity.
        assertNotEquals(fa.safetyNumber, crypto.keyFingerprint(a.publicKeyBase64, b.signPublicKeyBase64).await().safetyNumber)
        assertNotEquals(fa.safetyNumber, crypto.keyFingerprint(b.publicKeyBase64, b.signPublicKeyBase64).await().safetyNumber)
        assertEquals(
            "DECRYPTION_FAILURE",
            rejectionOf(crypto.keyFingerprint(KdfVectors.setDPublicKeyB64.drop(8), a.signPublicKeyBase64)).code,
        )
        // The signing key is required and must be a P-256 SPKI: missing, non-base64 and
        // malformed DER all reject the same way, never as an RSA-only fingerprint.
        listOf("", "not base64!", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=").forEach { bad ->
            assertEquals("DECRYPTION_FAILURE", rejectionOf(crypto.keyFingerprint(a.publicKeyBase64, bad)).code, bad)
        }
        listOf(a.session, b.session).forEach { it.destroy() }
    }

    /** The facade path itself is byte-identical with the backend at the real 600k iterations. */
    @Test
    fun facade_reproduces_set_a_auth_key() = runTest(timeout = timeout) {
        val case = KdfVectors.setACase("ascii_baseline")
        val password = EncodingUtils.decodeHex(case.passwordHex).decodeToString()
        assertEquals(case.iterations, crypto.defaultKdfIterations, "default must be the contract's 600k")
        val start = crypto.prepareLogin(password, case.secretKey, case.saltB64, case.iterations).await()
        assertEquals(case.authKey, start.authKey)
        start.preparation.destroy()
    }

    @Test
    fun reseal_envelope_verifies_with_a_retained_key_and_signs_anew() = runTest(timeout = timeout) {
        val me = crypto.prepareRegistration("correcthorse", null, iterations).await().session
        // The writer's account before their password reset.
        val oldWriter = crypto.prepareRegistration("oldwriter", null, iterations).await().session

        // The old writer's envelope, sealed to me.
        val envelope = crypto.sealEnvelope(oldWriter, userId, me.publicKeyBase64, amount(1), "150000").await()

        val resealed = crypto.resealEnvelope(
            me, userId, envelope, amount(1), arrayOf(oldWriter.signPublicKeyBase64), me.publicKeyBase64, amount(2),
        ).await()
        assertEquals("150000", open(me, resealed, me.signPublicKeyBase64, 2).await())

        assertEquals(
            "SIGNATURE_INVALID",
            rejectionOf(crypto.resealEnvelope(me, userId, envelope, amount(1), arrayOf(me.signPublicKeyBase64), me.publicKeyBase64, amount(2))).code,
        )
        assertEquals(
            "INVALID_ENVELOPE_CONTEXT",
            rejectionOf(crypto.resealEnvelope(me, userId, envelope, amount(2), arrayOf(oldWriter.signPublicKeyBase64), me.publicKeyBase64, amount(1))).code,
        )
    }

    @Test
    fun family_key_is_created_granted_to_a_verified_member_opened_and_rotated() = runTest(timeout = timeout) {
        val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
        val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
        val owner = crypto.prepareRegistration("owner", null, iterations).await().session
        val member = crypto.prepareRegistration("member", null, iterations).await().session

        val created = crypto.createFamilyKey(owner, userId, familyId).await()
        assertEquals(1, created.keyVersion)
        assertEquals(created.publicKeyBase64, created.familyKey.publicKeyBase64)
        assertEquals(userId, crypto.envelopeSigner(created.wrappedPrivateKey).await())
        val reopened = crypto.openFamilyKey(
            owner, userId, familyId, 1, created.publicKeyBase64, created.wrappedPrivateKey, arrayOf(owner.signPublicKeyBase64),
        ).await()
        assertEquals(familyId, reopened.familyId)

        val number = crypto.keyFingerprint(member.publicKeyBase64, member.signPublicKeyBase64).await().safetyNumber
        val verified = FamilyMemberInput(memberId, member.publicKeyBase64, member.signPublicKeyBase64, number)
        val granted = crypto.grantFamilyKey(owner, userId, created.familyKey, verified).await()
        assertEquals(memberId, granted.userId)
        assertEquals(member.publicKeyBase64, granted.recipientPublicKeyBase64)
        val memberKey = crypto.openFamilyKey(
            member, memberId, familyId, 1, created.publicKeyBase64, granted.wrappedPrivateKey, arrayOf(owner.signPublicKeyBase64),
        ).await()

        // Family data: sealed to the family key by one member, opened by another.
        val name = EnvelopeContextInput("families", familyId, "name", familyId, 1)
        val sealedName = crypto.sealEnvelope(owner, userId, created.familyKey.publicKeyBase64, name, "Keluarga").await()
        assertEquals("Keluarga", crypto.openFamilyEnvelope(memberKey, sealedName, name, owner.signPublicKeyBase64).await())
        val next = EnvelopeContextInput("families", familyId, "name", familyId, 2)
        val resealed = crypto.resealFamilyEnvelope(
            member, memberId, memberKey, sealedName, name, arrayOf(owner.signPublicKeyBase64), next,
        ).await()
        assertEquals("Keluarga", crypto.openFamilyEnvelope(created.familyKey, resealed, next, member.signPublicKeyBase64).await())

        // Not verified, or a key the server swapped in: nothing is wrapped.
        val unverified = FamilyMemberInput(memberId, member.publicKeyBase64, member.signPublicKeyBase64, null)
        assertEquals("UNTRUSTED_KEY", rejectionOf(crypto.grantFamilyKey(owner, userId, created.familyKey, unverified)).code)
        val swapped = FamilyMemberInput(memberId, owner.publicKeyBase64, owner.signPublicKeyBase64, number)
        assertEquals("UNTRUSTED_KEY", rejectionOf(crypto.grantFamilyKey(owner, userId, created.familyKey, swapped)).code)
        // A family public key that is not the family's.
        assertEquals(
            "KEY_MISMATCH",
            rejectionOf(
                crypto.openFamilyKey(
                    member, memberId, familyId, 1, member.publicKeyBase64, granted.wrappedPrivateKey, arrayOf(owner.signPublicKeyBase64),
                ),
            ).code,
        )

        val self = FamilyMemberInput(userId, owner.publicKeyBase64, owner.signPublicKeyBase64, number)
        assertEquals("INVALID_ARGUMENT", rejectionOf(crypto.rotateFamilyKey(owner, userId, created.familyKey, arrayOf(self))).code)
        val rotated = crypto.rotateFamilyKey(owner, userId, created.familyKey, arrayOf(verified)).await()
        assertEquals(2, rotated.keyVersion)
        assertEquals(listOf(userId, memberId), rotated.memberKeys.map { it.userId })
        crypto.openFamilyKey(
            member, memberId, familyId, 2, rotated.publicKeyBase64, rotated.memberKeys[1].wrappedPrivateKey,
            arrayOf(owner.signPublicKeyBase64),
        ).await()

        // The rotation moves the family name to the new key at the next revision.
        val moved = crypto.rekeyFamilyEnvelope(
            owner, userId, created.familyKey, rotated.familyKey, sealedName, name, arrayOf(owner.signPublicKeyBase64), next,
        ).await()
        assertEquals("Keluarga", crypto.openFamilyEnvelope(rotated.familyKey, moved, next, owner.signPublicKeyBase64).await())
        assertEquals(
            "SIGNATURE_INVALID",
            rejectionOf(
                crypto.rekeyFamilyEnvelope(
                    owner, userId, created.familyKey, rotated.familyKey, sealedName, name, arrayOf(member.signPublicKeyBase64), next,
                ),
            ).code,
        )
        assertEquals(
            "INVALID_ARGUMENT",
            rejectionOf(
                crypto.rekeyFamilyEnvelope(
                    owner, userId, rotated.familyKey, created.familyKey, sealedName, name, arrayOf(owner.signPublicKeyBase64), next,
                ),
            ).code,
        )

        memberKey.destroy()
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.openFamilyEnvelope(memberKey, sealedName, name, owner.signPublicKeyBase64)).code)
    }

    @Test
    fun family_secret_key_lets_a_member_open_the_key_and_survives_rotation() = runTest(timeout = timeout) {
        val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
        val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
        val owner = crypto.prepareRegistration("owner", null, iterations).await().session
        val member = crypto.prepareRegistration("member", null, iterations).await().session
        val created = crypto.createFamilyKey(owner, userId, familyId).await()
        val secretKey = crypto.generateSecretKey().await()

        val wrap = crypto.sealFamilySecret(owner, userId, created.familyKey, secretKey, 1).await()
        assertEquals(1, wrap.keyVersion)
        assertEquals(1, wrap.secretGeneration)
        assertEquals(userId, crypto.envelopeSigner(wrap.secretKek).await())

        val granted = crypto.selfGrantFamilyKey(
            member, memberId, familyId, 1, 1, created.publicKeyBase64, wrap.secretWrappedPrivateKey, secretKey, null,
        ).await()
        assertEquals(member.publicKeyBase64, granted.ownMemberKey.recipientPublicKeyBase64)
        val reopened = crypto.openFamilyKey(
            member, memberId, familyId, 1, created.publicKeyBase64, granted.ownMemberKey.wrappedPrivateKey,
            arrayOf(member.signPublicKeyBase64),
        ).await()
        val name = EnvelopeContextInput("families", familyId, "name", familyId, 1)
        val sealedName = crypto.sealEnvelope(owner, userId, created.publicKeyBase64, name, "Keluarga").await()
        assertEquals("Keluarga", crypto.openFamilyEnvelope(reopened, sealedName, name, owner.signPublicKeyBase64).await())

        val wrongSecret = crypto.generateSecretKey().await()
        assertEquals(
            "INTEGRITY_CHECK_FAILURE",
            rejectionOf(
                crypto.selfGrantFamilyKey(member, memberId, familyId, 1, 1, created.publicKeyBase64, wrap.secretWrappedPrivateKey, wrongSecret, null),
            ).code,
        )
        assertEquals(
            "KEY_MISMATCH",
            rejectionOf(
                crypto.selfGrantFamilyKey(member, memberId, familyId, 1, 1, member.publicKeyBase64, wrap.secretWrappedPrivateKey, secretKey, null),
            ).code,
        )

        // The rotating admin carries the secret through secret_kek, without typing it.
        val fromKek = FamilySecretInput(1, wrap.secretWrappedPrivateKey, wrap.secretKek, arrayOf(owner.signPublicKeyBase64), null)
        val rotated = crypto.rotateFamilyKeyWithSecret(owner, userId, created.familyKey, emptyArray(), fromKek).await()
        val next = rotated.secretWrap ?: fail("a family with a Secret Key gets a secret wrap")
        assertEquals(2, next.keyVersion)
        crypto.selfGrantFamilyKey(
            member, memberId, familyId, 2, 1, rotated.publicKeyBase64, next.secretWrappedPrivateKey, secretKey, null,
        ).await()

        // The Secret Key changed before the commit: the same candidate is resealed, from secret_kek alone.
        val newSecretKey = crypto.generateSecretKey().await()
        val changed = crypto.sealFamilySecret(owner, userId, created.familyKey, newSecretKey, 2).await()
        val changedKek = FamilySecretInput(
            2, changed.secretWrappedPrivateKey, changed.secretKek, arrayOf(owner.signPublicKeyBase64), null,
        )
        val resealed = crypto.resealFamilySecret(owner, userId, created.familyKey, rotated.familyKey, changedKek).await()
        assertEquals(2, resealed.keyVersion)
        assertEquals(2, resealed.secretGeneration)
        crypto.selfGrantFamilyKey(
            member, memberId, familyId, 2, 2, rotated.publicKeyBase64, resealed.secretWrappedPrivateKey, newSecretKey, null,
        ).await()
        val typedOld = FamilySecretInput(2, changed.secretWrappedPrivateKey, null, emptyArray(), secretKey)
        assertEquals(
            "INTEGRITY_CHECK_FAILURE",
            rejectionOf(crypto.resealFamilySecret(owner, userId, created.familyKey, rotated.familyKey, typedOld)).code,
        )

        val typedWrong = FamilySecretInput(1, wrap.secretWrappedPrivateKey, null, emptyArray(), wrongSecret)
        assertEquals(
            "INTEGRITY_CHECK_FAILURE",
            rejectionOf(crypto.rotateFamilyKeyWithSecret(owner, userId, created.familyKey, emptyArray(), typedWrong)).code,
        )
        val both = FamilySecretInput(1, wrap.secretWrappedPrivateKey, wrap.secretKek, arrayOf(owner.signPublicKeyBase64), secretKey)
        assertEquals(
            "INVALID_ARGUMENT",
            rejectionOf(crypto.rotateFamilyKeyWithSecret(owner, userId, created.familyKey, emptyArray(), both)).code,
        )
    }

    @Test
    fun a_rotation_replaces_the_secret_key_and_checks_who_signed_a_name() = runTest(timeout = timeout) {
        val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
        val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
        val owner = crypto.prepareRegistration("owner", null, iterations).await().session
        val member = crypto.prepareRegistration("member", null, iterations).await().session
        val created = crypto.createFamilyKey(owner, userId, familyId).await()
        val oldSecretKey = crypto.generateSecretKey().await()

        val rotated = crypto.rotateFamilyKeyWithNewSecret(owner, userId, created.familyKey, emptyArray(), 1).await()
        val newSecretKey = rotated.newSecretKey ?: fail("the new Secret Key is returned")
        val wrap = rotated.secretWrap ?: fail("the new key is sealed under it")
        assertEquals(2, wrap.keyVersion)
        assertEquals(2, wrap.secretGeneration)
        crypto.selfGrantFamilyKey(
            member, memberId, familyId, 2, 2, rotated.publicKeyBase64, wrap.secretWrappedPrivateKey, newSecretKey, null,
        ).await()
        assertEquals(
            "INTEGRITY_CHECK_FAILURE",
            rejectionOf(
                crypto.selfGrantFamilyKey(
                    member, memberId, familyId, 2, 2, rotated.publicKeyBase64, wrap.secretWrappedPrivateKey, oldSecretKey, null,
                ),
            ).code,
        )

        val context = EnvelopeContextInput("family_members", memberId, "display_name", familyId, 1)
        val next = EnvelopeContextInput("family_members", memberId, "display_name", familyId, 2)
        val name = crypto.sealEnvelope(member, memberId, created.publicKeyBase64, context, "Ibu Sari").await()
        val memberKeys = arrayOf(member.signPublicKeyBase64)
        val ownerKeys = arrayOf(owner.signPublicKeyBase64)
        assertEquals("Ibu Sari", crypto.openFamilyMemberName(created.familyKey, memberId, 1, name, arrayOf(userId), memberKeys).await())
        // The member's own envelope is not a name for someone else's row, and the generic calls take no names.
        assertEquals(null, crypto.openFamilyMemberName(created.familyKey, userId, 1, name, arrayOf(userId), memberKeys).await())
        listOf(
            crypto.openFamilyEnvelope(created.familyKey, name, context, member.signPublicKeyBase64),
            crypto.resealFamilyEnvelope(owner, userId, created.familyKey, name, context, memberKeys, next),
            crypto.rekeyFamilyEnvelope(owner, userId, created.familyKey, rotated.familyKey, name, context, memberKeys, next),
        ).forEach { assertEquals("INVALID_ARGUMENT", rejectionOf(it).code) }

        val moved = crypto.rekeyFamilyMemberName(
            owner, userId, created.familyKey, rotated.familyKey, memberId, 1, name, arrayOf(userId), memberKeys,
        ).await()
        assertEquals("Ibu Sari", crypto.openFamilyMemberName(rotated.familyKey, memberId, 2, moved, arrayOf(userId), ownerKeys).await())

        // Signed by the owner, who is no longer an admin: hidden, and blanked by the rotation.
        val byOwner = crypto.sealEnvelope(owner, userId, created.publicKeyBase64, context, "Ibu Sari").await()
        assertEquals(null, crypto.openFamilyMemberName(created.familyKey, memberId, 1, byOwner, emptyArray(), ownerKeys).await())
        val blank = crypto.rekeyFamilyMemberName(
            owner, userId, created.familyKey, rotated.familyKey, memberId, 1, byOwner, emptyArray(), ownerKeys,
        ).await()
        assertEquals(null, crypto.openFamilyMemberName(rotated.familyKey, memberId, 2, blank, arrayOf(userId), ownerKeys).await())
    }

    @Test
    fun family_invite_qr_carries_the_code_preview_and_secret() = runTest(timeout = timeout) {
        val secretKey = crypto.generateSecretKey().await()
        val owner = crypto.prepareRegistration("owner", null, iterations).await().session
        val member = crypto.prepareRegistration("member", null, iterations).await().session
        val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
        val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
        val created = crypto.createFamilyKey(owner, userId, familyId).await()
        val invite = crypto.createFamilyInvite("Keluarga", "Ayah", secretKey, created.familyKey).await()
        val now = 1_765_000_020.0 // the start of a 30-second step
        val code = crypto.familyInviteCode(invite, now).await()
        assertEquals(code, crypto.familyInviteCode(invite, now + 29.9).await())

        val qr = crypto.parseFamilyInviteQr(crypto.familyInviteQrFrame(invite, now).await()).await()
        assertEquals(invite.id, qr.id)
        assertEquals(code, qr.code)
        assertTrue(qr.hasSecretKey)
        val preview = crypto.openFamilyInvitePreview(qr, invite.sealedPreview).await()
        assertEquals("Keluarga", preview.familyName)
        assertEquals("Ayah", preview.inviterName)
        assertEquals(secretKey, crypto.openFamilyInviteSecret(qr, invite.unsealKeyBase64).await())

        // The joiner takes only the family key the QR named.
        val wrap = crypto.sealFamilySecret(owner, userId, created.familyKey, secretKey, 1).await()
        val fingerprint = qr.familyKeyFingerprint ?: fail("a QR with a secret names the family key")
        crypto.selfGrantFamilyKey(
            member, memberId, familyId, 1, 1, created.publicKeyBase64, wrap.secretWrappedPrivateKey, secretKey, fingerprint,
        ).await()
        val forged = crypto.createFamilyKey(owner, userId, familyId).await()
        val forgedWrap = crypto.sealFamilySecret(owner, userId, forged.familyKey, secretKey, 1).await()
        assertEquals(
            "UNTRUSTED_KEY",
            rejectionOf(
                crypto.selfGrantFamilyKey(
                    member, memberId, familyId, 1, 1, forged.publicKeyBase64, forgedWrap.secretWrappedPrivateKey, secretKey, fingerprint,
                ),
            ).code,
        )

        assertEquals("1100ABCD", crypto.normalizeFamilyInviteCode(" il-o0 abcd "))
        assertEquals(null, crypto.normalizeFamilyInviteCode("ABCDEFGU"))
        assertEquals("INVALID_CIPHERTEXT_FORMAT", rejectionOf(crypto.parseFamilyInviteQr("{}")).code)

        invite.destroy()
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.familyInviteCode(invite, now)).code)
    }
}
