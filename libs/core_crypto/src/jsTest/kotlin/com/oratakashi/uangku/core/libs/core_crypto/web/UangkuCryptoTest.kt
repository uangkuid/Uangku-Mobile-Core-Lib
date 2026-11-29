package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.support.KdfVectors
import kotlinx.coroutines.await
import kotlinx.coroutines.test.runTest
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

    private val crypto = UangkuCrypto()
    private val iterations = 1000
    private val timeout = 90.seconds

    private suspend fun rejectionOf(promise: Promise<*>): UangkuCryptoError =
        try {
            promise.await()
            fail("expected the promise to reject")
        } catch (e: UangkuCryptoError) {
            e
        }

    @Test
    fun register_login_and_envelope_round_trip() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("correcthorse", null, iterations).await()
        assertTrue(reg.secretKey.startsWith("UANGKU-"))

        val start = crypto.prepareLogin("correcthorse", reg.secretKey, reg.saltBase64, reg.iterations).await()
        assertEquals(reg.authKey, start.authKey, "login authKey must match the registered one")

        val session = crypto.completeLogin(start.preparation, reg.wrappedPrivateKeyBase64).await()
        assertFalse(session.isDestroyed)
        assertTrue(start.preparation.isDestroyed, "completeLogin must consume the preparation")

        val envelope = crypto.sealEnvelope(reg.publicKeyBase64, "Rp150.000 — café").await()
        assertTrue(envelope.contains("\"v\":2"), "envelope must be the v2 {v,ek,ct} JSON")
        assertEquals("Rp150.000 — café", crypto.openEnvelope(session, envelope).await())
        // The registration session holds the same private key.
        assertEquals("Rp150.000 — café", crypto.openEnvelope(reg.session, envelope).await())

        session.destroy()
        reg.session.destroy()
    }

    @Test
    fun wrong_password_rejects_with_integrity_code_and_no_secret_in_message() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("rightpass", null, iterations).await()
        val start = crypto.prepareLogin("wrongpass", reg.secretKey, reg.saltBase64, iterations).await()
        assertNotEquals(reg.authKey, start.authKey)

        val error = rejectionOf(crypto.completeLogin(start.preparation, reg.wrappedPrivateKeyBase64))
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
        val envelope = crypto.sealEnvelope(reg.publicKeyBase64, "x").await()

        reg.session.destroy()
        assertTrue(reg.session.isDestroyed)
        assertEquals("SESSION_DESTROYED", rejectionOf(crypto.openEnvelope(reg.session, envelope)).code)
        assertEquals(
            "SESSION_DESTROYED",
            rejectionOf(crypto.changeCredentials(reg.session, "new", reg.secretKey, iterations)).code,
        )

        val start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        crypto.completeLogin(start.preparation, reg.wrappedPrivateKeyBase64).await().destroy()
        assertEquals(
            "SESSION_DESTROYED",
            rejectionOf(crypto.completeLogin(start.preparation, reg.wrappedPrivateKeyBase64)).code,
            "a consumed preparation cannot be replayed",
        )
    }

    @Test
    fun change_credentials_keeps_data_and_reset_loses_it() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("old", null, iterations).await()
        val envelope = crypto.sealEnvelope(reg.publicKeyBase64, "150000").await()

        val newSk = crypto.generateSecretKey().await()
        val change = crypto.changeCredentials(reg.session, "new", newSk, iterations).await()
        val start = crypto.prepareLogin("new", newSk, change.saltBase64, change.iterations).await()
        assertEquals(change.authKey, start.authKey)
        val session = crypto.completeLogin(start.preparation, change.wrappedPrivateKeyBase64).await()
        assertEquals("150000", crypto.openEnvelope(session, envelope).await())

        val reset = crypto.resetCredentials("brandnew", crypto.generateSecretKey().await(), iterations).await()
        assertNotEquals(reg.publicKeyBase64, reset.publicKeyBase64)
        assertTrue(rejectionOf(crypto.openEnvelope(reset.session, envelope)).code.isNotEmpty())
        listOf(reg.session, change.session, session, reset.session).forEach { it.destroy() }
    }

    @Test
    fun malformed_inputs_map_to_codes() = runTest(timeout = timeout) {
        val reg = crypto.prepareRegistration("pw", null, iterations).await()
        assertEquals(
            "UNSUPPORTED_VERSION",
            rejectionOf(crypto.openEnvelope(reg.session, """{"v":1,"ek":"e","ct":"c"}""")).code,
        )
        assertEquals(
            "INVALID_CIPHERTEXT_FORMAT",
            rejectionOf(crypto.openEnvelope(reg.session, "not json")).code,
        )
        val start = crypto.prepareLogin("pw", reg.secretKey, reg.saltBase64, iterations).await()
        assertEquals(
            "INVALID_CIPHERTEXT_FORMAT",
            rejectionOf(crypto.completeLogin(start.preparation, "AAAA")).code,
        )
        assertEquals(
            "INVALID_SECRET_KEY_FORMAT",
            rejectionOf(crypto.prepareLogin("pw", "not-a-key", reg.saltBase64, iterations)).code,
        )
        reg.session.destroy()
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
        val session = crypto.completeLogin(start.preparation, reg.wrappedPrivateKeyBase64).await()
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
}
