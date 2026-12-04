@file:OptIn(ExperimentalJsExport::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

/**
 * Plain output objects of the web facade. Every field the server needs is a string or number;
 * the secrets the server must never see stay behind the [UnlockedSession] / [LoginPreparation]
 * handles. Constructors are internal, so TypeScript can read these but not forge them.
 */

/** Output of [UangkuCrypto.prepareRegistration] — maps onto `POST /auth/register`. */
@JsExport
class RegistrationResult internal constructor(
    /** The Secret Key (`UANGKU-…`). Show it to the user once; never send it to the server. */
    val secretKey: String,
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val publicKeyBase64: String,
    val wrappedPrivateKeyBase64: String,
    val signPublicKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val session: UnlockedSession,
)

/** Output of [UangkuCrypto.prepareLogin]: send [authKey], keep [preparation] for step 2. */
@JsExport
class LoginStart internal constructor(
    val authKey: String,
    val preparation: LoginPreparation,
)

/** Output of [UangkuCrypto.changeCredentials] — both keypairs (and therefore data) preserved. */
@JsExport
class CredentialChangeResult internal constructor(
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val wrappedPrivateKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val session: UnlockedSession,
)

/**
 * Output of [UangkuCrypto.createCacheKey]: persist [wrappedCacheKeyBase64] (e.g. IndexedDB), keep
 * [cacheKey] in memory for sealing/opening cache chunks.
 */
@JsExport
class CacheKeyResult internal constructor(
    val wrappedCacheKeyBase64: String,
    val cacheKey: CacheKey,
)

/** Output of [UangkuCrypto.resetCredentials] — fresh keypairs, data under the old ones is lost. */
@JsExport
class CredentialResetResult internal constructor(
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val publicKeyBase64: String,
    val wrappedPrivateKeyBase64: String,
    val signPublicKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val session: UnlockedSession,
)

/**
 * Output of [UangkuCrypto.keyFingerprint]. Show [safetyNumber] (12 groups of 5 digits) or render
 * [qrPayload] as a QR code, and compare it with the other person's device out of band.
 */
@JsExport
class KeyFingerprintResult internal constructor(
    val safetyNumber: String,
    val qrPayload: String,
)

/**
 * Input: where an envelope belongs (`docs/encryption.md` §4.3). Build it from the row you asked
 * the server for, never from the envelope. Validated when used: a bad part rejects with
 * `INVALID_ENVELOPE_CONTEXT`.
 */
@JsExport
class EnvelopeContextInput(
    val table: String,
    val recordId: String,
    val field: String,
    val scope: String,
    val revision: Int,
)
