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
    val session: UnlockedSession,
)

/** Output of [UangkuCrypto.prepareLogin]: send [authKey], keep [preparation] for step 2. */
@JsExport
class LoginStart internal constructor(
    val authKey: String,
    val preparation: LoginPreparation,
)

/** Output of [UangkuCrypto.changeCredentials] — keypair (and therefore data) preserved. */
@JsExport
class CredentialChangeResult internal constructor(
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val wrappedPrivateKeyBase64: String,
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

/** Output of [UangkuCrypto.resetCredentials] — fresh keypair, data under the old one is lost. */
@JsExport
class CredentialResetResult internal constructor(
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val publicKeyBase64: String,
    val wrappedPrivateKeyBase64: String,
    val session: UnlockedSession,
)
