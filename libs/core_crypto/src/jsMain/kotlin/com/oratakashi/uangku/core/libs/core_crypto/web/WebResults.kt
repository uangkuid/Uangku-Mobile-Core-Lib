@file:OptIn(ExperimentalJsExport::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

/**
 * Plain output objects of the web facade. Every field the server needs is a string or number;
 * the secrets the server must never see stay behind the [UnlockedSession] / [LoginPreparation]
 * handles. Constructors are internal, so TypeScript can read these but not forge them.
 *
 * Field names map onto the API (`docs/encryption.md`): `saltBase64` → `salt`, `authKey` →
 * `auth_key`, `publicKeyBase64` → `public_key`, and so on.
 */

/** Output of [UangkuCrypto.prepareRegistration] — maps onto `POST /auth/register`. */
@JsExport
class RegistrationResult internal constructor(
    /** The Secret Key (`UANGKU-…`). Show it to the user once; never send it to the server. */
    val secretKey: String,
    /** Send as `salt`: base64 of the 16 random KDF salt bytes. */
    val saltBase64: String,
    /** Send as `iterations`: the PBKDF2 iteration count used (600 000). */
    val iterations: Int,
    /** Send as `auth_key`: the login verifier. Not a key to any data. */
    val authKey: String,
    /** Send as `public_key`: base64 of the PEM SPKI RSA-4096 encryption key. */
    val publicKeyBase64: String,
    /** Send as `wrapped_private_key`: base64 AES-GCM container (`iv‖ciphertext‖tag`) under the unlock key. */
    val wrappedPrivateKeyBase64: String,
    /** Send as `sign_public_key`: base64 of the ECDSA P-256 public key as SPKI DER. */
    val signPublicKeyBase64: String,
    /** Send as `wrapped_sign_private_key`: base64 AES-GCM container under the unlock key. */
    val wrappedSignPrivateKeyBase64: String,
    /** The already unlocked account; keep it in memory only. */
    val session: UnlockedSession,
)

/** Output of [UangkuCrypto.prepareLogin]: send [authKey], keep [preparation] for step 2. */
@JsExport
class LoginStart internal constructor(
    /** Send as `auth_key` to `POST /auth/login`. */
    val authKey: String,
    /** Opaque handle for `completeLogin`; holds the unlock key, never persist or send it. */
    val preparation: LoginPreparation,
)

/**
 * Output of [UangkuCrypto.changeCredentials] — both keypairs (and therefore data) preserved, so
 * there is no public key to send: only the new salt, verifier and re-wrapped private keys.
 */
@JsExport
class CredentialChangeResult internal constructor(
    /** Send as `salt`: the new base64 16-byte KDF salt. */
    val saltBase64: String,
    /** Send as `iterations`. */
    val iterations: Int,
    /** Send as `auth_key`: the new login verifier. */
    val authKey: String,
    /** Send as `wrapped_private_key`: the same RSA private key, re-wrapped under the new unlock key. */
    val wrappedPrivateKeyBase64: String,
    /** Send as `wrapped_sign_private_key`: the same signing key, re-wrapped under the new unlock key. */
    val wrappedSignPrivateKeyBase64: String,
    /** The account unlocked with the new credentials; replaces the previous session. */
    val session: UnlockedSession,
)

/**
 * Output of [UangkuCrypto.createCacheKey]: persist [wrappedCacheKeyBase64] (e.g. IndexedDB), keep
 * [cacheKey] in memory for sealing/opening cache chunks.
 */
@JsExport
class CacheKeyResult internal constructor(
    /** Persist locally (never send to the server): base64 AES-GCM container under the unlock key. */
    val wrappedCacheKeyBase64: String,
    /** The unwrapped cache key; memory only. */
    val cacheKey: CacheKey,
)

/**
 * Output of [UangkuCrypto.resetCredentials] — fresh keypairs, data under the old ones is lost.
 * Every field is sent as for registration; the old public keys must be forgotten by everyone who
 * pinned them (their fingerprint changes).
 */
@JsExport
class CredentialResetResult internal constructor(
    /** Send as `salt`: base64 of the new 16-byte KDF salt. */
    val saltBase64: String,
    /** Send as `iterations`. */
    val iterations: Int,
    /** Send as `auth_key`. */
    val authKey: String,
    /** Send as `public_key`: base64 PEM SPKI of the NEW RSA key. */
    val publicKeyBase64: String,
    /** Send as `wrapped_private_key`: base64 AES-GCM container under the new unlock key. */
    val wrappedPrivateKeyBase64: String,
    /** Send as `sign_public_key`: base64 SPKI DER of the NEW ECDSA P-256 key. */
    val signPublicKeyBase64: String,
    /** Send as `wrapped_sign_private_key`: base64 AES-GCM container under the new unlock key. */
    val wrappedSignPrivateKeyBase64: String,
    /** The account unlocked with the new keys. */
    val session: UnlockedSession,
)

/**
 * Output of [UangkuCrypto.keyFingerprint]. Show [safetyNumber] (12 groups of 5 digits) or render
 * [qrPayload] as a QR code, and compare it with the other person's device out of band.
 */
@JsExport
class KeyFingerprintResult internal constructor(
    /** 12 space-separated groups of 5 digits, for reading aloud or side-by-side comparison. */
    val safetyNumber: String,
    /** `uangku-fp-v1:` + base64 of the 64-byte digest; render as a QR code. */
    val qrPayload: String,
)

/**
 * Input: where an envelope belongs (`docs/encryption.md` §4.3). Build it from the row you asked
 * the server for, never from the envelope. Validated when used: a bad part rejects with
 * `INVALID_ENVELOPE_CONTEXT`.
 */
@JsExport
class EnvelopeContextInput(
    /** The table the value lives in, e.g. `wallets`, `wallet_transactions`, `family_member_keys`. */
    val table: String,
    /** The row's id (client-generated UUID), so an envelope cannot be moved to another row. */
    val recordId: String,
    /** The column, e.g. `name`, `amount`, `note`, so values cannot be swapped between fields. */
    val field: String,
    /** The owning user id or family id the row belongs to. */
    val scope: String,
    /** The row's revision this value was sealed for; a lower one than already seen is a rollback. */
    val revision: Int,
)
