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
    /** The Secret Key (`ORATA-…`). Show it to the user once; never send it to the server. */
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
    /**
     * The table the value lives in, e.g. `wallets`, `wallet_transactions`, `family_member_keys`, or
     * `family_members` for a member's `display_name` (record id = member user id, scope = family id, revision =
     * `display_name_revision`; seal it to the family key, `docs/encryption.md` §9.4, and read it with
     * [UangkuCrypto.openFamilyMemberName]).
     */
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

/**
 * Input: another member's keys as the server offers them (`pending-keys`, `GET /user/{id}/keys`),
 * with the safety number the user compared with that member and confirmed earlier
 * ([UangkuCrypto.keyFingerprint]). The keys must still give that number, otherwise the family key is
 * not wrapped for them (`UNTRUSTED_KEY`). Keep the confirmed numbers per user id yourself: the web has
 * no secure pin storage.
 */
@JsExport
class FamilyMemberInput(
    /** The member's user id (`user_id`). */
    val userId: String,
    /** `public_key`: base64 of the PEM SPKI. */
    val publicKeyBase64: String,
    /** `sign_public_key`: base64 of the SPKI DER. */
    val signPublicKeyBase64: String,
    /** The safety number confirmed with this member, or null if never compared (rejects with `UNTRUSTED_KEY`). */
    val verifiedSafetyNumber: String?,
)

/** One member's wrap of the family key: an item of `member_keys`, or the body of `member-key`. */
@JsExport
class MemberKeyResult internal constructor(
    /** Send as `user_id`. */
    val userId: String,
    /** Send as `wrapped_private_key`: the envelope v3 JSON. */
    val wrappedPrivateKey: String,
    /** Send as `recipient_public_key`: the member key it was wrapped to. */
    val recipientPublicKeyBase64: String,
)

/** Output of [UangkuCrypto.createFamilyKey] — maps onto `POST /family`. */
@JsExport
class NewFamilyKeyResult internal constructor(
    /** Send as `public_key`. */
    val publicKeyBase64: String,
    /** Always 1 for a new family. */
    val keyVersion: Int,
    /** Send as `wrapped_private_key`: the creator's own wrap (envelope v3 JSON). */
    val wrappedPrivateKey: String,
    /** The open family key; seal the family `name` to `familyKey.publicKeyBase64`. */
    val familyKey: FamilyKey,
)

/** Output of the [UangkuCrypto.rotateFamilyKey] variants — maps onto `POST /family/{id}/rotation/commit`. */
@JsExport
class RotatedFamilyKeyResult internal constructor(
    /** Send as `public_key`. */
    val publicKeyBase64: String,
    /** Send as `key_version`: the previous one + 1. */
    val keyVersion: Int,
    /** Send as `member_keys`: the rotating admin first, then every member given. */
    val memberKeys: Array<MemberKeyResult>,
    /**
     * The candidate family key. Re-seal every record of the rotation's manifest to it
     * ([UangkuCrypto.rekeyFamilyEnvelope]) before the commit, and use it for new data only after the
     * commit accepted this exact `key_version`. One candidate per `key_version`: call `rotateFamilyKey` once
     * for a version and reuse this result for every later attempt at it, after a `409`, an abort, an expiry
     * or a reload (each pair you send is signed for this `key_version`).
     *
     * Right after `rotateFamilyKey`, before uploading anything, persist the family id, [publicKeyBase64],
     * [keyVersion] and [memberKeys] (e.g. IndexedDB; none of it is secret). Reopen the candidate from your
     * own wrap (`memberKeys[0]`) with [UangkuCrypto.openFamilyKey], your own `signPublicKeyBase64` as the
     * granter key. Keep it through aborts and expiries until this version has committed. If it is lost after an
     * upload, do not commit: let the rotation expire, or have the admin confirm cancelling it. To remove a member, revoke first, then commit this
     * candidate without their wrap and rotate again to the next version right away.
     */
    val familyKey: FamilyKey,
    /**
     * Set by [UangkuCrypto.rotateFamilyKeyWithSecret] and [UangkuCrypto.rotateFamilyKeyWithNewSecret]: send as the commit's `secret_wrapped_private_key` and
     * `secret_kek`, with its `secret_generation`, and persist it with the candidate (not secret). Null without a Family Secret Key.
     */
    val secretWrap: FamilySecretWrapResult?,
    /**
     * Set by [UangkuCrypto.rotateFamilyKeyWithNewSecret]: the new Family Secret Key. Commit with `secret_change: true`,
     * then show it in the Family Kit. It is secret and cannot be read back from [secretWrap]: do not persist it.
     */
    val newSecretKey: String?,
)

/**
 * The family key sealed under the Family Secret Key ([UangkuCrypto.sealFamilySecret],
 * [UangkuCrypto.rotateFamilyKeyWithSecret]).
 */
@JsExport
class FamilySecretWrapResult internal constructor(
    /** The `key_version` of the family key it holds. */
    val keyVersion: Int,
    /** Send as `secret_generation` (`PUT /family/{id}/secret` and the rotation commit). */
    val secretGeneration: Int,
    /** Send as `secret_wrapped_private_key`: base64 `0x02‖iv‖ct‖tag`. */
    val secretWrappedPrivateKey: String,
    /** Send as `secret_kek`: envelope v3 JSON. */
    val secretKek: String,
)

/** Output of [UangkuCrypto.selfGrantFamilyKey]. */
@JsExport
class SelfGrantedFamilyKeyResult internal constructor(
    /** The open family key. */
    val familyKey: FamilyKey,
    /** Send as the body of `POST /family/{id}/my-key` (`user_id` is implied), with `key_version` = `familyKey.keyVersion`. */
    val ownMemberKey: MemberKeyResult,
)

/**
 * Input: the Family Secret Key a rotation carries forward. Give exactly one source: [secretKek] (the family's
 * `secret_kek` envelope JSON from `GET /family/{id}/secret-wrap`, admins only, opened with the current family key; [secretKekSignerKeysBase64] are its `kid`'s
 * `sign_public_key`s from the app's verified pins) or [secretKey] (the Secret Key typed by the admin).
 */
@JsExport
class FamilySecretInput(
    /** The family's `secret_generation` now. */
    val secretGeneration: Int,
    /** `secret_wrapped_private_key` of the current key (`GET /family/{id}/secret-wrap`). */
    val currentSecretWrappedPrivateKey: String,
    val secretKek: String?,
    val secretKekSignerKeysBase64: Array<String>,
    val secretKey: String?,
)

/** Output of [UangkuCrypto.openFamilyInvitePreview]: the names the inviting client sealed. */
@JsExport
class FamilyInvitePreviewResult internal constructor(
    val familyName: String,
    val inviterName: String,
)

/** Output of [UangkuCrypto.sealPasskeyUnlock], for `POST /user/passkeys`. */
@JsExport
class PasskeyWrapsResult internal constructor(
    /** Send as `wrapped_private_key`. */
    val wrappedPrivateKeyBase64: String,
    /** Send as `wrapped_sign_private_key`. */
    val wrappedSignPrivateKeyBase64: String,
)
