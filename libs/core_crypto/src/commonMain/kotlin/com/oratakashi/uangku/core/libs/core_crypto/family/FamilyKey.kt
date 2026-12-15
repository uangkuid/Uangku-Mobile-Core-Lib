package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelope
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey

/**
 * A family's key pair at one [keyVersion], held while the family is open on this device
 * (`docs/encryption.md` §9).
 *
 * Only [FamilyKeyring] makes one: when it creates or rotates the pair, or after it has opened the
 * wrapped private key and proved [publicKeyBase64] is its public half. Seal family data to
 * [publicKeyBase64], never to a `public_key` re-read from a later server response.
 *
 * [privateKeyPem] (PKCS#8 PEM bytes) opens family data sealed for this [keyVersion]. Call [destroy]
 * on logout and when leaving the family: it is an in-memory handle, and the library persists nothing.
 *
 * A rotation re-seals every live family record to the next key before it commits
 * ([FamilyKeyring.rekey]), so once the server serves the next `key_version`, this one is no longer
 * needed.
 *
 * @since 8 December 2026
 */
class FamilyKey internal constructor(
    val familyId: String,
    val keyVersion: Long,
    val publicKeyBase64: String,
    val privateKeyPem: SecretBytes,
) {
    val isDestroyed: Boolean get() = privateKeyPem.isDestroyed

    /** Zeroizes the private key. Idempotent. */
    fun destroy() = privateKeyPem.destroy()
}

/**
 * Another member's keys as the server offers them (`pending-keys`, `GET /user/{id}/keys`): untrusted
 * until a [MemberTrust] has checked them.
 *
 * @property publicKeyBase64 `public_key`, `base64(PEM SPKI)`.
 * @property signPublicKeyBase64 `sign_public_key`, base64 of the SPKI DER.
 */
class FamilyMember(
    val userId: String,
    val publicKeyBase64: String,
    val signPublicKeyBase64: String,
)

/**
 * The family private key wrapped for one member: what `member-key` and the rotation commit send as
 * `user_id`, `wrapped_private_key` and `recipient_public_key`.
 */
class MemberKey(
    val userId: String,
    val wrappedPrivateKey: HybridEnvelope,
    val recipientPublicKeyBase64: String,
)

/** A new family's key (`key_version` 1) and its creator's own wrap (`POST /family`). */
class NewFamilyKey(val key: FamilyKey, val ownMemberKey: MemberKey)

/**
 * The next key pair and one wrap per key holder, the rotating admin first (rotation commit). [key] is
 * a candidate: re-seal the family's data to it ([FamilyKeyring.rekey]) and send the commit; use it for
 * new data only after the server accepted this exact `key_version`.
 *
 * One candidate per `key_version`: call [FamilyKeyring.rotate] once for a version, and use this same
 * candidate for every later attempt at it (after a `409`, no clear answer, an abort, an expiry or a
 * restart). Every pair whose wraps were sent is signed by you for this `key_version`, so a second one would
 * let the server hand other members a key that was never committed.
 *
 * Right after [FamilyKeyring.rotate], before uploading anything, persist `familyId`, `key.publicKeyBase64`,
 * `key.keyVersion` and [memberKeys] (none of it is secret). Reopen the candidate from your own wrap
 * (`memberKeys[0]`) with [FamilyKeyring.open], your own `signPublicKeyBase64` as the granter key. Keep the
 * saved candidate through aborts and expiries; drop it only once this version has committed (yours, or
 * another key that `my-key` then shows). If the saved candidate is lost after an upload, do not commit: let
 * the rotation expire, or have the admin confirm cancelling it (an abort names no rotation, so it can hit another
 * device's).
 *
 * To remove a member, revoke first, then rotate. With a saved candidate for this version, commit it
 * without the removed member's wrap and rotate again to the next version right away: their wrap of this
 * candidate was already sent. See `docs/core_crypto.md`.
 *
 * [secretWrap] is set when the rotation carried a Family Secret Key: send it as the commit's
 * `secret_wrapped_private_key`, `secret_kek` and `secret_generation` (persist it with the candidate; it is not secret either).
 *
 * [newSecretKey] is set by [FamilyKeyring.rotateWithNewSecret]: commit with `secret_change: true` and show it in the
 * Family Kit once the commit is accepted. It IS secret and cannot be read back from [secretWrap]: do not persist it.
 * Lost before the commit, seal the candidate under another new one ([FamilyKeyring.sealSecret], same generation); lost
 * after it, change the Secret Key (`PUT /family/{id}/secret`).
 */
class RotatedFamilyKey(
    val key: FamilyKey,
    val memberKeys: List<MemberKey>,
    val secretWrap: FamilySecretWrap? = null,
    val newSecretKey: UangkuSecretKey? = null,
)

/**
 * The family key a member opened with the Family Secret Key ([FamilyKeyring.selfGrant]) and their own wrap
 * of it: send [ownMemberKey] as `POST /family/{id}/my-key` (`wrapped_private_key`, `recipient_public_key`,
 * with `key_version` = `key.keyVersion`).
 */
class SelfGrantedFamilyKey(val key: FamilyKey, val ownMemberKey: MemberKey)
