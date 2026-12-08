package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelope
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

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
 * Keep it for the whole rotation: a commit answered with a `409` for missing or changed records, or with
 * no clear answer, is retried with this same candidate, never with a new one. Every pair whose wraps were
 * sent is signed by you for this `key_version`, so a second one would let the server hand other members a
 * key that was never committed. Destroy it only when the rotation is aborted or expired, or when `my-key`
 * shows that another key holds this version, and then open that key.
 *
 * To survive an app restart, persist `key.publicKeyBase64`, `key.keyVersion` and [memberKeys] before the
 * first commit (none of it is secret), and after login reopen the candidate from your own wrap
 * (`memberKeys[0]`) with [FamilyKeyring.open], your own `signPublicKeyBase64` as the granter key. If a
 * sent candidate is abandoned, wrap the next attempt at this version for the same members: revoke someone
 * only after a rotation has committed. See `docs/core_crypto.md`.
 */
class RotatedFamilyKey(val key: FamilyKey, val memberKeys: List<MemberKey>)
