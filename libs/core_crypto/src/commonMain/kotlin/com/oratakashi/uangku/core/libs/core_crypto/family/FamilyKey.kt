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
 * Data sealed before a rotation only opens with the previous key, and the server stops serving that
 * key's wrap once `key_version` moves on. To read it again after logout, persist, **before** the
 * rotation, what [FamilyKeyring.open] needs for the previous version: this member's
 * `wrapped_private_key`, the family `public_key`, the `key_version`, and the granter's
 * `sign_public_key` from verified pins. Pass them to [FamilyKeyring.open] after login. A member who
 * did not keep them cannot reopen that data.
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
 * The family private key wrapped for one member: what `member-key` and `rotate-key` send as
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
 * The next key pair and one wrap per key holder, the rotating admin first (`rotate-key`). [key] is a
 * candidate: seal new data to it only after the server accepted this exact `key_version`. On a `409`
 * or an unclear outcome, destroy it and open the committed key from `my-key` (a retry makes a
 * different pair). Keep the previous [FamilyKey], which alone still opens data sealed before.
 */
class RotatedFamilyKey(val key: FamilyKey, val memberKeys: List<MemberKey>)
