package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.AsymmetricCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.isKeyPair
import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeContext
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelope
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

/**
 * The family key lifecycle of `docs/encryption.md` §9: one RSA key pair per family and
 * `key_version`, its private key wrapped to each member's own public key as an envelope v3 for
 * `(family_member_keys, member user id, wrapped_private_key, family id, key_version)`, signed by the
 * admin who wraps it.
 *
 * The rules a server cannot get around:
 * - the private key is only wrapped for a member whose keys a [MemberTrust] accepted;
 * - an opened wrap must be signed by a key from the reader's own pins, and the family's
 *   `public_key` must be the public half of what opened ([CryptoException.KeyMismatch]), so data is
 *   only ever sealed to the real family key.
 *
 * Family data itself goes through [HybridEnvelopeCryptor]: seal to [FamilyKey.publicKeyBase64],
 * open with [FamilyKey.privateKeyPem].
 *
 * @since 8 December 2026
 */
class FamilyKeyring(
    private val asymmetricCryptor: AsymmetricCryptor,
    private val envelope: HybridEnvelopeCryptor,
) {

    /**
     * A new family's key pair at `key_version` 1, wrapped for its creator [userId] (`POST /family`
     * sends `public_key` and [NewFamilyKey.ownMemberKey] as `wrapped_private_key`). [familyId] is the
     * client-made id of the family.
     */
    suspend fun create(familyId: String, session: UnlockedSession, userId: String): NewFamilyKey {
        // Checks the ids before the slow key generation.
        wrapContext(familyId, userId, FIRST_KEY_VERSION)
        val key = generate(familyId, FIRST_KEY_VERSION)
        try {
            return NewFamilyKey(key, wrap(key, userId, session.publicKeyBase64, session, userId))
        } catch (e: Throwable) {
            key.destroy()
            throw e
        }
    }

    /**
     * Wraps [key] for [member] (`member-key`), signed by [userId]. [trust] must accept the member's
     * keys first.
     *
     * @throws CryptoException.UntrustedKey if [trust] does not; nothing is wrapped.
     */
    suspend fun grant(
        key: FamilyKey,
        session: UnlockedSession,
        userId: String,
        member: FamilyMember,
        trust: MemberTrust,
    ): MemberKey {
        ensureAlive(key)
        trust.requireVerified(member)
        return wrap(key, member.userId, member.publicKeyBase64, session, userId)
    }

    /**
     * Opens this member's wrap of the family key (`GET /family/{id}/my-key`).
     *
     * @param familyPublicKeyBase64 the family's `public_key` from the same response; proved against
     *   the private key that opens.
     * @param granterSignPublicKeysBase64 the `sign_public_key`(s) of the wrap's `kid` (the admin who
     *   granted it) from this device's own pins: the session's own key when [userId] created or
     *   rotated the family, or retained keys of an admin who has since reset their password.
     * @throws CryptoException.SignatureInvalid if no candidate key signed this wrap for this context.
     * @throws CryptoException.KeyMismatch if [familyPublicKeyBase64] is not the family key's public half.
     */
    suspend fun open(
        familyId: String,
        keyVersion: Long,
        familyPublicKeyBase64: String,
        wrappedPrivateKey: HybridEnvelope,
        session: UnlockedSession,
        userId: String,
        granterSignPublicKeysBase64: List<String>,
    ): FamilyKey {
        val context = wrapContext(familyId, userId, keyVersion)
        val privateKeyPem = SecretBytes.wrap(
            envelope.openWithAnyKey(session.privateKeyPem, wrappedPrivateKey, context, granterSignPublicKeysBase64),
        )
        if (!asymmetricCryptor.isKeyPair(familyPublicKeyBase64, privateKeyPem)) {
            privateKeyPem.destroy()
            throw CryptoException.KeyMismatch
        }
        return FamilyKey(familyId, keyVersion, familyPublicKeyBase64, privateKeyPem)
    }

    /**
     * A new key pair at [current]`.keyVersion + 1` (rotation commit), wrapped for [userId] (from
     * [session], first in [RotatedFamilyKey.memberKeys]) and for each of [members]: every other
     * member who keeps the key. All of them are checked by [trust] before anything is generated.
     *
     * @throws IllegalArgumentException if [members] repeats a user or contains [userId].
     * @throws CryptoException.UntrustedKey if [trust] refuses any member; nothing is generated.
     */
    suspend fun rotate(
        current: FamilyKey,
        session: UnlockedSession,
        userId: String,
        members: List<FamilyMember>,
        trust: MemberTrust,
    ): RotatedFamilyKey {
        ensureAlive(current)
        // One copy for the checks and the wraps: a caller's list that changes while the key is
        // generated must not get a member wrapped that the trust check never saw.
        val snapshot = members.toList()
        val ids = snapshot.map { it.userId }
        require(ids.toSet().size == ids.size && userId !in ids) { "Each member once, without the rotating admin" }
        val keyVersion = current.keyVersion + 1
        wrapContext(current.familyId, userId, keyVersion)
        snapshot.forEach { trust.requireVerified(it) }

        val next = generate(current.familyId, keyVersion)
        try {
            val own = wrap(next, userId, session.publicKeyBase64, session, userId)
            val others = snapshot.map { wrap(next, it.userId, it.publicKeyBase64, session, userId) }
            return RotatedFamilyKey(next, listOf(own) + others)
        } catch (e: Throwable) {
            next.destroy()
            throw e
        }
    }

    /**
     * Moves one record of family data to the rotated key (`docs/encryption.md` §9, rotation): verifies
     * [envelope] for [context] against [writerSignKeysBase64], opens it with [from], and seals the same
     * content to [to] for [newContext] (the record's next revision), signed by [userId].
     *
     * [writerSignKeysBase64] are the writer's (`kid`) keys from this device's **verified** pins, the
     * retained pre-reset ones included. A record that does not verify is never re-signed: the rotation
     * stops there (§7.3).
     *
     * @throws IllegalArgumentException if [to] is not the next version of [from]'s family, or a key is destroyed.
     * @throws CryptoException.SignatureInvalid if no key in [writerSignKeysBase64] verifies [envelope].
     * @throws CryptoException.InvalidEnvelopeContext if [newContext] is another record, field or scope,
     *   or does not move the revision forward.
     */
    suspend fun rekey(
        from: FamilyKey,
        to: FamilyKey,
        envelope: HybridEnvelope,
        context: EnvelopeContext,
        writerSignKeysBase64: List<String>,
        newContext: EnvelopeContext,
        session: UnlockedSession,
        userId: String,
    ): HybridEnvelope {
        ensureAlive(from)
        ensureAlive(to)
        require(from.familyId == to.familyId && to.keyVersion == from.keyVersion + 1) {
            "The target key must be the next version of the same family"
        }
        return this.envelope.reseal(
            from.privateKeyPem, envelope, context, writerSignKeysBase64, to.publicKeyBase64, newContext, session.signer(userId),
        )
    }

    private suspend fun generate(familyId: String, keyVersion: Long): FamilyKey {
        val pair = asymmetricCryptor.generateKeyPair()
        return FamilyKey(familyId, keyVersion, pair.publicKeyBase64, pair.privateKeyPem)
    }

    private suspend fun wrap(
        key: FamilyKey,
        memberId: String,
        recipientPublicKeyBase64: String,
        session: UnlockedSession,
        userId: String,
    ): MemberKey {
        val privateKey = key.privateKeyPem.copyBytes()
        try {
            val wrapped = envelope.seal(
                recipientPublicKeyBase64, wrapContext(key.familyId, memberId, key.keyVersion), session.signer(userId), privateKey,
            )
            return MemberKey(memberId, wrapped, recipientPublicKeyBase64)
        } finally {
            privateKey.fill(0)
        }
    }

    private fun ensureAlive(key: FamilyKey) {
        require(!key.isDestroyed) { "The family key has been destroyed" }
    }

    companion object {
        /** `key_version` of a new family. */
        const val FIRST_KEY_VERSION = 1L

        /** The context a member's wrap is sealed for (`docs/encryption.md` §4.3). */
        fun wrapContext(familyId: String, memberId: String, keyVersion: Long) =
            EnvelopeContext(TABLE, memberId, FIELD, familyId, keyVersion)

        private const val TABLE = "family_member_keys"
        private const val FIELD = "wrapped_private_key"
    }
}
