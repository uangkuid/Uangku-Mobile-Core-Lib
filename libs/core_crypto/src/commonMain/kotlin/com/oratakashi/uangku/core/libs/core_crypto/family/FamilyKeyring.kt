package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.AsymmetricCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.Pkcs8Pem
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.isKeyPair
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeContext
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelope
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey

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
 * A family may also have a Family Secret Key (§9.2): a second wrap of the private key under a KEK the
 * Secret Key derives, so a member who holds the Secret Key opens the family key without an admin
 * ([deriveSecret], [selfGrant]). The server checks only shapes; what it serves is proved here like the
 * member wraps: the opened key must be the half of the family's `public_key`.
 *
 * @since 8 December 2026
 */
class FamilyKeyring(
    private val asymmetricCryptor: AsymmetricCryptor,
    private val envelope: HybridEnvelopeCryptor,
    private val symmetricCipher: SymmetricCipher = AesGcmCipher(),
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
     * A family with a Family Secret Key must keep it: pass its [secret] ([openSecret] from `secret_kek`, or
     * [deriveSecret] from the typed Secret Key) and the [currentSecretWrappedPrivateKey] the server holds for
     * [current] (`GET /family/{id}/secret-wrap`). The secret must open that wrap to [current]'s own private
     * key, so a KEK of another Secret Key or generation is never carried forward; the new key is then sealed
     * under it as [RotatedFamilyKey.secretWrap] (the commit's `secret_wrapped_private_key`,
     * `secret_kek` and `secret_generation`, which stays the same).
     *
     * @throws IllegalArgumentException if [members] repeats a user or contains [userId], or only one of
     *   [secret] and [currentSecretWrappedPrivateKey] is given, or [secret] is another family's.
     * @throws CryptoException.UntrustedKey if [trust] refuses any member; nothing is generated.
     * @throws CryptoException.IntegrityCheckFailure if [secret] does not open [currentSecretWrappedPrivateKey].
     * @throws CryptoException.KeyMismatch if that wrap holds another key than [current]'s.
     */
    suspend fun rotate(
        current: FamilyKey,
        session: UnlockedSession,
        userId: String,
        members: List<FamilyMember>,
        trust: MemberTrust,
        secret: FamilySecret? = null,
        currentSecretWrappedPrivateKey: String? = null,
    ): RotatedFamilyKey {
        ensureAlive(current)
        require((secret == null) == (currentSecretWrappedPrivateKey == null)) {
            "A secret goes with the current secret wrap"
        }
        // One copy for the checks and the wraps: a caller's list that changes while the key is
        // generated must not get a member wrapped that the trust check never saw.
        val snapshot = members.toList()
        val ids = snapshot.map { it.userId }
        require(ids.toSet().size == ids.size && userId !in ids) { "Each member once, without the rotating admin" }
        val keyVersion = current.keyVersion + 1
        wrapContext(current.familyId, userId, keyVersion)
        snapshot.forEach { trust.requireVerified(it) }
        if (secret != null) requireSecretHolds(current, secret, currentSecretWrappedPrivateKey!!)

        val next = generate(current.familyId, keyVersion)
        try {
            val own = wrap(next, userId, session.publicKeyBase64, session, userId)
            val others = snapshot.map { wrap(next, it.userId, it.publicKeyBase64, session, userId) }
            val secretWrap = secret?.let { sealSecret(next, it, session, userId) }
            return RotatedFamilyKey(next, listOf(own) + others, secretWrap)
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

    /**
     * The [FamilySecret] of [secretGeneration] from the Family Secret Key itself: a new family
     * (`secret_generation` 1, then [sealSecret]), a changed Secret Key (stored + 1), or a member who has it
     * from the invitation QR or typed it ([selfGrant]). Make a new Secret Key with `UangkuSecretKey.generate()`.
     *
     * @throws CryptoException.InvalidEnvelopeContext if [familyId] is not a lowercase UUID or [secretGeneration] < 1.
     */
    suspend fun deriveSecret(familyId: String, secretKey: UangkuSecretKey, secretGeneration: Long): FamilySecret {
        FamilySecretKdf.aad(familyId, FIRST_KEY_VERSION, secretGeneration)
        return FamilySecret(familyId, secretGeneration, FamilySecretKdf.kek(secretKey, familyId))
    }

    /**
     * The [FamilySecret] from the family's `secret_kek` for [key]'s version, without the Secret Key: what an
     * admin rotating the key uses. [signerSignPublicKeysBase64] are the `sign_public_key`(s) of its `kid` (the
     * admin who last set or carried the Secret Key) from this device's own pins.
     *
     * Take `secret_kek` and [secretGeneration] from one `GET /family/{id}/secret-wrap` response (admins only). The
     * generation is in the envelope's context, so the KEK of a replaced Secret Key does not open as the current
     * one; refuse a generation lower than the highest this device has seen for the family.
     *
     * @throws CryptoException.SignatureInvalid if no candidate key signed it for this family and generation.
     * @throws CryptoException.DecryptionFailure if it was sealed to another `key_version`'s family key.
     */
    suspend fun openSecret(
        key: FamilyKey,
        secretKek: HybridEnvelope,
        secretGeneration: Long,
        signerSignPublicKeysBase64: List<String>,
    ): FamilySecret {
        ensureAlive(key)
        FamilySecretKdf.aad(key.familyId, key.keyVersion, secretGeneration)
        val kek = envelope.openWithAnyKey(
            key.privateKeyPem, secretKek, secretKekContext(key.familyId, secretGeneration), signerSignPublicKeysBase64,
        )
        if (kek.size != FamilySecretKdf.KEK_SIZE) {
            kek.fill(0)
            throw CryptoException.InvalidCiphertextFormat("secret_kek does not hold a 32-byte key")
        }
        return FamilySecret(key.familyId, secretGeneration, SecretBytes.wrap(kek))
    }

    /**
     * Seals [key]'s private key under [secret] and [secret]'s KEK to [key], signed by [userId]: the
     * `secret_wrapped_private_key` and `secret_kek` of `POST /family` (with [create]'s key and generation 1)
     * and of `PUT /family/{id}/secret` (current key, a new Secret Key at generation stored + 1).
     *
     * @throws IllegalArgumentException if [secret] belongs to another family, or a key is destroyed.
     */
    suspend fun sealSecret(key: FamilyKey, secret: FamilySecret, session: UnlockedSession, userId: String): FamilySecretWrap {
        ensureAlive(key)
        ensureSecret(secret, key.familyId)
        val aad = FamilySecretKdf.aad(key.familyId, key.keyVersion, secret.secretGeneration).encodeToByteArray()
        val der = Pkcs8Pem.toDer(key.privateKeyPem.copyBytes())
        val kek = secret.kek.copyBytes()
        try {
            val wrapped = symmetricCipher.seal(secret.kek, der, aad).toBase64()
            val sealedKek = envelope.seal(
                key.publicKeyBase64, secretKekContext(key.familyId, secret.secretGeneration), session.signer(userId), kek,
            )
            return FamilySecretWrap(key.keyVersion, secret.secretGeneration, wrapped, sealedKek)
        } finally {
            der.fill(0)
            kek.fill(0)
        }
    }

    /**
     * The secret wrap of an existing rotation [candidate] under the family's current [secret], after the commit
     * answered `409` `secret_generation_changed`: the Secret Key changed since [rotate]. Replace the saved
     * [RotatedFamilyKey.secretWrap] with it and commit the same candidate again; never call [rotate] again for it.
     *
     * Like [rotate], [secret] must open [currentSecretWrappedPrivateKey] (a fresh `GET /family/{id}/secret-wrap`) to
     * [current]'s own private key, so an old Secret Key typed under the new generation is refused. [sealSecret]
     * makes no such check.
     *
     * @throws IllegalArgumentException if [candidate] is not the next version of [current]'s family, [secret] is
     *   another family's, or a key is destroyed.
     * @throws CryptoException.IntegrityCheckFailure if [secret] does not open [currentSecretWrappedPrivateKey].
     * @throws CryptoException.KeyMismatch if that wrap holds another key than [current]'s.
     */
    suspend fun resealSecret(
        current: FamilyKey,
        candidate: FamilyKey,
        secret: FamilySecret,
        currentSecretWrappedPrivateKey: String,
        session: UnlockedSession,
        userId: String,
    ): FamilySecretWrap {
        ensureAlive(current)
        ensureAlive(candidate)
        require(current.familyId == candidate.familyId && candidate.keyVersion == current.keyVersion + 1) {
            "The candidate must be the next version of the same family"
        }
        requireSecretHolds(current, secret, currentSecretWrappedPrivateKey)
        return sealSecret(candidate, secret, session, userId)
    }

    /**
     * Opens the family key from `GET /family/{id}/secret-wrap` (`public_key`, `key_version`,
     * `secret_generation`, `secret_wrapped_private_key`) with the member's [secret], then wraps it for this
     * member ([userId], to [session]'s own key, signed by themself): the body of `POST /family/{id}/my-key`,
     * after which this member opens the key with [open] like any other (their own `sign_public_key` as the
     * granter) and no device needs the Secret Key again.
     *
     * @throws CryptoException.IntegrityCheckFailure if [secret] is not the family's current Secret Key, or the
     *   wrap was made for another family, key version or generation.
     * @throws CryptoException.KeyMismatch if [familyPublicKeyBase64] is not the public half of what opened.
     */
    suspend fun selfGrant(
        familyId: String,
        keyVersion: Long,
        familyPublicKeyBase64: String,
        secretWrappedPrivateKey: String,
        secret: FamilySecret,
        session: UnlockedSession,
        userId: String,
    ): SelfGrantedFamilyKey {
        wrapContext(familyId, userId, keyVersion)
        val key = openWithSecret(familyId, keyVersion, familyPublicKeyBase64, secretWrappedPrivateKey, secret)
        try {
            return SelfGrantedFamilyKey(key, wrap(key, userId, session.publicKeyBase64, session, userId))
        } catch (e: Throwable) {
            key.destroy()
            throw e
        }
    }

    private suspend fun openWithSecret(
        familyId: String,
        keyVersion: Long,
        familyPublicKeyBase64: String,
        secretWrappedPrivateKey: String,
        secret: FamilySecret,
    ): FamilyKey {
        val der = openSecretWrap(familyId, keyVersion, secretWrappedPrivateKey, secret)
        val privateKeyPem = try {
            SecretBytes.wrap(Pkcs8Pem.fromDer(der))
        } finally {
            der.fill(0)
        }
        if (!asymmetricCryptor.isKeyPair(familyPublicKeyBase64, privateKeyPem)) {
            privateKeyPem.destroy()
            throw CryptoException.KeyMismatch
        }
        return FamilyKey(familyId, keyVersion, familyPublicKeyBase64, privateKeyPem)
    }

    /** The PKCS#8 DER in a secret wrap. The caller zeroizes it. */
    private suspend fun openSecretWrap(
        familyId: String,
        keyVersion: Long,
        secretWrappedPrivateKey: String,
        secret: FamilySecret,
    ): ByteArray {
        ensureSecret(secret, familyId)
        val aad = FamilySecretKdf.aad(familyId, keyVersion, secret.secretGeneration).encodeToByteArray()
        return symmetricCipher.open(secret.kek, SealedData.fromBase64(secretWrappedPrivateKey), aad)
    }

    /** [secret] opens [current]'s secret wrap, and that wrap holds [current]'s own private key. */
    private suspend fun requireSecretHolds(current: FamilyKey, secret: FamilySecret, secretWrappedPrivateKey: String) {
        val held = openSecretWrap(current.familyId, current.keyVersion, secretWrappedPrivateKey, secret)
        val own = Pkcs8Pem.toDer(current.privateKeyPem.copyBytes())
        try {
            if (!held.contentEquals(own)) throw CryptoException.KeyMismatch
        } finally {
            held.fill(0)
            own.fill(0)
        }
    }

    private fun ensureSecret(secret: FamilySecret, familyId: String) {
        require(!secret.isDestroyed) { "The family secret has been destroyed" }
        require(secret.familyId == familyId) { "The family secret belongs to another family" }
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

        /**
         * The context `secret_kek` is sealed for (`docs/encryption.md` §9.2): the revision is the
         * `secret_generation`. The `key_version` is bound by the family key the envelope is sealed to.
         */
        fun secretKekContext(familyId: String, secretGeneration: Long) =
            EnvelopeContext(SECRET_TABLE, familyId, SECRET_FIELD, familyId, secretGeneration)

        /**
         * The context of a member's `display_name` (`docs/encryption.md` §9.4): the member seals their own name to
         * the family key for `(family_members, member user id, display_name, family id, display_name_revision)`.
         * The rotation manifest lists it as a `family_members` record; [rekey] moves it like any other family data.
         */
        fun displayNameContext(familyId: String, memberId: String, revision: Long) =
            EnvelopeContext(MEMBERS_TABLE, memberId, DISPLAY_NAME_FIELD, familyId, revision)

        private const val TABLE = "family_member_keys"
        private const val FIELD = "wrapped_private_key"
        private const val SECRET_TABLE = "family_keys"
        private const val SECRET_FIELD = "secret_kek"
        private const val MEMBERS_TABLE = "family_members"
        private const val DISPLAY_NAME_FIELD = "display_name"
    }
}
