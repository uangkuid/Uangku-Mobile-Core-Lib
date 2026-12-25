package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeContext
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelope
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyFingerprint
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyPinStore
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.storage.InMemorySecureStorage
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Family keys (`docs/encryption.md` §9). The negative cases are what a compromised server would
 * try: hand the family key to a key it controls, swap the family public key, or serve a wrap
 * someone else made.
 */
class FamilyKeyringTest {

    private val rsa = RsaOaepCryptor()
    private val signer = EcdsaSigner()
    private val envelope = HybridEnvelopeCryptor(rsa, AesGcmCipher(), signer)
    private val keyring = FamilyKeyring(rsa, envelope)
    private val timeout = 120.seconds

    private val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
    private val ownerId = "0b8f6a3e-6f3b-4c55-9a7e-2f0d1c9b8a71"
    private val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
    private val thirdId = "7e6d5c4b-3a29-4180-9f8e-7d6c5b4a3928"

    private suspend fun session(): UnlockedSession {
        val enc = rsa.generateKeyPair()
        val sign = signer.generateKeyPair()
        return UnlockedSession(
            SecretBytes.wrap(ByteArray(32)), enc.privateKeyPem, enc.publicKeyBase64, sign.privateKeyDer, sign.publicKeyBase64,
        )
    }

    private fun UnlockedSession.asMember(userId: String) = FamilyMember(userId, publicKeyBase64, signPublicKeyBase64)

    private suspend fun safetyNumber(member: FamilyMember) = member.fingerprint().safetyNumber

    private suspend fun trusting(vararg members: FamilyMember) =
        SafetyNumberTrust(members.associate { it.userId to safetyNumber(it) })

    @Test
    fun the_creator_opens_their_own_wrap_and_family_data_round_trips() = runTest(timeout = timeout) {
        val owner = session()
        val created = keyring.create(familyId, owner, ownerId)
        assertEquals(1L, created.key.keyVersion)
        assertEquals(ownerId, created.ownMemberKey.userId)
        assertEquals(ownerId, created.ownMemberKey.wrappedPrivateKey.signerId)
        assertEquals(owner.publicKeyBase64, created.ownMemberKey.recipientPublicKeyBase64)

        val opened = keyring.open(
            familyId, 1, created.key.publicKeyBase64, created.ownMemberKey.wrappedPrivateKey, owner, ownerId,
            listOf(owner.signPublicKeyBase64),
        )
        val name = EnvelopeContext("families", familyId, "name", familyId, 1)
        val sealed = envelope.seal(opened.publicKeyBase64, name, owner.signer(ownerId), "Keluarga".encodeToByteArray())
        assertEquals("Keluarga", envelope.open(opened.privateKeyPem, sealed, name, owner.signPublicKeyBase64).decodeToString())

        opened.destroy()
        assertTrue(opened.isDestroyed)
    }

    /**
     * A transfer from a personal to a family wallet: one transaction per wallet, each sealed to that
     * wallet's key. A server that serves one side in place of the other is refused.
     */
    @Test
    fun both_sides_of_a_transfer_hold_the_amount_and_cannot_be_swapped() = runTest(timeout = timeout) {
        val owner = session()
        val family = keyring.create(familyId, owner, ownerId).key
        val sent = EnvelopeContext(
            "transactions", "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e", "amount", "3c4d5e6f-7a8b-4c9d-8e1f-2a3b4c5d6e7f", 1,
        )
        val received = EnvelopeContext(
            "transactions", "4d5e6f7a-8b9c-4d0e-9f2a-3b4c5d6e7f80", "amount", "5e6f7a8b-9c0d-4e1f-8a3b-4c5d6e7f8091", 1,
        )
        suspend fun seal(recipient: String, context: EnvelopeContext) =
            envelope.seal(recipient, context, owner.signer(ownerId), "50000".encodeToByteArray())

        val out = seal(owner.publicKeyBase64, sent)
        val incoming = seal(family.publicKeyBase64, received)

        assertEquals("50000", envelope.open(owner.privateKeyPem, out, sent, owner.signPublicKeyBase64).decodeToString())
        assertEquals(
            "50000",
            envelope.open(family.privateKeyPem, incoming, received, owner.signPublicKeyBase64).decodeToString(),
        )

        // Each with the key that does decrypt it, so only the context can refuse it.
        assertFailsWith<CryptoException.SignatureInvalid> {
            envelope.open(family.privateKeyPem, incoming, sent, owner.signPublicKeyBase64)
        }
        assertFailsWith<CryptoException.SignatureInvalid> {
            envelope.open(owner.privateKeyPem, out, received, owner.signPublicKeyBase64)
        }
        // The right context does not help a reader without that wallet's key.
        assertFails { envelope.open(owner.privateKeyPem, incoming, received, owner.signPublicKeyBase64) }
    }

    @Test
    fun a_verified_member_gets_the_key_and_an_unverified_or_changed_one_does_not() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val attacker = session()
        val key = keyring.create(familyId, owner, ownerId).key
        val real = member.asMember(memberId)

        val granted = keyring.grant(key, owner, ownerId, real, trusting(real))
        assertEquals(member.publicKeyBase64, granted.recipientPublicKeyBase64)
        val opened = keyring.open(
            familyId, 1, key.publicKeyBase64, granted.wrappedPrivateKey, member, memberId, listOf(owner.signPublicKeyBase64),
        )
        assertEquals(key.publicKeyBase64, opened.publicKeyBase64)

        assertEquals(
            "unverified",
            assertFailsWith<CryptoException.UntrustedKey> { keyring.grant(key, owner, ownerId, real, SafetyNumberTrust(emptyMap())) }.reason,
        )
        // The server swaps in its own key under the member's id: the confirmed number no longer matches.
        val swapped = attacker.asMember(memberId)
        assertEquals(
            "changed",
            assertFailsWith<CryptoException.UntrustedKey> { keyring.grant(key, owner, ownerId, swapped, trusting(real)) }.reason,
        )
    }

    @Test
    fun pinned_trust_follows_the_key_pin_store() = runTest(timeout = timeout) {
        val owner = session()
        val member = session().asMember(memberId)
        val key = keyring.create(familyId, owner, ownerId).key
        val pins = KeyPinStore(InMemorySecureStorage())
        val trust = PinnedMemberTrust(pins)

        assertFailsWith<CryptoException.UntrustedKey> { keyring.grant(key, owner, ownerId, member, trust) }
        pins.markVerified(memberId, KeyFingerprint.of(member.publicKeyBase64, EncodingUtils.decodeBase64(member.signPublicKeyBase64)))
        keyring.grant(key, owner, ownerId, member, trust)

        val noSigningKey = FamilyMember(memberId, member.publicKeyBase64, "")
        assertFailsWith<CryptoException.DecryptionFailure> { keyring.grant(key, owner, ownerId, noSigningKey, trust) }
    }

    @Test
    fun open_rejects_a_swapped_public_key_a_foreign_signer_and_a_moved_wrap() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val key = keyring.create(familyId, owner, ownerId).key
        val granted = keyring.grant(key, owner, ownerId, member.asMember(memberId), trusting(member.asMember(memberId)))
        val wrap = granted.wrappedPrivateKey
        val ownerKeys = listOf(owner.signPublicKeyBase64)

        // The server serves its own public key as the family's: family data would be sealed to it.
        assertFailsWith<CryptoException.KeyMismatch> {
            keyring.open(familyId, 1, member.publicKeyBase64, wrap, member, memberId, ownerKeys)
        }
        // The wrap must be signed by a key from the reader's pins, not by whoever the server says.
        assertFailsWith<CryptoException.SignatureInvalid> {
            keyring.open(familyId, 1, key.publicKeyBase64, wrap, member, memberId, listOf(member.signPublicKeyBase64))
        }
        // An older or another member's wrap does not open as this one.
        assertFailsWith<CryptoException.SignatureInvalid> {
            keyring.open(familyId, 2, key.publicKeyBase64, wrap, member, memberId, ownerKeys)
        }
        assertFailsWith<CryptoException.SignatureInvalid> {
            keyring.open(familyId, 1, key.publicKeyBase64, wrap, member, thirdId, ownerKeys)
        }
    }

    @Test
    fun rotate_wraps_a_new_version_for_the_admin_and_each_verified_member() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val current = keyring.create(familyId, owner, ownerId).key
        val kept = member.asMember(memberId)

        val rotated = keyring.rotate(current, owner, ownerId, listOf(kept), trusting(kept))
        assertEquals(2L, rotated.key.keyVersion)
        assertTrue(rotated.key.publicKeyBase64 != current.publicKeyBase64)
        assertEquals(listOf(ownerId, memberId), rotated.memberKeys.map { it.userId })

        val ownerKeys = listOf(owner.signPublicKeyBase64)
        keyring.open(familyId, 2, rotated.key.publicKeyBase64, rotated.memberKeys[0].wrappedPrivateKey, owner, ownerId, ownerKeys)
        val opened = keyring.open(
            familyId, 2, rotated.key.publicKeyBase64, rotated.memberKeys[1].wrappedPrivateKey, member, memberId, ownerKeys,
        )
        assertEquals(rotated.key.publicKeyBase64, opened.publicKeyBase64)
    }

    @Test
    fun rotate_refuses_bad_member_lists_and_untrusted_members() = runTest(timeout = timeout) {
        val owner = session()
        val member = session().asMember(memberId)
        val current = keyring.create(familyId, owner, ownerId).key
        val trust = trusting(member)

        assertFailsWith<IllegalArgumentException> { keyring.rotate(current, owner, ownerId, listOf(member, member), trust) }
        assertFailsWith<IllegalArgumentException> {
            keyring.rotate(current, owner, ownerId, listOf(owner.asMember(ownerId)), trust)
        }
        val unverified = FamilyMember(thirdId, member.publicKeyBase64, member.signPublicKeyBase64)
        assertFailsWith<CryptoException.UntrustedKey> { keyring.rotate(current, owner, ownerId, listOf(member, unverified), trust) }

        current.destroy()
        assertFailsWith<IllegalArgumentException> { keyring.rotate(current, owner, ownerId, listOf(member), trust) }
        assertFailsWith<IllegalArgumentException> { keyring.grant(current, owner, ownerId, member, trust) }
    }

    @Test
    fun rotate_wraps_only_the_members_the_trust_check_saw() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val intruder = session()
        val current = keyring.create(familyId, owner, ownerId).key
        val kept = member.asMember(memberId)
        val members = mutableListOf(kept)
        // The caller's list changes once the check is done, while the new key is generated.
        val trust = MemberTrust { checked ->
            assertEquals(kept.userId, checked.userId)
            members[0] = FamilyMember(memberId, intruder.publicKeyBase64, intruder.signPublicKeyBase64)
        }

        val rotated = keyring.rotate(current, owner, ownerId, members, trust)

        assertEquals(kept.publicKeyBase64, rotated.memberKeys[1].recipientPublicKeyBase64)
        val ownerKeys = listOf(owner.signPublicKeyBase64)
        keyring.open(familyId, 2, rotated.key.publicKeyBase64, rotated.memberKeys[1].wrappedPrivateKey, member, memberId, ownerKeys)
        assertFails {
            keyring.open(familyId, 2, rotated.key.publicKeyBase64, rotated.memberKeys[1].wrappedPrivateKey, intruder, memberId, ownerKeys)
        }
    }

    @Test
    fun ids_that_break_the_context_rules_are_refused_before_generating() = runTest(timeout = timeout) {
        val owner = session()
        assertFailsWith<CryptoException.InvalidEnvelopeContext> { keyring.create("not-a-uuid", owner, ownerId) }
        assertFailsWith<CryptoException.InvalidEnvelopeContext> { keyring.create(familyId, owner, ownerId.uppercase()) }
    }

    @Test
    fun rekey_moves_a_member_record_to_the_rotated_key_at_the_next_revision() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val current = keyring.create(familyId, owner, ownerId).key
        val next = keyring.rotate(current, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap())).key
        val walletId = "5d2c1f0e-3b4a-4f6e-8d7c-9a0b1c2d3e4f"
        val amount = EnvelopeContext("wallets", walletId, "amount", walletId, 3)
        val moved = EnvelopeContext("wallets", walletId, "amount", walletId, 4)
        // A member wrote it under the current key.
        val written = envelope.seal(current.publicKeyBase64, amount, member.signer(memberId), "150000".encodeToByteArray())

        val rekeyed = keyring.rekey(current, next, written, amount, listOf(member.signPublicKeyBase64), moved, owner, ownerId)
        assertEquals(ownerId, rekeyed.signerId)
        assertEquals("150000", envelope.open(next.privateKeyPem, rekeyed, moved, owner.signPublicKeyBase64).decodeToString())
        // Sealed to the new key only.
        assertFailsWith<CryptoException> { envelope.open(current.privateKeyPem, rekeyed, moved, owner.signPublicKeyBase64) }
    }

    @Test
    fun rekey_signs_nothing_it_cannot_verify_and_only_moves_to_the_next_version() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val current = keyring.create(familyId, owner, ownerId).key
        val next = keyring.rotate(current, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap())).key
        val name = EnvelopeContext("families", familyId, "name", familyId, 1)
        val renamed = EnvelopeContext("families", familyId, "name", familyId, 2)
        val written = envelope.seal(current.publicKeyBase64, name, member.signer(memberId), "Keluarga".encodeToByteArray())

        // The writer's key is not among the verified ones: the rotation must stop here.
        assertFailsWith<CryptoException.SignatureInvalid> {
            keyring.rekey(current, next, written, name, listOf(owner.signPublicKeyBase64), renamed, owner, ownerId)
        }
        assertFailsWith<CryptoException.InvalidEnvelopeContext> {
            keyring.rekey(current, next, written, name, listOf(member.signPublicKeyBase64), name, owner, ownerId)
        }
        // Backwards, skipping a version, or into another family's key.
        assertFailsWith<IllegalArgumentException> {
            keyring.rekey(next, current, written, name, listOf(member.signPublicKeyBase64), renamed, owner, ownerId)
        }
        val otherFamily = keyring.create("2b3c4d5e-6f7a-4b2c-9d3e-4f5a6b7c8d9e", owner, ownerId).key
        val otherNext = keyring.rotate(otherFamily, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap())).key
        assertFailsWith<IllegalArgumentException> {
            keyring.rekey(current, otherNext, written, name, listOf(member.signPublicKeyBase64), renamed, owner, ownerId)
        }
    }

    @Test
    fun a_member_seals_their_display_name_to_the_family_and_rotation_moves_it() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val current = keyring.create(familyId, owner, ownerId).key
        val named = FamilyKeyring.displayNameContext(familyId, memberId, 1)
        assertEquals("uangku-env-v3|family_members|$memberId|display_name|$familyId|1", named.canonical)

        val written = envelope.seal(current.publicKeyBase64, named, member.signer(memberId), "Ibu Sari".encodeToByteArray())
        assertEquals("Ibu Sari", envelope.open(current.privateKeyPem, written, named, member.signPublicKeyBase64).decodeToString())
        // Another member's row, or the family's own name, is another context.
        assertFailsWith<CryptoException.SignatureInvalid> {
            envelope.open(current.privateKeyPem, written, FamilyKeyring.displayNameContext(familyId, ownerId, 1), member.signPublicKeyBase64)
        }

        // A manifest record of table family_members, moved to the next key for display_name_revision + 1.
        val next = keyring.rotate(current, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap())).key
        val moved = FamilyKeyring.displayNameContext(familyId, memberId, 2)
        val rekeyed = keyring.rekeyDisplayName(
            current, next, memberId, 1, written, listOf(ownerId), listOf(member.signPublicKeyBase64), owner, ownerId,
        )
        assertEquals(ownerId, rekeyed.signerId)
        assertEquals("Ibu Sari", envelope.open(next.privateKeyPem, rekeyed, moved, owner.signPublicKeyBase64).decodeToString())
        // The plain rekey checks no signer role, so it does not take names.
        assertFailsWith<IllegalArgumentException> {
            keyring.rekey(current, next, written, named, listOf(member.signPublicKeyBase64), moved, owner, ownerId)
        }
    }

    @Test
    fun a_display_name_counts_only_from_the_member_or_a_current_admin() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val third = session()
        val key = keyring.create(familyId, owner, ownerId).key
        val context = FamilyKeyring.displayNameContext(familyId, memberId, 3)
        suspend fun named(by: UnlockedSession, kid: String, name: String = "Ibu Sari") =
            envelope.seal(key.publicKeyBase64, context, by.signer(kid), name.encodeToByteArray())
        suspend fun read(name: HybridEnvelope, signer: UnlockedSession, admins: List<String> = listOf(ownerId), revision: Long = 3) =
            keyring.openDisplayName(key, memberId, revision, name, admins, listOf(signer.signPublicKeyBase64))

        assertEquals("Ibu Sari", read(named(member, memberId), member))
        assertEquals("Ibu Sari", read(named(owner, ownerId), owner))
        // Another member, although their signature verifies, and an admin who has been demoted.
        assertNull(read(named(third, thirdId), third))
        assertNull(read(named(owner, ownerId), owner, admins = emptyList()))
        assertNull(read(named(member, memberId, " "), member))
        assertNull(read(named(member, memberId, ""), member))
        // Claiming an allowed kid does not help without that signer's key; nor does an older revision's name.
        assertFailsWith<CryptoException.SignatureInvalid> { read(named(third, memberId), member) }
        assertFailsWith<CryptoException.SignatureInvalid> { read(named(member, memberId), member, revision = 4) }
    }

    @Test
    fun a_rotation_blanks_a_name_it_may_not_vouch_for_and_goes_on() = runTest(timeout = timeout) {
        val owner = session()
        val demoted = session()
        val current = keyring.create(familyId, owner, ownerId).key
        val next = keyring.rotate(current, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap())).key
        val context = FamilyKeyring.displayNameContext(familyId, memberId, 1)
        val written = envelope.seal(current.publicKeyBase64, context, demoted.signer(thirdId), "Palsu".encodeToByteArray())
        suspend fun rekey(admins: List<String>, signer: UnlockedSession, to: FamilyKey = next) = keyring.rekeyDisplayName(
            current, to, memberId, 1, written, admins, listOf(signer.signPublicKeyBase64), owner, ownerId,
        )

        val blank = rekey(listOf(ownerId), demoted)
        assertEquals(ownerId, blank.signerId)
        val moved = FamilyKeyring.displayNameContext(familyId, memberId, 2)
        assertEquals(0, envelope.open(next.privateKeyPem, blank, moved, owner.signPublicKeyBase64).size)
        assertNull(keyring.openDisplayName(next, memberId, 2, blank, listOf(ownerId), listOf(owner.signPublicKeyBase64)))

        // While still an admin the name is kept, and a signature that does not verify stops the rotation.
        val kept = rekey(listOf(ownerId, thirdId), demoted)
        assertEquals("Palsu", keyring.openDisplayName(next, memberId, 2, kept, listOf(ownerId), listOf(owner.signPublicKeyBase64)))
        assertFailsWith<CryptoException.SignatureInvalid> { rekey(listOf(ownerId, thirdId), owner) }
        assertFailsWith<IllegalArgumentException> { rekey(listOf(ownerId), demoted, to = current) }
    }
}
