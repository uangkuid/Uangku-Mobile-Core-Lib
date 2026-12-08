package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeContext
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyFingerprint
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyPinStore
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.storage.InMemorySecureStorage
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
    fun ids_that_break_the_context_rules_are_refused_before_generating() = runTest(timeout = timeout) {
        val owner = session()
        assertFailsWith<CryptoException.InvalidEnvelopeContext> { keyring.create("not-a-uuid", owner, ownerId) }
        assertFailsWith<CryptoException.InvalidEnvelopeContext> { keyring.create(familyId, owner, ownerId.uppercase()) }
    }
}
