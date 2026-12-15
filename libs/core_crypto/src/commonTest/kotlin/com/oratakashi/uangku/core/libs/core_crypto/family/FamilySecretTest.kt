package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.Pkcs8Pem
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds

/**
 * Family Secret Key (`docs/encryption.md` §9.2): a member who holds the Secret Key opens the family key
 * without an admin. The negative cases are what a compromised server would try: serve the wrap of another
 * family, version or generation, swap the family public key, or hand an admin a stale KEK to carry forward.
 */
class FamilySecretTest {

    private val rsa = RsaOaepCryptor()
    private val signer = EcdsaSigner()
    private val envelope = HybridEnvelopeCryptor(rsa, AesGcmCipher(), signer)
    private val keyring = FamilyKeyring(rsa, envelope)
    private val timeout = 180.seconds

    private val familyId = "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
    private val otherFamilyId = "2b3c4d5e-6f70-4b2c-9d3e-4f5a6b7c8d9e"
    private val ownerId = "0b8f6a3e-6f3b-4c55-9a7e-2f0d1c9b8a71"
    private val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"

    private suspend fun session(): UnlockedSession {
        val enc = rsa.generateKeyPair()
        val sign = signer.generateKeyPair()
        return UnlockedSession(
            SecretBytes.wrap(ByteArray(32)), enc.privateKeyPem, enc.publicKeyBase64, sign.privateKeyDer, sign.publicKeyBase64,
        )
    }

    private fun der(key: FamilyKey) = Pkcs8Pem.toDer(key.privateKeyPem.copyBytes())

    @Test
    fun a_member_with_the_secret_opens_the_family_key_and_grants_it_to_themself() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val created = keyring.create(familyId, owner, ownerId)
        val secretKey = UangkuSecretKey.generate()
        val wrap = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, secretKey, 1), owner, ownerId)
        assertEquals(1L, wrap.keyVersion)
        assertEquals(1L, wrap.secretGeneration)
        assertEquals(ownerId, wrap.secretKek.signerId)

        // The member typed or scanned the Secret Key: no admin involved.
        val granted = keyring.selfGrant(
            familyId, 1, created.key.publicKeyBase64, wrap.secretWrappedPrivateKey,
            keyring.deriveSecret(familyId, UangkuSecretKey.parse(secretKey.formatted), 1), member, memberId, null,
        )
        assertContentEquals(der(created.key), der(granted.key))
        assertEquals(memberId, granted.ownMemberKey.userId)
        assertEquals(memberId, granted.ownMemberKey.wrappedPrivateKey.signerId)
        assertEquals(member.publicKeyBase64, granted.ownMemberKey.recipientPublicKeyBase64)

        // The next device opens the self-granted wrap like any other, with the member's own signing key.
        val reopened = keyring.open(
            familyId, 1, created.key.publicKeyBase64, granted.ownMemberKey.wrappedPrivateKey, member, memberId,
            listOf(member.signPublicKeyBase64),
        )
        assertContentEquals(der(created.key), der(reopened))
    }

    @Test
    fun a_wrong_secret_generation_version_family_or_public_key_does_not_open() = runTest(timeout = timeout) {
        val owner = session()
        val created = keyring.create(familyId, owner, ownerId)
        val other = rsa.generateKeyPair()
        val secretKey = UangkuSecretKey.generate()
        val wrap = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, secretKey, 2), owner, ownerId)
        val publicKey = created.key.publicKeyBase64
        val wrapped = wrap.secretWrappedPrivateKey

        suspend fun selfGrant(secret: FamilySecret, keyVersion: Long = 1, key: String = publicKey, family: String = familyId) =
            keyring.selfGrant(family, keyVersion, key, wrapped, secret, owner, ownerId, null)

        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            selfGrant(keyring.deriveSecret(familyId, UangkuSecretKey.generate(), 2))
        }
        assertFailsWith<CryptoException.IntegrityCheckFailure> { selfGrant(keyring.deriveSecret(familyId, secretKey, 1)) }
        assertFailsWith<CryptoException.IntegrityCheckFailure> { selfGrant(keyring.deriveSecret(familyId, secretKey, 2), keyVersion = 2) }
        // Another family's id derives another KEK, and its AAD differs anyway.
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            selfGrant(keyring.deriveSecret(otherFamilyId, secretKey, 2), family = otherFamilyId)
        }
        assertFailsWith<IllegalArgumentException> { selfGrant(keyring.deriveSecret(otherFamilyId, secretKey, 2)) }
        assertFailsWith<CryptoException.KeyMismatch> {
            selfGrant(keyring.deriveSecret(familyId, secretKey, 2), key = other.publicKeyBase64)
        }
        assertFailsWith<CryptoException.InvalidEnvelopeContext> { keyring.deriveSecret(familyId, secretKey, 0) }
        assertFailsWith<CryptoException.InvalidEnvelopeContext> { keyring.deriveSecret("NOT-A-UUID", secretKey, 1) }
    }

    @Test
    fun an_admin_opens_secret_kek_and_rotation_carries_the_secret_to_the_next_key() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val created = keyring.create(familyId, owner, ownerId)
        val secretKey = UangkuSecretKey.generate()
        val wrap = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, secretKey, 1), owner, ownerId)

        val fromKek = keyring.openSecret(created.key, wrap.secretKek, 1, listOf(owner.signPublicKeyBase64))
        assertFailsWith<CryptoException.SignatureInvalid> {
            keyring.openSecret(created.key, wrap.secretKek, 1, listOf(member.signPublicKeyBase64))
        }

        val rotated = keyring.rotate(
            created.key, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap()), fromKek, wrap.secretWrappedPrivateKey,
        )
        val next = assertNotNull(rotated.secretWrap)
        assertEquals(2L, next.keyVersion)
        assertEquals(1L, next.secretGeneration)

        // The same Secret Key opens version 2, and its secret_kek is sealed to version 2.
        val granted = keyring.selfGrant(
            familyId, 2, rotated.key.publicKeyBase64, next.secretWrappedPrivateKey,
            keyring.deriveSecret(familyId, secretKey, 1), member, memberId, null,
        )
        assertContentEquals(der(rotated.key), der(granted.key))
        keyring.openSecret(rotated.key, next.secretKek, 1, listOf(owner.signPublicKeyBase64))
        // Same context (the generation did not change): only the key it is sealed to tells the versions apart.
        assertFailsWith<CryptoException.DecryptionFailure> {
            keyring.openSecret(rotated.key, wrap.secretKek, 1, listOf(owner.signPublicKeyBase64))
        }

        assertNull(keyring.rotate(created.key, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap())).secretWrap)
    }

    @Test
    fun rotation_refuses_a_stale_or_mismatched_secret() = runTest(timeout = timeout) {
        val owner = session()
        val created = keyring.create(familyId, owner, ownerId)
        val oldSecret = UangkuSecretKey.generate()
        val newSecret = UangkuSecretKey.generate()
        val old = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, oldSecret, 1), owner, ownerId)
        // "Change Secret Key": generation 2 on the same key version, so both secret_kek are sealed to the same family key.
        val current = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, newSecret, 2), owner, ownerId)
        val trust = SafetyNumberTrust(emptyMap())

        // The generation is in the context: the old secret_kek does not open as the current one, nor the reverse.
        val signers = listOf(owner.signPublicKeyBase64)
        assertFailsWith<CryptoException.SignatureInvalid> { keyring.openSecret(created.key, old.secretKek, 2, signers) }
        assertFailsWith<CryptoException.SignatureInvalid> { keyring.openSecret(created.key, current.secretKek, 1, signers) }
        keyring.openSecret(created.key, current.secretKek, 2, signers)

        // The old Secret Key under the current generation's number: rotate checks it against the wrap as well.
        val staleKek = keyring.deriveSecret(familyId, oldSecret, 2)
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.rotate(created.key, owner, ownerId, emptyList(), trust, staleKek, current.secretWrappedPrivateKey)
        }
        // Nor the old pair whole, once the device knows the generation is 2.
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.rotate(created.key, owner, ownerId, emptyList(), trust, staleKek, old.secretWrappedPrivateKey)
        }
        // A wrap of another family key under the right secret.
        val stranger = keyring.create(familyId, owner, ownerId)
        val foreign = keyring.sealSecret(stranger.key, keyring.deriveSecret(familyId, newSecret, 2), owner, ownerId)
        assertFailsWith<CryptoException.KeyMismatch> {
            keyring.rotate(
                created.key, owner, ownerId, emptyList(), trust, keyring.deriveSecret(familyId, newSecret, 2),
                foreign.secretWrappedPrivateKey,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            keyring.rotate(created.key, owner, ownerId, emptyList(), trust, keyring.deriveSecret(familyId, newSecret, 2))
        }
        val typed = keyring.rotate(
            created.key, owner, ownerId, emptyList(), trust, keyring.deriveSecret(familyId, newSecret, 2),
            current.secretWrappedPrivateKey,
        )
        assertEquals(2L, assertNotNull(typed.secretWrap).secretGeneration)
    }

    @Test
    fun a_candidate_is_resealed_only_under_the_current_secret() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val created = keyring.create(familyId, owner, ownerId)
        val oldSecret = UangkuSecretKey.generate()
        val newSecret = UangkuSecretKey.generate()
        val old = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, oldSecret, 1), owner, ownerId)
        val candidate = keyring.rotate(
            created.key, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap()),
            keyring.deriveSecret(familyId, oldSecret, 1), old.secretWrappedPrivateKey,
        ).key
        // The Secret Key changes before the commit, which then answers 409 secret_generation_changed.
        val current = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, newSecret, 2), owner, ownerId)

        suspend fun reseal(secret: FamilySecret, wrapped: String = current.secretWrappedPrivateKey, to: FamilyKey = candidate) =
            keyring.resealSecret(created.key, to, secret, wrapped, owner, ownerId)

        // The old Secret Key typed under the new generation.
        assertFailsWith<CryptoException.IntegrityCheckFailure> { reseal(keyring.deriveSecret(familyId, oldSecret, 2)) }
        val stranger = keyring.create(familyId, owner, ownerId)
        val foreign = keyring.sealSecret(stranger.key, keyring.deriveSecret(familyId, newSecret, 2), owner, ownerId)
        assertFailsWith<CryptoException.KeyMismatch> {
            reseal(keyring.deriveSecret(familyId, newSecret, 2), foreign.secretWrappedPrivateKey)
        }
        assertFailsWith<IllegalArgumentException> { reseal(keyring.deriveSecret(familyId, newSecret, 2), to = created.key) }

        // From secret_kek, without typing the Secret Key.
        val wrap = reseal(keyring.openSecret(created.key, current.secretKek, 2, listOf(owner.signPublicKeyBase64)))
        assertEquals(2L, wrap.keyVersion)
        assertEquals(2L, wrap.secretGeneration)
        val granted = keyring.selfGrant(
            familyId, 2, candidate.publicKeyBase64, wrap.secretWrappedPrivateKey,
            keyring.deriveSecret(familyId, newSecret, 2), member, memberId, null,
        )
        assertContentEquals(der(candidate), der(granted.key))
    }

    @Test
    fun a_rotation_with_a_new_secret_shuts_the_old_one_out() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val created = keyring.create(familyId, owner, ownerId)
        val oldSecret = UangkuSecretKey.generate()
        val old = keyring.sealSecret(created.key, keyring.deriveSecret(familyId, oldSecret, 1), owner, ownerId)
        val signers = listOf(owner.signPublicKeyBase64)

        val kept = FamilyMember(memberId, member.publicKeyBase64, member.signPublicKeyBase64)
        val trust = SafetyNumberTrust(mapOf(memberId to kept.fingerprint().safetyNumber))
        val rotated = keyring.rotateWithNewSecret(created.key, owner, ownerId, listOf(kept), trust, 1)
        val newSecret = assertNotNull(rotated.newSecretKey)
        val wrap = assertNotNull(rotated.secretWrap)
        assertNotEquals(oldSecret, newSecret)
        assertEquals(2L, wrap.keyVersion)
        assertEquals(2L, wrap.secretGeneration)
        assertEquals(listOf(ownerId, memberId), rotated.memberKeys.map { it.userId })

        suspend fun selfGrant(secret: FamilySecret) = keyring.selfGrant(
            familyId, 2, rotated.key.publicKeyBase64, wrap.secretWrappedPrivateKey, secret, member, memberId, null,
        )
        assertContentEquals(der(rotated.key), der(selfGrant(keyring.deriveSecret(familyId, newSecret, 2)).key))
        // What a removed member holds: the old Secret Key (under either generation) and the old family key.
        for (generation in 1L..2L) {
            assertFailsWith<CryptoException.IntegrityCheckFailure> { selfGrant(keyring.deriveSecret(familyId, oldSecret, generation)) }
        }
        assertFailsWith<CryptoException> { keyring.openSecret(created.key, wrap.secretKek, 2, signers) }
        keyring.openSecret(rotated.key, wrap.secretKek, 2, signers)

        // 409 secret_generation_changed: the same candidate under its own new secret, for the generation after.
        val resealed = keyring.sealSecret(rotated.key, keyring.deriveSecret(familyId, newSecret, 3), owner, ownerId)
        assertEquals(3L, resealed.secretGeneration)
        keyring.openSecret(rotated.key, resealed.secretKek, 3, signers)

        // Carrying the secret over never reports a new one.
        val carried = keyring.rotate(
            created.key, owner, ownerId, emptyList(), SafetyNumberTrust(emptyMap()), keyring.deriveSecret(familyId, oldSecret, 1),
            old.secretWrappedPrivateKey,
        )
        assertNull(carried.newSecretKey)
    }

    @Test
    fun a_new_secret_can_be_the_first_and_keeps_the_rotation_checks() = runTest(timeout = timeout) {
        val owner = session()
        val stranger = session()
        val created = keyring.create(familyId, owner, ownerId)
        val trust = SafetyNumberTrust(emptyMap())

        val first = keyring.rotateWithNewSecret(created.key, owner, ownerId, emptyList(), trust, 0)
        assertEquals(1L, assertNotNull(first.secretWrap).secretGeneration)

        assertFailsWith<CryptoException.InvalidEnvelopeContext> {
            keyring.rotateWithNewSecret(created.key, owner, ownerId, emptyList(), trust, -1)
        }
        val unverified = FamilyMember(memberId, stranger.publicKeyBase64, stranger.signPublicKeyBase64)
        assertFailsWith<CryptoException.UntrustedKey> {
            keyring.rotateWithNewSecret(created.key, owner, ownerId, listOf(unverified), trust, 0)
        }
        created.key.destroy()
        assertFailsWith<IllegalArgumentException> { keyring.rotateWithNewSecret(created.key, owner, ownerId, emptyList(), trust, 0) }
    }

    @Test
    fun a_self_grant_takes_only_the_family_key_the_qr_named() = runTest(timeout = timeout) {
        val owner = session()
        val member = session()
        val created = keyring.create(familyId, owner, ownerId)
        val secretKey = UangkuSecretKey.generate()
        val invites = FamilyInvites()
        val qr = invites.parseQrFrame(invites.qrFrame(invites.create("Keluarga", "Ayah", secretKey, created.key), 0))
        val secret = keyring.deriveSecret(familyId, secretKey, 1)
        suspend fun selfGrant(key: FamilyKey, fingerprint: String?) = keyring.selfGrant(
            familyId, 1, key.publicKeyBase64, keyring.sealSecret(key, secret, owner, ownerId).secretWrappedPrivateKey, secret,
            member, memberId, fingerprint,
        )

        assertContentEquals(der(created.key), der(selfGrant(created.key, qr.familyKeyFingerprint).key))

        // Someone with the Secret Key and the server makes up a whole family key: everything else about it checks out.
        val forged = keyring.create(familyId, owner, ownerId).key
        selfGrant(forged, null)
        assertFailsWith<CryptoException.UntrustedKey> { selfGrant(forged, qr.familyKeyFingerprint) }
        assertFailsWith<CryptoException.InvalidCiphertextFormat> { selfGrant(created.key, "not a fingerprint") }
    }

    @Test
    fun pkcs8_pem_and_der_round_trip() = runTest(timeout = timeout) {
        val pem = rsa.generateKeyPair().privateKeyPem.copyBytes()
        val der = Pkcs8Pem.toDer(pem)
        assertEquals(0x30, der[0].toInt() and 0xFF)
        assertContentEquals(der, Pkcs8Pem.toDer(Pkcs8Pem.fromDer(der)))
        assertFailsWith<CryptoException.DecryptionFailure> { Pkcs8Pem.toDer("not a key".encodeToByteArray()) }
    }
}
