package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.Pkcs8Pem
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import com.oratakashi.uangku.core.libs.core_crypto.support.FamilyVectors
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

/**
 * The library against values the PHP reference produced ([FamilyVectors]): a server-side change to the KEK,
 * the AADs or the code algorithm, or a client drifting from them, fails here before any user meets it.
 */
class FamilyVectorTest {

    private val rsa = RsaOaepCryptor()
    private val keyring = FamilyKeyring(rsa, HybridEnvelopeCryptor(rsa, AesGcmCipher(), EcdsaSigner()))
    private val invites = FamilyInvites()
    private val secretKey = UangkuSecretKey.parse(FamilyVectors.FSK_SECRET)

    @Test
    fun family_secret_kek_and_wrap_aad_match_php() = runTest {
        assertEquals(FamilyVectors.FSK_KEK_HEX, hex(FamilySecretKdf.kek(secretKey, FamilyVectors.FSK_FAMILY)))
        assertEquals(
            FamilyVectors.FSK_KEK_OTHER_FAMILY_HEX,
            hex(FamilySecretKdf.kek(secretKey, "00000000-0000-4000-8000-000000000001")),
        )
        assertEquals(FamilyVectors.FSK_AAD_V1_G1, FamilySecretKdf.aad(FamilyVectors.FSK_FAMILY, 1, 1))
        assertEquals(FamilyVectors.FSK_AAD_V7_G3, FamilySecretKdf.aad(FamilyVectors.FSK_FAMILY, 7, 3))
        assertEquals(FamilyVectors.FSK_KEK_AAD_G3, FamilyKeyring.secretKekContext(FamilyVectors.FSK_FAMILY, 3).canonical)
        assertEquals(
            FamilyVectors.FSK_KEK_AAD_OTHER_FAMILY_G2,
            FamilyKeyring.secretKekContext("9b8a7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", 2).canonical,
        )
    }

    @Test
    fun a_php_secret_wrap_opens_to_its_family_key() = runTest(timeout = 120.seconds) {
        val enc = rsa.generateKeyPair()
        val sign = EcdsaSigner().generateKeyPair()
        val member = UnlockedSession(SecretBytes.wrap(ByteArray(32)), enc.privateKeyPem, enc.publicKeyBase64, sign.privateKeyDer, sign.publicKeyBase64)
        val memberId = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
        val secret = keyring.deriveSecret(FamilyVectors.FSK_FAMILY, secretKey, FamilyVectors.FSK_GENERATION)

        val granted = keyring.selfGrant(
            FamilyVectors.FSK_FAMILY, FamilyVectors.FSK_KEY_VERSION, FamilyVectors.fskPublicKeyBase64,
            FamilyVectors.fskWrap, secret, member, memberId, null,
        )
        val der = Pkcs8Pem.toDer(granted.key.privateKeyPem.copyBytes())
        val digest = CryptographyProvider.Default.get(SHA256).hasher().hash(der)
        assertEquals(FamilyVectors.FSK_DER_SHA256, EncodingUtils.encodeHex(digest))

        assertEquals(FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT, FamilyKeyFingerprint.of(FamilyVectors.fskPublicKeyBase64))

        // Bound to its key version and generation.
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.selfGrant(
                FamilyVectors.FSK_FAMILY, FamilyVectors.FSK_KEY_VERSION + 1, FamilyVectors.fskPublicKeyBase64,
                FamilyVectors.fskWrap, secret, member, memberId, null,
            )
        }
        assertFailsWith<CryptoException.IntegrityCheckFailure> {
            keyring.selfGrant(
                FamilyVectors.FSK_FAMILY, FamilyVectors.FSK_KEY_VERSION, FamilyVectors.fskPublicKeyBase64, FamilyVectors.fskWrap,
                keyring.deriveSecret(FamilyVectors.FSK_FAMILY, secretKey, FamilyVectors.FSK_GENERATION - 1), member, memberId, null,
            )
        }
    }

    @Test
    fun invitation_keys_aads_and_codes_match_php() = runTest {
        val inviteSecret = EncodingUtils.decodeHex(FamilyVectors.INVITE_SECRET_HEX)
        assertEquals(FamilyVectors.INVITE_SEED_HEX, EncodingUtils.encodeHex(invites.hkdf(inviteSecret, FamilyInvites.INFO_TOTP)))
        assertEquals(
            FamilyVectors.INVITE_PREVIEW_KEY_HEX,
            EncodingUtils.encodeHex(invites.hkdf(inviteSecret, FamilyInvites.INFO_PREVIEW)),
        )
        assertEquals(
            FamilyVectors.INVITE_AAD_PREVIEW,
            FamilyInvites.aad(FamilyInvites.PART_PREVIEW, FamilyVectors.INVITE_ID).decodeToString(),
        )
        assertEquals(
            FamilyVectors.INVITE_AAD_SECRET,
            FamilyInvites.aad(FamilyInvites.PART_SECRET, FamilyVectors.INVITE_ID).decodeToString(),
        )

        val invitation = invites.create(
            FamilyVectors.INVITE_ID, inviteSecret.copyOf(), EncodingUtils.decodeHex(FamilyVectors.INVITE_UNSEAL_HEX),
            "{}", secretKey, FamilyVectors.FSK_PUBLIC_KEY_FINGERPRINT,
        )
        assertEquals(FamilyVectors.INVITE_SEED_HEX, EncodingUtils.encodeHex(EncodingUtils.decodeBase64(invitation.totpSeedBase64)))
        for (case in FamilyVectors.codes) {
            assertEquals(case.step, FamilyInvites.step(case.epochSeconds), "step of ${case.epochSeconds}")
            assertEquals(case.code, invites.code(invitation, case.epochSeconds), "code at ${case.epochSeconds}")
        }
        for ((input, expected) in FamilyVectors.normalize) {
            assertEquals(expected, FamilyInvites.normalizeCode(input), "normalize '$input'")
        }
    }

    @Test
    fun php_sealed_preview_and_secret_open() = runTest {
        val qr = FamilyInviteQr(
            FamilyVectors.INVITE_ID, "00000000",
            SecretBytes.wrap(EncodingUtils.decodeHex(FamilyVectors.INVITE_PREVIEW_KEY_HEX)), FamilyVectors.INVITE_SEALED_SECRET,
        )
        val preview = invites.openPreview(qr, FamilyVectors.INVITE_SEALED_PREVIEW)
        assertEquals(FamilyVectors.INVITE_PREVIEW_FAMILY, preview.familyName)
        assertEquals(FamilyVectors.INVITE_PREVIEW_INVITER, preview.inviterName)

        val unsealKey = EncodingUtils.encodeBase64(EncodingUtils.decodeHex(FamilyVectors.INVITE_UNSEAL_HEX))
        assertEquals(secretKey, invites.openSecret(qr, unsealKey))

        // The same blobs under another invitation id do not open.
        val moved = FamilyInviteQr("00000000-0000-4000-8000-000000000001", "00000000", qr.previewKey, qr.sealedSecret)
        assertFailsWith<CryptoException.IntegrityCheckFailure> { invites.openPreview(moved, FamilyVectors.INVITE_SEALED_PREVIEW) }
        assertFailsWith<CryptoException.IntegrityCheckFailure> { invites.openSecret(moved, unsealKey) }
    }

    private fun hex(key: SecretBytes) = EncodingUtils.encodeHex(key.copyBytes())
}
