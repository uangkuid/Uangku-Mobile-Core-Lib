package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.HKDF
import dev.whyoleg.cryptography.algorithms.HMAC
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.random.CryptographyRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * A time-based family invitation as the inviting client holds it (`docs/encryption.md` §9.3), made by
 * [FamilyInvites.create]. Send `POST /family/{id}/invite` `{ id, totp_seed, unseal_key, sealed_preview }`
 * with [id], [totpSeedBase64], [unsealKeyBase64] and [sealedPreview]; then show
 * [FamilyInvites.qrFrame] (and the typed [FamilyInvites.code]) again every 30 seconds until someone joins
 * or the invitation expires (300 s). The preview key and [sealedSecret] go into the QR only, never to the
 * server. [destroy] it when the invitation is done.
 *
 * @property sealedSecret the Family Secret Key sealed under the unseal key, or null when the family has none.
 * @property familyKeyFingerprint base64 SHA-256 of the family public key (SPKI DER), for the QR only.
 * @since 14 December 2026
 */
class FamilyInvitation internal constructor(
    val id: String,
    internal val totpSeed: SecretBytes,
    internal val previewKey: SecretBytes,
    internal val unsealKey: SecretBytes,
    val sealedPreview: String,
    val sealedSecret: String?,
    val familyKeyFingerprint: String,
) {
    /** Send as `totp_seed`. */
    val totpSeedBase64: String get() = EncodingUtils.encodeBase64(totpSeed.copyBytes())

    /** Send as `unseal_key`: the server hands it only to the member who joins. */
    val unsealKeyBase64: String get() = EncodingUtils.encodeBase64(unsealKey.copyBytes())

    val isDestroyed: Boolean get() = totpSeed.isDestroyed

    /** Zeroizes the keys. Idempotent. */
    fun destroy() {
        totpSeed.destroy()
        previewKey.destroy()
        unsealKey.destroy()
    }
}

/**
 * What a scanned invitation QR carries ([FamilyInvites.parseQrFrame]): join with `{ invitation_id: id, code }`,
 * fetch `GET /family/invite/{id}/preview` and open it with [previewKey] ([FamilyInvites.openPreview]); after the
 * join, open [sealedSecret] with the `unseal_key` the join returns ([FamilyInvites.openSecret]).
 *
 * @property familyKeyFingerprint the family key the inviter holds: pass it to [FamilyKeyring.selfGrant]. Always set
 *   when [sealedSecret] is.
 */
class FamilyInviteQr internal constructor(
    val id: String,
    val code: String,
    internal val previewKey: SecretBytes,
    val sealedSecret: String?,
    val familyKeyFingerprint: String? = null,
) {
    /** Zeroizes the preview key. Idempotent. */
    fun destroy() = previewKey.destroy()
}

/** The sealed preview of an invitation: the family's name and the inviter's, as the inviting client wrote them. */
class FamilyInvitePreview(val familyName: String, val inviterName: String)

/**
 * Crypto of the time-based family invitation (`docs/encryption.md` §9.3), byte-identical with PHP
 * `App\Helpers\InviteTotp`:
 *
 * ```
 * totp_seed      = HKDF-SHA256(invite_secret, salt ∅, "uangku-invite-totp-v1",    32)
 * K_p            = HKDF-SHA256(invite_secret, salt ∅, "uangku-invite-preview-v1", 32)
 * sealed_preview = SealedData(K_p, {"family","inviter"}, AAD "uangku-invite-v1|preview|<id>")
 * sealed_secret  = SealedData(K_q, Family Secret Key,  AAD "uangku-invite-v1|secret|<id>")
 * family_key     = base64(SHA-256(family public_key as SPKI DER))
 * code(step)     = 8 Crockford base32 chars of 5 bytes of HMAC-SHA256(totp_seed, step as 8-byte BE)
 *                  at offset (last byte & 0x0f); step = floor(unix / 30)
 * ```
 *
 * @since 14 December 2026
 */
class FamilyInvites(
    private val symmetricCipher: SymmetricCipher = AesGcmCipher(),
    private val provider: CryptographyProvider = CryptographyProvider.Default,
) {

    /**
     * A new invitation: a random lowercase UUID v4 id, `invite_secret` and unseal key (`K_q`). [familyName] and
     * [inviterName] are sealed as the preview; [familySecretKey], when the family has one, is sealed for the QR.
     * The QR also names [familyKey], the family key this device opened, so a joiner refuses any other one.
     *
     * @throws IllegalArgumentException if [familyKey] is destroyed.
     */
    suspend fun create(
        familyName: String,
        inviterName: String,
        familySecretKey: UangkuSecretKey?,
        familyKey: FamilyKey,
    ): FamilyInvitation {
        require(!familyKey.isDestroyed) { "The family key has been destroyed" }
        val fingerprint = FamilyKeyFingerprint.of(familyKey.publicKeyBase64)
        val preview = buildJsonObject {
            put(PREVIEW_FAMILY, familyName)
            put(PREVIEW_INVITER, inviterName)
        }.toString()
        return create(
            randomUuidV4(), CryptographyRandom.nextBytes(KEY_SIZE), CryptographyRandom.nextBytes(KEY_SIZE), preview,
            familySecretKey, fingerprint,
        )
    }

    /** [create] from fixed inputs, for the cross vectors. Takes ownership of [inviteSecret] and [unsealKey], also when it fails. */
    internal suspend fun create(
        id: String,
        inviteSecret: ByteArray,
        unsealKey: ByteArray,
        previewJson: String,
        familySecretKey: UangkuSecretKey?,
        familyKeyFingerprint: String,
    ): FamilyInvitation {
        val kq = SecretBytes.wrap(unsealKey)
        var seed: SecretBytes? = null
        var previewKey: SecretBytes? = null
        try {
            checkId(id)
            seed = SecretBytes.wrap(hkdf(inviteSecret, INFO_TOTP))
            previewKey = SecretBytes.wrap(hkdf(inviteSecret, INFO_PREVIEW))
            val sealedPreview = symmetricCipher.seal(previewKey, previewJson.encodeToByteArray(), aad(PART_PREVIEW, id)).toBase64()
            val sealedSecret = familySecretKey?.let {
                symmetricCipher.seal(kq, it.formatted.encodeToByteArray(), aad(PART_SECRET, id)).toBase64()
            }
            return FamilyInvitation(id, seed, previewKey, kq, sealedPreview, sealedSecret, familyKeyFingerprint)
        } catch (e: Throwable) {
            seed?.destroy()
            previewKey?.destroy()
            kq.destroy()
            throw e
        } finally {
            inviteSecret.fill(0)
        }
    }

    /** The code to type at [epochSeconds] (Unix time); the same code the QR carries. */
    suspend fun code(invitation: FamilyInvitation, epochSeconds: Long): String {
        val step = step(epochSeconds) // refuses a bad time before the seed is copied
        return code(invitation.totpSeed.copyBytes(), step)
    }

    /**
     * The QR payload at [epochSeconds]:
     * `{"type":"uangku-invite-v1","id","code","preview_key","sealed_secret","family_key"}`
     * (`sealed_secret` left out when the family has no Secret Key). Rebuild it every [STEP_SECONDS].
     */
    suspend fun qrFrame(invitation: FamilyInvitation, epochSeconds: Long): String = buildJsonObject {
        put(QR_TYPE, QR_TYPE_VALUE)
        put(QR_ID, invitation.id)
        put(QR_CODE, code(invitation, epochSeconds))
        put(QR_PREVIEW_KEY, EncodingUtils.encodeBase64(invitation.previewKey.copyBytes()))
        invitation.sealedSecret?.let { put(QR_SEALED_SECRET, it) }
        put(QR_FAMILY_KEY, invitation.familyKeyFingerprint)
    }.toString()

    /**
     * Reads a scanned QR payload. A `sealed_secret` that could never open is refused here, before the join uses up
     * the invitation; whether it is authentic only shows in [openSecret]. So is one without a `family_key`: the joiner
     * could not tell the family's key from one the server made up.
     *
     * @throws CryptoException.InvalidCiphertextFormat if it is not an invitation frame of this version.
     */
    fun parseQrFrame(frame: String): FamilyInviteQr {
        val json = try {
            Json.parseToJsonElement(frame) as JsonObject
        } catch (_: Throwable) {
            throw invalidFrame("not a JSON object")
        }
        if (json.string(QR_TYPE) != QR_TYPE_VALUE) throw invalidFrame("type")
        val id = json.string(QR_ID)?.takeIf { UUID.matches(it) } ?: throw invalidFrame(QR_ID)
        val code = json.string(QR_CODE)?.let(::normalizeCode) ?: throw invalidFrame(QR_CODE)
        val sealedSecret = if (QR_SEALED_SECRET in json) {
            json.string(QR_SEALED_SECRET)?.takeIf(::isSealedSecret) ?: throw invalidFrame(QR_SEALED_SECRET)
        } else {
            null
        }
        val familyKey = if (QR_FAMILY_KEY in json) {
            json.string(QR_FAMILY_KEY)?.takeIf(FamilyKeyFingerprint::isValid) ?: throw invalidFrame(QR_FAMILY_KEY)
        } else {
            null
        }
        if (sealedSecret != null && familyKey == null) throw invalidFrame(QR_FAMILY_KEY)
        val previewKey = json.string(QR_PREVIEW_KEY)?.let(::decodeKey) ?: throw invalidFrame(QR_PREVIEW_KEY)
        return FamilyInviteQr(id, code, SecretBytes.wrap(previewKey), sealedSecret, familyKey)
    }

    /**
     * Opens `sealed_preview` from `GET /family/invite/{id}/preview` with the QR's preview key.
     *
     * @throws CryptoException.IntegrityCheckFailure if it was sealed for another invitation or tampered with.
     * @throws CryptoException.InvalidCiphertextFormat if what opened is not a preview.
     */
    suspend fun openPreview(qr: FamilyInviteQr, sealedPreview: String): FamilyInvitePreview {
        val plaintext = symmetricCipher.open(qr.previewKey, SealedData.fromBase64(sealedPreview), aad(PART_PREVIEW, qr.id))
        val json = try {
            Json.parseToJsonElement(plaintext.decodeToString()) as JsonObject
        } catch (_: Throwable) {
            null
        }
        val family = json?.string(PREVIEW_FAMILY)
        val inviter = json?.string(PREVIEW_INVITER)
        if (family == null || inviter == null) throw CryptoException.InvalidCiphertextFormat("not an invitation preview")
        return FamilyInvitePreview(family, inviter)
    }

    /**
     * Opens the QR's `sealed_secret` with the `unseal_key` that `POST /family/join` returned to the joiner.
     *
     * @throws IllegalArgumentException if the QR carried no secret.
     * @throws CryptoException.IntegrityCheckFailure if the key or invitation is not the one it was sealed for.
     * @throws CryptoException.InvalidSecretKeyFormat if what opened is not a Secret Key.
     */
    suspend fun openSecret(qr: FamilyInviteQr, unsealKeyBase64: String): UangkuSecretKey {
        val sealed = requireNotNull(qr.sealedSecret) { "The invitation carries no Family Secret Key" }
        val key = SecretBytes.wrap(decodeKey(unsealKeyBase64) ?: throw CryptoException.InvalidCiphertextFormat("unseal_key"))
        try {
            val plaintext = symmetricCipher.open(key, SealedData.fromBase64(sealed), aad(PART_SECRET, qr.id))
            return UangkuSecretKey.parse(plaintext.decodeToString())
        } finally {
            key.destroy()
        }
    }

    internal suspend fun code(seed: ByteArray, step: Long): String {
        require(step >= 0) { "Negative time step" }
        val counter = ByteArray(8) { (step ushr (56 - 8 * it)).toByte() }
        val mac = try {
            provider.get(HMAC).keyDecoder(SHA256).decodeFromByteArray(HMAC.Key.Format.RAW, seed)
                .signatureGenerator().generateSignature(counter)
        } catch (e: Throwable) {
            throw CryptoException.KeyDerivationFailure(e)
        } finally {
            seed.fill(0)
        }
        val offset = mac.last().toInt() and 0x0F
        var value = 0L
        for (i in 0 until 5) value = (value shl 8) or (mac[offset + i].toLong() and 0xFF)
        mac.fill(0)
        return buildString(CODE_LENGTH) {
            for (i in CODE_LENGTH - 1 downTo 0) append(ALPHABET[((value ushr (i * 5)) and 0x1F).toInt()])
        }
    }

    internal suspend fun hkdf(ikm: ByteArray, info: String): ByteArray {
        var derived: ByteArray? = null
        try {
            return withContext(Dispatchers.Default) {
                try {
                    provider.get(HKDF).secretDerivation(
                        digest = SHA256,
                        outputSize = (KEY_SIZE * 8).bits,
                        salt = null, // ≡ PHP hash_hkdf(salt = "")
                        info = info.encodeToByteArray(),
                    ).deriveSecretToByteArray(ikm).also { derived = it }
                } catch (e: Throwable) {
                    throw CryptoException.KeyDerivationFailure(e)
                }
            }
        } catch (e: Throwable) {
            derived?.fill(0) // withContext can drop a finished result when the caller was cancelled
            throw e
        }
    }

    companion object {
        /** Seconds per code. */
        const val STEP_SECONDS = 30L

        /** Characters per code. */
        const val CODE_LENGTH = 8

        /** Crockford base32, upper case. */
        const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

        internal const val INFO_TOTP = "uangku-invite-totp-v1"
        internal const val INFO_PREVIEW = "uangku-invite-preview-v1"
        internal const val AAD_PREFIX = "uangku-invite-v1"
        internal const val PART_PREVIEW = "preview"
        internal const val PART_SECRET = "secret"
        private const val KEY_SIZE = 32

        private const val QR_TYPE = "type"
        private const val QR_TYPE_VALUE = "uangku-invite-v1"
        private const val QR_ID = "id"
        private const val QR_CODE = "code"
        private const val QR_PREVIEW_KEY = "preview_key"
        private const val QR_SEALED_SECRET = "sealed_secret"
        private const val QR_FAMILY_KEY = "family_key"
        private const val PREVIEW_FAMILY = "family"
        private const val PREVIEW_INVITER = "inviter"
        private val UUID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

        /** `floor(epochSeconds / 30)`. */
        fun step(epochSeconds: Long): Long {
            require(epochSeconds >= 0) { "Time before the Unix epoch" }
            return epochSeconds / STEP_SECONDS
        }

        /**
         * A typed code as the server compares it: spaces and dashes dropped, upper case, I/L → 1 and O → 0.
         * Null when it cannot be a code (PHP `InviteTotp::normalize`). Send the result as `code`.
         */
        fun normalizeCode(input: String): String? {
            val code = buildString(input.length) {
                for (c in input) {
                    if (c == '-' || c in PCRE_SPACE) continue
                    append(
                        when (val upper = if (c in 'a'..'z') c - ('a' - 'A') else c) {
                            'I', 'L' -> '1'
                            'O' -> '0'
                            else -> upper
                        },
                    )
                }
            }
            return code.takeIf { it.length == CODE_LENGTH && it.all { c -> c in ALPHABET } }
        }

        /** `uangku-invite-v1|<part>|<id>`. */
        internal fun aad(part: String, id: String): ByteArray {
            checkId(id)
            return listOf(AAD_PREFIX, part, id).joinToString("|").encodeToByteArray()
        }

        /** PCRE `\s` without the `u` flag: what PHP strips. */
        private const val PCRE_SPACE = " \t\n\u000B\u000C\r"

        private fun checkId(id: String) {
            if (!UUID.matches(id)) throw CryptoException.InvalidEnvelopeContext("invitationId")
        }

        private fun decodeKey(base64: String): ByteArray? =
            try {
                EncodingUtils.decodeBase64(base64).takeIf { it.size == KEY_SIZE }
            } catch (_: Throwable) {
                null
            }

        /** A container of exactly one formatted Secret Key: GCM keeps the plaintext's length. */
        private fun isSealedSecret(base64: String): Boolean =
            try {
                SealedData.fromBase64(base64).bytes.size - SealedData.OVERHEAD_BYTES in UangkuSecretKey.FORMATTED_LENGTHS
            } catch (_: CryptoException) {
                false
            }

        private fun invalidFrame(part: String) = CryptoException.InvalidCiphertextFormat("invitation QR: $part")

        private fun JsonObject.string(name: String): String? =
            (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

        internal fun randomUuidV4(): String {
            val bytes = CryptographyRandom.nextBytes(16)
            bytes[6] = ((bytes[6].toInt() and 0x0F) or 0x40).toByte()
            bytes[8] = ((bytes[8].toInt() and 0x3F) or 0x80).toByte()
            val hex = EncodingUtils.encodeHex(bytes)
            return listOf(hex.substring(0, 8), hex.substring(8, 12), hex.substring(12, 16), hex.substring(16, 20), hex.substring(20))
                .joinToString("-")
        }
    }
}
