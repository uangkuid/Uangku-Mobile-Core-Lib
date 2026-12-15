package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelope
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.HKDF
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * The key that a family's Family Secret Key opens (`docs/encryption.md` §9.2): the KEK of one
 * [secretGeneration] of [familyId], held in memory.
 *
 * Get one from the Secret Key itself ([FamilyKeyring.deriveSecret]: a new family, a changed Secret Key,
 * or a member who typed or scanned it) or from the family's `secret_kek` ([FamilyKeyring.openSecret]: an
 * admin who rotates without typing it). [destroy] it once done.
 *
 * The Family Secret Key is a [UangkuSecretKey] (`UangkuSecretKey.generate()`, same format as the account
 * Secret Key); the server never sees it nor this KEK.
 *
 * @since 14 December 2026
 */
class FamilySecret internal constructor(
    val familyId: String,
    val secretGeneration: Long,
    internal val kek: SecretBytes,
) {
    val isDestroyed: Boolean get() = kek.isDestroyed

    /** Zeroizes the KEK. Idempotent. */
    fun destroy() = kek.destroy()
}

/**
 * The family private key of [keyVersion] sealed under a [FamilySecret]: what `POST /family`,
 * `PUT /family/{id}/secret` and the rotation commit send.
 *
 * @property secretWrappedPrivateKey send as `secret_wrapped_private_key`: base64 of
 *   `0x02 ‖ iv12 ‖ AES-256-GCM(KEK, PKCS#8 DER) ‖ tag16`, AAD `uangku-fsk-v1|<family>|<key_version>|<secret_generation>`.
 * @property secretKek send as `secret_kek`: the KEK as an envelope v3 sealed to the family key of [keyVersion],
 *   context `(family_keys, family id, secret_kek, family id, secret_generation)`.
 */
class FamilySecretWrap(
    val keyVersion: Long,
    val secretGeneration: Long,
    val secretWrappedPrivateKey: String,
    val secretKek: HybridEnvelope,
)

/** KEK derivation and wrap AAD of §9.2, byte-identical with PHP `EncryptionHelper::familySecretKek` / `familySecretWrapAad`. */
internal object FamilySecretKdf {
    const val INFO = "uangku-family-secret-v1"
    const val AAD_PREFIX = "uangku-fsk-v1"
    const val KEK_SIZE = 32
    private val UUID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    /** `HKDF-SHA256(ikm = secretKey.formatted, salt = 16 raw bytes of familyId, info = INFO, L = 32)`. */
    suspend fun kek(
        secretKey: UangkuSecretKey,
        familyId: String,
        provider: CryptographyProvider = CryptographyProvider.Default,
    ): SecretBytes {
        val salt = uuidBytes(familyId)
        return withContext(Dispatchers.Default) {
            try {
                SecretBytes.wrap(
                    provider.get(HKDF).secretDerivation(
                        digest = SHA256,
                        outputSize = (KEK_SIZE * 8).bits,
                        salt = salt,
                        info = INFO.encodeToByteArray(),
                    ).deriveSecretToByteArray(secretKey.formatted.encodeToByteArray()),
                )
            } catch (e: Throwable) {
                throw CryptoException.KeyDerivationFailure(e)
            }
        }
    }

    /** `uangku-fsk-v1|<familyId>|<keyVersion>|<secretGeneration>`. */
    fun aad(familyId: String, keyVersion: Long, secretGeneration: Long): String {
        checkId(familyId)
        if (keyVersion < 1) throw CryptoException.InvalidEnvelopeContext("keyVersion")
        if (secretGeneration < 1) throw CryptoException.InvalidEnvelopeContext("secretGeneration")
        return listOf(AAD_PREFIX, familyId, keyVersion.toString(), secretGeneration.toString()).joinToString("|")
    }

    fun uuidBytes(familyId: String): ByteArray {
        checkId(familyId)
        return EncodingUtils.decodeHex(familyId.replace("-", ""))
    }

    private fun checkId(familyId: String) {
        if (!UUID.matches(familyId)) throw CryptoException.InvalidEnvelopeContext("familyId")
    }
}
