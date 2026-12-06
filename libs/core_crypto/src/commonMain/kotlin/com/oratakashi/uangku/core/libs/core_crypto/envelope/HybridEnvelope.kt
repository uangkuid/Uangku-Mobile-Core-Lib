package com.oratakashi.uangku.core.libs.core_crypto.envelope

import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

/**
 * The signed hybrid envelope v3 `{v, kid, ek, ct, sig}` (`docs/encryption.md` §4.3):
 *
 * - `ek` = `base64(RSA-OAEP(dataKey))`
 * - `ct` = `base64(ver‖iv‖ciphertext‖tag)` — the [com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData]
 *   container, sealed with the [EnvelopeContext] as AES-GCM AAD.
 * - `kid` = user id of the writer; `sig` = raw ECDSA P-256 signature over the context, `kid`,
 *   `ek` and `ct` (see [HybridEnvelopeCryptor]).
 *
 * Used for every financial field and for wrapping family private keys. v2 (unsigned, no AAD) is
 * rejected: the project is greenfield, so there is no compatibility path.
 *
 * @since 17 July 2026
 */
class HybridEnvelope(
    val version: Int,
    val signerId: String,
    val encryptedKey: String,
    val ciphertext: String,
    val signature: String,
) {
    companion object {
        const val VERSION = 3
    }
}

/** The writer's signing identity: their user id (`kid`) and PKCS#8 DER signing private key. */
class EnvelopeSigner(val userId: String, val signPrivateKeyDer: SecretBytes)
