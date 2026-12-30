package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeSigner
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

/**
 * An unlocked account: the in-memory secrets held while the user is logged in.
 *
 * The secret fields are device-resident only. [unlockKey] comes from the password and Secret Key and
 * is what a PIN unlock seals ([PinUnlock]); it is null when the account was unlocked with a passkey
 * ([PasskeyUnlock]), which opens the private keys without it. [privateKeyPem] (PKCS#8 PEM bytes) decrypts financial data and family keys;
 * [signPrivateKeyDer] (PKCS#8 DER, ECDSA P-256) signs every envelope this user writes.
 *
 * [publicKeyBase64] and [signPublicKeyBase64] are the account's own public keys, each checked
 * against its private key at login. Seal the user's own data to [publicKeyBase64], never to a
 * `public_key` re-read from a later server response.
 *
 * @since 17 July 2026
 */
class UnlockedSession(
    val unlockKey: SecretBytes?,
    val privateKeyPem: SecretBytes,
    val publicKeyBase64: String,
    val signPrivateKeyDer: SecretBytes,
    val signPublicKeyBase64: String,
) {
    /** This user's signing identity for `HybridEnvelopeCryptor.seal`; [userId] becomes the envelope `kid`. */
    fun signer(userId: String): EnvelopeSigner = EnvelopeSigner(userId, signPrivateKeyDer)

    /** Zeroizes every secret. Call on logout. */
    fun destroy() {
        unlockKey?.destroy()
        privateKeyPem.destroy()
        signPrivateKeyDer.destroy()
    }
}
