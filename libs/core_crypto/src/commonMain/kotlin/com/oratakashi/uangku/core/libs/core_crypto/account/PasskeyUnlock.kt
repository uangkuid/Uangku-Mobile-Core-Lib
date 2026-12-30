package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.AsymmetricCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

/** The two wraps of `POST /user/passkeys`: `wrapped_private_key` and `wrapped_sign_private_key`. */
class PasskeyWraps(val wrappedPrivateKeyBase64: String, val wrappedSignPrivateKeyBase64: String)

/**
 * Unlocks an account with a passkey instead of the password and Secret Key
 * (`docs/encryption.md` §11.2 in Uangku-BE).
 *
 * ```
 * prfOutput = PRF(passkey, prfInput)                                          // 32 bytes, by the authenticator
 * wrapKey   = HKDF-SHA256(prfOutput, salt = ∅, "uangku-passkey-wrap-v1", 32)       // RSA private key
 * signKey   = HKDF-SHA256(prfOutput, salt = ∅, "uangku-passkey-sign-wrap-v1", 32)  // signing private key
 * ```
 *
 * The wraps hold the private keys themselves, so a password change leaves them valid and a password
 * reset (new key pairs) does not. The caller asks the authenticator for the PRF output; it never
 * leaves the device, and must never be stored or logged.
 *
 * Both methods consume `prfOutput`: the array is zeroed when they return, also after a failure.
 *
 * @since 29 December 2026
 */
class PasskeyUnlock(
    asymmetricCryptor: AsymmetricCryptor,
    private val symmetricCipher: SymmetricCipher,
    signer: EcdsaSigner = EcdsaSigner(),
) {

    private val vaultOpener = VaultOpener(asymmetricCryptor, symmetricCipher, signer)

    /**
     * Wraps the [session]'s private keys for the passkey that gave [prfOutput]. [session] stays valid.
     *
     * @throws IllegalArgumentException if [prfOutput] is not 32 bytes, or was already consumed.
     */
    suspend fun seal(session: UnlockedSession, prfOutput: ByteArray): PasskeyWraps =
        withWrapKeys(prfOutput) { wrapKey, signWrapKey ->
            PasskeyWraps(
                wrappedPrivateKeyBase64 = wrap(wrapKey, session.privateKeyPem),
                wrappedSignPrivateKeyBase64 = wrap(signWrapKey, session.signPrivateKeyDer),
            )
        }

    /**
     * Unlocks the account, with the same key pair checks as a login. The session has no
     * [UnlockedSession.unlockKey].
     *
     * @param vault the passkey's wraps and the account's public keys, from the unlock or login response.
     * @throws CryptoException.IntegrityCheckFailure if [prfOutput] is not the one the wraps were made with.
     * @throws CryptoException.KeyMismatch as in [AccountCrypto.completeLogin].
     * @throws IllegalArgumentException if [prfOutput] is not 32 bytes, or was already consumed.
     */
    suspend fun open(prfOutput: ByteArray, vault: EncryptedVault): UnlockedSession =
        withWrapKeys(prfOutput) { wrapKey, signWrapKey ->
            vaultOpener.open(wrapKey, signWrapKey, vault, unlockKey = null)
        }

    private suspend fun wrap(key: SecretBytes, privateKey: SecretBytes): String {
        val plaintext = privateKey.copyBytes()
        try {
            return symmetricCipher.seal(key, plaintext).toBase64()
        } finally {
            plaintext.fill(0)
        }
    }

    private suspend fun <T> withWrapKeys(
        prfOutput: ByteArray,
        block: suspend (wrapKey: SecretBytes, signWrapKey: SecretBytes) -> T,
    ): T {
        val secret = SecretBytes.wrap(prfOutput)
        try {
            require(prfOutput.size == PRF_OUTPUT_SIZE_BYTES) { "The PRF output must be 32 bytes" }
            // A consumed array is all zeros: sealing with it would wrap the keys under a known key.
            require(prfOutput.any { it != 0.toByte() }) { "The PRF output was already consumed" }
            return WrapKeys.with(secret, KdfConstants.INFO_PASSKEY_WRAP) { wrapKey ->
                WrapKeys.with(secret, KdfConstants.INFO_PASSKEY_SIGN_WRAP) { signWrapKey -> block(wrapKey, signWrapKey) }
            }
        } finally {
            secret.destroy()
        }
    }

    companion object {
        private const val PRF_OUTPUT_SIZE_BYTES = 32

        /** What to evaluate the passkey's PRF with, the same for every user. A new array on every call. */
        fun prfInput(): ByteArray = KdfConstants.PASSKEY_PRF_INPUT.encodeToByteArray()
    }
}
