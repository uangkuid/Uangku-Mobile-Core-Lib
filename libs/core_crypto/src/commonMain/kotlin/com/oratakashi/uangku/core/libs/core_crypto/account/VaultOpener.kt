package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.AsymmetricCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.isKeyPair
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

/**
 * Unwraps an account's two private keys and proves that the public keys the server sent with them
 * are their own. The one place every way of unlocking (password, PIN, passkey) goes through.
 */
internal class VaultOpener(
    private val asymmetricCryptor: AsymmetricCryptor,
    private val symmetricCipher: SymmetricCipher,
    private val signer: EcdsaSigner,
) {

    /**
     * @param wrapKey opens `wrappedPrivateKeyBase64`; [signWrapKey] opens `wrappedSignPrivateKeyBase64`.
     * @param unlockKey what the session keeps as its unlockKey, null when it was unlocked without one.
     * @throws CryptoException.IntegrityCheckFailure if a key does not open its wrap.
     * @throws CryptoException.KeyMismatch if a public key does not belong to its private key.
     */
    suspend fun open(
        wrapKey: SecretBytes,
        signWrapKey: SecretBytes,
        vault: EncryptedVault,
        unlockKey: SecretBytes?,
    ): UnlockedSession {
        val privateKeyPem = unwrap(wrapKey, vault.wrappedPrivateKeyBase64)
        var signPrivateKeyDer: SecretBytes? = null
        try {
            signPrivateKeyDer = unwrap(signWrapKey, vault.wrappedSignPrivateKeyBase64)
            if (!asymmetricCryptor.isKeyPair(vault.publicKeyBase64, privateKeyPem) ||
                !signer.isKeyPair(vault.signPublicKeyBase64, signPrivateKeyDer)
            ) {
                throw CryptoException.KeyMismatch
            }
            return UnlockedSession(
                unlockKey, privateKeyPem, vault.publicKeyBase64, signPrivateKeyDer, vault.signPublicKeyBase64,
            )
        } catch (e: Throwable) {
            privateKeyPem.destroy()
            signPrivateKeyDer?.destroy()
            throw e
        }
    }

    private suspend fun unwrap(key: SecretBytes, wrappedBase64: String): SecretBytes =
        SecretBytes.wrap(symmetricCipher.open(key, SealedData.fromBase64(wrappedBase64)))
}
