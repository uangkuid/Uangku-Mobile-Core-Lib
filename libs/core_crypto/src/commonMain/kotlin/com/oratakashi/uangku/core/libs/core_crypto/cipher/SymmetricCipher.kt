package com.oratakashi.uangku.core.libs.core_crypto.cipher

import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes

/**
 * AES-256-GCM authenticated encryption producing/consuming the [SealedData] container.
 *
 * [aad] (associated data) is authenticated but not stored: `open` must be given the exact bytes
 * `seal` used, or it fails like a wrong key. Envelope v3 passes its canonical context here
 * (`envelope.EnvelopeContext`); key wrapping passes none. An empty [aad] is the same as none.
 *
 * @since 17 July 2026
 */
interface SymmetricCipher {

    /** Encrypts [plaintext] under a 32-byte [key], returning the versioned container. */
    suspend fun seal(key: SecretBytes, plaintext: ByteArray, aad: ByteArray? = null): SealedData

    /**
     * Decrypts [sealed] under [key] with the same [aad] used to seal it.
     * @throws CryptoException.IntegrityCheckFailure on wrong key, wrong [aad], or tamper.
     */
    suspend fun open(key: SecretBytes, sealed: SealedData, aad: ByteArray? = null): ByteArray
}
