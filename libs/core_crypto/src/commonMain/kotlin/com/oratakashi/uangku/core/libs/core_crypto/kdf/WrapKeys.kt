package com.oratakashi.uangku.core.libs.core_crypto.kdf

import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.HKDF
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * `HKDF-SHA256(ikm = secret, salt = ∅, info, L = 32)`: one key per purpose from a high-entropy
 * secret (the unlockKey, a passkey's PRF output, ...), each independent of the others.
 */
internal object WrapKeys {

    suspend fun derive(
        secret: SecretBytes,
        info: String,
        provider: CryptographyProvider = CryptographyProvider.Default,
    ): SecretBytes = withContext(Dispatchers.Default) {
        val ikm = secret.copyBytes()
        try {
            SecretBytes.wrap(
                provider.get(HKDF).secretDerivation(
                    digest = SHA256,
                    outputSize = 256.bits,
                    salt = null,
                    info = info.encodeToByteArray(),
                ).deriveSecretToByteArray(ikm),
            )
        } catch (e: Throwable) {
            throw CryptoException.KeyDerivationFailure(e)
        } finally {
            ikm.fill(0)
        }
    }

    /** Runs [block] with the derived key and zeroizes it afterwards. */
    suspend fun <T> with(secret: SecretBytes, info: String, block: suspend (SecretBytes) -> T): T {
        val key = derive(secret, info)
        try {
            return block(key)
        } finally {
            key.destroy()
        }
    }
}
