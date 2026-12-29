package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfParameters
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.PBKDF2
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Unlocks an account on one device with the 6-digit PIN instead of the password and Secret Key
 * (backend contract §11.1).
 *
 * The device keeps its unlockKey sealed under
 *
 * ```
 * pinKey = PBKDF2-HMAC-SHA256(pin, salt = serverSecret, iterations, 32)
 * key    = HKDF-SHA256(ikm = serverSecret ‖ pinKey, salt = ∅, info = "uangku-pin-unlock-v1", 32)
 * ```
 *
 * A PIN alone has 1,000,000 values and would fall to offline guessing. `serverSecret` is 32 random
 * bytes per device that the server hands out only for a correct PIN, and counts the wrong ones.
 * Never store it: next to the sealed key it leaves only the PIN to guess.
 *
 * @param iterations PBKDF2 count. Fixed for a sealed key's lifetime; only tests lower it.
 *
 * @since 27 December 2026
 */
class PinUnlock(
    private val account: AccountCrypto,
    private val symmetricCipher: SymmetricCipher,
    private val iterations: Int = KdfParameters.DEFAULT_ITERATIONS,
    private val provider: CryptographyProvider = CryptographyProvider.Default,
) {

    /**
     * Seals the [session]'s unlockKey for this device. Returns the base64 container to store.
     *
     * @param serverSecretBase64 the `secret` of `POST /auth/pin/devices`.
     * @throws IllegalArgumentException if [pin] is not 6 digits, the secret is not 32 bytes, or
     *   [session] has no unlockKey because it was unlocked with a passkey ([PasskeyUnlock]).
     */
    suspend fun seal(session: UnlockedSession, pin: String, serverSecretBase64: String): String {
        val sessionUnlockKey = requireNotNull(session.unlockKey) {
            "A session unlocked with a passkey has no unlockKey to seal; unlock with the password first"
        }
        val key = deriveKey(pin, serverSecretBase64)
        try {
            val unlockKey = sessionUnlockKey.copyBytes()
            try {
                return symmetricCipher.seal(key, unlockKey).toBase64()
            } finally {
                unlockKey.fill(0)
            }
        } finally {
            key.destroy()
        }
    }

    /**
     * Opens [sealedUnlockKey] and unlocks the account, with the same key pair checks as a login.
     *
     * @param serverSecretBase64 the `secret` of `POST /auth/pin/devices/{id}/unlock`.
     * @param vault the wrapped keys of that same response.
     * @throws CryptoException.IntegrityCheckFailure if the PIN or secret is not the one it was sealed
     *   with, or the account's keys were re-wrapped since: ask for the password.
     * @throws CryptoException.KeyMismatch as in [AccountCrypto.completeLogin].
     * @throws IllegalArgumentException if [pin] is not 6 digits or the secret is not 32 bytes.
     */
    suspend fun open(
        sealedUnlockKey: String,
        pin: String,
        serverSecretBase64: String,
        vault: EncryptedVault,
    ): UnlockedSession {
        val sealed = SealedData.fromBase64(sealedUnlockKey)
        val key = deriveKey(pin, serverSecretBase64)
        val unlockKey = try {
            SecretBytes.wrap(symmetricCipher.open(key, sealed))
        } finally {
            key.destroy()
        }
        try {
            // The authKey is only for the login request, which a PIN unlock does not send.
            return account.completeLogin(LoginPreparation(authKey = "", unlockKey = unlockKey), vault)
        } catch (e: Throwable) {
            unlockKey.destroy()
            throw e
        }
    }

    internal suspend fun deriveKey(pin: String, serverSecretBase64: String): SecretBytes {
        require(PIN_PATTERN.matches(pin)) { "The PIN must be 6 digits" }
        val serverSecret = EncodingUtils.decodeBase64(serverSecretBase64)
        val keyMaterial = try {
            require(serverSecret.size == SERVER_SECRET_SIZE_BYTES) { "The server secret must be 32 bytes" }
            val pinKey = derivePinKey(pin, serverSecret)
            try {
                SecretBytes.wrap(serverSecret + pinKey)
            } finally {
                pinKey.fill(0)
            }
        } finally {
            serverSecret.fill(0)
        }
        try {
            return WrapKeys.derive(keyMaterial, KdfConstants.INFO_PIN_UNLOCK, provider)
        } finally {
            keyMaterial.destroy()
        }
    }

    private suspend fun derivePinKey(pin: String, serverSecret: ByteArray): ByteArray =
        withContext(Dispatchers.Default) {
            try {
                provider.get(PBKDF2).secretDerivation(
                    digest = SHA256,
                    iterations = iterations,
                    outputSize = 256.bits,
                    salt = serverSecret,
                ).deriveSecretToByteArray(pin.encodeToByteArray())
            } catch (e: Throwable) {
                throw CryptoException.KeyDerivationFailure(e)
            }
        }

    private companion object {
        const val SERVER_SECRET_SIZE_BYTES = 32
        val PIN_PATTERN = Regex("[0-9]{6}")
    }
}
