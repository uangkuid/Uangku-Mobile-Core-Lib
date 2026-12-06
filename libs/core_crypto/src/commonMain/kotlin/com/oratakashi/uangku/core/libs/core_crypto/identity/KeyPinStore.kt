package com.oratakashi.uangku.core.libs.core_crypto.identity

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.storage.SecureStorage
import com.oratakashi.uangku.core.libs.core_crypto.storage.SecureStorageKey
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** How far another user's key may be trusted. */
enum class KeyTrust {
    /** Pinned when first seen (trust on first use), but never compared out of band. */
    Unverified,

    /** The fingerprint was compared with its owner (safety number or QR) and matched. */
    Verified,

    /**
     * Differs from the pinned fingerprint. Either the user reset their password (new keypair) or
     * the server swapped the key. Block until the user compares the new fingerprint again.
     */
    Changed,
}

/**
 * Remembers the fingerprint of every other user's key this device has seen, so a server cannot
 * quietly swap one. Backed by [SecureStorage] (Keystore/Keychain), one entry per user id.
 *
 * Wrapping the family private key for someone is the dangerous step: call [requireVerified]
 * right before it. Encrypting data for a key whose trust is [KeyTrust.Changed] is refused.
 *
 * Every operation reads, decides and writes under one process-wide lock (shared by all instances),
 * so a first-use [check] can never overwrite a pin that [markVerified] stored in between.
 *
 * @since 3 December 2026
 */
class KeyPinStore(private val storage: SecureStorage) {

    /**
     * The trust level of [fingerprint] for [userId]. The first fingerprint seen for a user is
     * pinned as [KeyTrust.Unverified]; a later, different one is reported as [KeyTrust.Changed]
     * and does NOT replace the pin.
     */
    suspend fun check(userId: String, fingerprint: KeyFingerprint): KeyTrust = lock.withLock {
        checkLocked(userId, fingerprint)
    }

    /**
     * Records that the user compared [fingerprint] with [userId] out of band and it matched.
     *
     * Only for the fingerprint that is pinned (or the first one, if nothing is pinned): a
     * different pinned key must be acknowledged with [acceptChange] first, so a verification made
     * for an older key can never replace a newer pin.
     *
     * @throws CryptoException.UntrustedKey with reason `changed` if another fingerprint is pinned.
     */
    suspend fun markVerified(userId: String, fingerprint: KeyFingerprint) = lock.withLock {
        val pinned = read(userId)
        if (pinned != null && pinned.second != fingerprint) throw CryptoException.UntrustedKey("changed")
        write(userId, KeyTrust.Verified, fingerprint)
    }

    /**
     * Replaces the pin with [fingerprint] as [KeyTrust.Unverified], after the user acknowledged a
     * [KeyTrust.Changed] key (e.g. the other person said they reset their password). It still has
     * to be verified before [requireVerified] passes. Acknowledging the key that is already pinned
     * changes nothing (a verified pin stays verified).
     */
    suspend fun acceptChange(userId: String, fingerprint: KeyFingerprint) = lock.withLock {
        if (read(userId)?.second != fingerprint) write(userId, KeyTrust.Unverified, fingerprint)
    }

    /**
     * Throws unless [fingerprint] is the verified pin for [userId].
     * @throws CryptoException.UntrustedKey with reason `unverified` or `changed`.
     */
    suspend fun requireVerified(userId: String, fingerprint: KeyFingerprint) {
        val trust = lock.withLock { checkLocked(userId, fingerprint) }
        when (trust) {
            KeyTrust.Verified -> Unit
            KeyTrust.Unverified -> throw CryptoException.UntrustedKey("unverified")
            KeyTrust.Changed -> throw CryptoException.UntrustedKey("changed")
        }
    }

    /**
     * Keeps [signPublicKeyBase64] (`sign_public_key`) of [userId] so envelopes they signed stay
     * verifiable on this device after they reset their password (new signing key), and so this
     * device can re-seal them (`HybridEnvelopeCryptor.reseal`, `docs/encryption.md` §7.3).
     *
     * Only a key whose fingerprint (with [publicKeyBase64]) is the current pin, verified or not, is
     * retained: a key the server swapped in shows as [KeyTrust.Changed] and is never kept. Call it
     * whenever a user's keys are pinned or checked; retaining a key twice changes nothing.
     *
     * @return true if the key matches the pin (and is retained).
     */
    suspend fun retainSignKey(userId: String, publicKeyBase64: String, signPublicKeyBase64: String): Boolean {
        val fingerprint = KeyFingerprint.of(publicKeyBase64, decodeSignKey(signPublicKeyBase64))
        return lock.withLock {
            if (checkLocked(userId, fingerprint) == KeyTrust.Changed) return@withLock false
            archive(userId, signPublicKeyBase64)
            true
        }
    }

    /**
     * Pins this device's own account keys as [KeyTrust.Verified] and retains the signing key.
     * Call after login: `completeLogin` has proven the keys belong to the password the user typed,
     * so a different key pinned before is this user's own previous key (a password reset), not a
     * swap. That previous signing key stays retained, so what the user signed before the reset can
     * still be verified and re-sealed on this device.
     */
    suspend fun pinOwnKeys(userId: String, publicKeyBase64: String, signPublicKeyBase64: String) {
        val fingerprint = KeyFingerprint.of(publicKeyBase64, decodeSignKey(signPublicKeyBase64))
        lock.withLock {
            write(userId, KeyTrust.Verified, fingerprint)
            archive(userId, signPublicKeyBase64)
        }
    }

    /**
     * Every signing key retained for [userId] (current and earlier ones), newest last: the
     * candidates for `HybridEnvelopeCryptor.openWithAnyKey` / `reseal`.
     */
    suspend fun retainedSignKeys(userId: String): List<String> = lock.withLock { readArchive(userId) }

    /** Forgets the pin and the retained signing keys of [userId] (e.g. they left the family). */
    suspend fun forget(userId: String) = lock.withLock {
        storage.remove(key(userId))
        storage.remove(archiveKey(userId))
    }

    private suspend fun archive(userId: String, signPublicKeyBase64: String) {
        val keys = readArchive(userId)
        if (signPublicKeyBase64 in keys) return
        storage.put(archiveKey(userId), (keys + signPublicKeyBase64).takeLast(MAX_RETAINED).joinToString(ARCHIVE_SEPARATOR))
    }

    private suspend fun readArchive(userId: String): List<String> =
        storage.get(archiveKey(userId))?.split(ARCHIVE_SEPARATOR)?.filter { it.isNotEmpty() } ?: emptyList()

    private fun decodeSignKey(signPublicKeyBase64: String): ByteArray =
        try {
            EncodingUtils.decodeBase64(signPublicKeyBase64).also { require(it.isNotEmpty()) }
        } catch (e: Throwable) {
            throw CryptoException.DecryptionFailure(e)
        }

    private suspend fun checkLocked(userId: String, fingerprint: KeyFingerprint): KeyTrust {
        val pinned = read(userId)
        if (pinned == null) {
            write(userId, KeyTrust.Unverified, fingerprint)
            return KeyTrust.Unverified
        }
        return if (pinned.second == fingerprint) pinned.first else KeyTrust.Changed
    }

    private suspend fun read(userId: String): Pair<KeyTrust, KeyFingerprint>? {
        val raw = storage.get(key(userId)) ?: return null
        val (trustName, digest) = raw.split(SEPARATOR, limit = 2).takeIf { it.size == 2 } ?: return null
        val trust = KeyTrust.entries.firstOrNull { it.name == trustName } ?: return null
        val bytes = runCatching { EncodingUtils.decodeBase64(digest) }.getOrNull() ?: return null
        return runCatching { trust to KeyFingerprint.fromBytes(bytes) }.getOrNull()
    }

    private suspend fun write(userId: String, trust: KeyTrust, fingerprint: KeyFingerprint) {
        storage.put(key(userId), trust.name + SEPARATOR + EncodingUtils.encodeBase64(fingerprint.bytes))
    }

    private fun key(userId: String): String = SecureStorageKey.KEY_PIN_PREFIX + userId

    private fun archiveKey(userId: String): String = SecureStorageKey.SIGN_KEY_ARCHIVE_PREFIX + userId

    private companion object {
        const val SEPARATOR = ":"
        const val ARCHIVE_SEPARATOR = ","

        /** Password resets per person are rare; the oldest keys go first past this. */
        const val MAX_RETAINED = 8

        /** Process-wide: pins are few and rarely written, so one lock for every user is enough. */
        val lock = Mutex()
    }
}
