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
        // A signing key retained for this exact key pair is now verified too. The archive goes first: if
        // the pin write then fails, requireVerified still refuses (safe), instead of passing for a key the
        // recovery lookup (retainedSignKeys) would not offer.
        writeArchive(userId, readArchive(userId).map { if (it.fingerprint == fingerprint) it.copy(trust = KeyTrust.Verified) else it })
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
     * Only a key whose fingerprint (with [publicKeyBase64]) is the current pin is retained, with
     * that pin's trust: a key the server swapped in shows as [KeyTrust.Changed] and is never kept.
     * A key retained while [KeyTrust.Unverified] becomes [KeyTrust.Verified] once its fingerprint is
     * verified ([markVerified]). Call it whenever a user's keys are pinned or checked; retaining a
     * key again only ever raises its trust.
     *
     * @return true if the key matches the pin (and is retained).
     */
    suspend fun retainSignKey(userId: String, publicKeyBase64: String, signPublicKeyBase64: String): Boolean {
        val fingerprint = KeyFingerprint.of(publicKeyBase64, decodeSignKey(signPublicKeyBase64))
        return lock.withLock {
            val trust = checkLocked(userId, fingerprint)
            if (trust == KeyTrust.Changed) return@withLock false
            archive(userId, RetainedKey(trust, fingerprint, signPublicKeyBase64))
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
            read(userId) // finishes an interrupted forget() before keys are retained again
            // Archive before pin, as in markVerified: a Verified pin never exists without its retained key.
            archive(userId, RetainedKey(KeyTrust.Verified, fingerprint, signPublicKeyBase64))
            write(userId, KeyTrust.Verified, fingerprint)
        }
    }

    /**
     * Signing keys retained for [userId] (current and earlier ones), oldest first: the candidates
     * for `HybridEnvelopeCryptor.openWithAnyKey` / `reseal`.
     *
     * By default only [KeyTrust.Verified] keys: re-sealing puts a fresh signature on what the old
     * key signed, so the old key must be one this device verified (or the account's own, see
     * [pinOwnKeys]). [includeUnverified] adds first-use keys, for callers whose reading policy
     * accepts them; never use those to re-seal.
     *
     * Keys are never evicted: a dropped key could be the last way to verify a record that was not
     * re-sealed yet. Resets per person are rare, so the list stays short.
     */
    suspend fun retainedSignKeys(userId: String, includeUnverified: Boolean = false): List<String> = lock.withLock {
        read(userId) // finishes an interrupted forget()
        readArchive(userId)
            .filter { includeUnverified || it.trust == KeyTrust.Verified }
            .map { it.signPublicKeyBase64 }
    }

    /**
     * Forgets the pin and the retained signing keys of [userId] (e.g. they left the family).
     *
     * The pin is first replaced by a removal marker, then the retained keys and the marker are
     * deleted. If storage fails after the marker, the user is no longer trusted (no
     * [requireVerified] passes on a half-removed peer), and the next call that touches this user
     * finishes the removal before anything else, so old keys never come back under a new pin.
     */
    suspend fun forget(userId: String) = lock.withLock {
        storage.put(key(userId), FORGETTING)
        finishForget(userId)
    }

    private suspend fun finishForget(userId: String) {
        storage.remove(archiveKey(userId))
        storage.remove(key(userId))
    }

    private data class RetainedKey(val trust: KeyTrust, val fingerprint: KeyFingerprint, val signPublicKeyBase64: String)

    private suspend fun archive(userId: String, entry: RetainedKey) {
        val keys = readArchive(userId)
        val existing = keys.firstOrNull { it.signPublicKeyBase64 == entry.signPublicKeyBase64 && it.fingerprint == entry.fingerprint }
        when {
            existing == null -> writeArchive(userId, keys + entry)
            existing.trust != KeyTrust.Verified && entry.trust == KeyTrust.Verified ->
                writeArchive(userId, keys.map { if (it === existing) entry else it })
        }
    }

    private suspend fun writeArchive(userId: String, keys: List<RetainedKey>) {
        if (keys.isEmpty()) return
        storage.put(
            archiveKey(userId),
            keys.joinToString(ARCHIVE_SEPARATOR) {
                it.trust.name + SEPARATOR + EncodingUtils.encodeBase64(it.fingerprint.bytes) + SEPARATOR + it.signPublicKeyBase64
            },
        )
    }

    /** Entries `trust:fingerprint:signKey` (base64 never contains `:` or `,`); unreadable ones are skipped. */
    private suspend fun readArchive(userId: String): List<RetainedKey> =
        storage.get(archiveKey(userId))?.split(ARCHIVE_SEPARATOR)?.mapNotNull { entry ->
            val parts = entry.split(SEPARATOR)
            if (parts.size != 3) return@mapNotNull null
            val trust = KeyTrust.entries.firstOrNull { it.name == parts[0] && it != KeyTrust.Changed } ?: return@mapNotNull null
            val fingerprint = runCatching { KeyFingerprint.fromBytes(EncodingUtils.decodeBase64(parts[1])) }.getOrNull()
                ?: return@mapNotNull null
            RetainedKey(trust, fingerprint, parts[2])
        } ?: emptyList()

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
        if (raw == FORGETTING) {
            // An interrupted forget(): finish it first, then the user is unknown.
            finishForget(userId)
            return null
        }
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

        /** Pin value while [forget] is in progress; never a valid `trust:fingerprint` entry. */
        const val FORGETTING = "Forgetting"

        /** Process-wide: pins are few and rarely written, so one lock for every user is enough. */
        val lock = Mutex()
    }
}
