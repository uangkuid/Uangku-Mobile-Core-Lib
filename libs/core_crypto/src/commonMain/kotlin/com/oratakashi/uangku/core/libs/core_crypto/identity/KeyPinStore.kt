package com.oratakashi.uangku.core.libs.core_crypto.identity

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.storage.SecureStorage
import com.oratakashi.uangku.core.libs.core_crypto.storage.SecureStorageKey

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
 * @since 3 December 2026
 */
class KeyPinStore(private val storage: SecureStorage) {

    /**
     * The trust level of [fingerprint] for [userId]. The first fingerprint seen for a user is
     * pinned as [KeyTrust.Unverified]; a later, different one is reported as [KeyTrust.Changed]
     * and does NOT replace the pin.
     */
    suspend fun check(userId: String, fingerprint: KeyFingerprint): KeyTrust {
        val pinned = read(userId)
        if (pinned == null) {
            write(userId, KeyTrust.Unverified, fingerprint)
            return KeyTrust.Unverified
        }
        return if (pinned.second == fingerprint) pinned.first else KeyTrust.Changed
    }

    /** Records that the user compared [fingerprint] with [userId] out of band and it matched. */
    suspend fun markVerified(userId: String, fingerprint: KeyFingerprint) {
        write(userId, KeyTrust.Verified, fingerprint)
    }

    /**
     * Replaces the pin with [fingerprint] as [KeyTrust.Unverified], after the user acknowledged a
     * [KeyTrust.Changed] key (e.g. the other person said they reset their password). It still has
     * to be verified before [requireVerified] passes.
     */
    suspend fun acceptChange(userId: String, fingerprint: KeyFingerprint) {
        write(userId, KeyTrust.Unverified, fingerprint)
    }

    /**
     * Throws unless [fingerprint] is the verified pin for [userId].
     * @throws CryptoException.UntrustedKey with reason `unverified` or `changed`.
     */
    suspend fun requireVerified(userId: String, fingerprint: KeyFingerprint) {
        when (check(userId, fingerprint)) {
            KeyTrust.Verified -> Unit
            KeyTrust.Unverified -> throw CryptoException.UntrustedKey("unverified")
            KeyTrust.Changed -> throw CryptoException.UntrustedKey("changed")
        }
    }

    /** Forgets the pin for [userId] (e.g. they left the family). */
    suspend fun forget(userId: String) {
        storage.remove(key(userId))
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

    private companion object {
        const val SEPARATOR = ":"
    }
}
