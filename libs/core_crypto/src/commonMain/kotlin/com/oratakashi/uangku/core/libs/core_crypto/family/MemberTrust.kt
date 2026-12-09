package com.oratakashi.uangku.core.libs.core_crypto.family

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyFingerprint
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyPinStore

/**
 * Decides whether a member's keys may receive the family private key. A server could otherwise
 * slip its own `public_key` into `pending-keys` and be handed the family key (§9).
 */
fun interface MemberTrust {
    /** @throws CryptoException.UntrustedKey unless [member]'s keys were verified out of band. */
    suspend fun requireVerified(member: FamilyMember)
}

/** Mobile: the member's fingerprint must be the [KeyPinStore.requireVerified] pin. */
class PinnedMemberTrust(private val pins: KeyPinStore) : MemberTrust {
    override suspend fun requireVerified(member: FamilyMember) {
        pins.requireVerified(member.userId, member.fingerprint())
    }
}

/**
 * Where the app keeps its own pins (the web has no secure storage): [verified] maps a user id to the
 * safety number the user compared with that member and confirmed. The keys offered now must give
 * that same number. Spaces in the numbers are ignored.
 */
class SafetyNumberTrust(verified: Map<String, String>) : MemberTrust {
    private val verified = verified.mapValues { (_, number) -> digits(number) }

    override suspend fun requireVerified(member: FamilyMember) {
        val expected = verified[member.userId] ?: throw CryptoException.UntrustedKey("unverified")
        if (digits(member.fingerprint().safetyNumber) != expected) throw CryptoException.UntrustedKey("changed")
    }

    private fun digits(number: String) = number.filterNot { it.isWhitespace() }
}

/**
 * Fingerprint of both keys. A missing or unparseable key fails with `DecryptionFailure`: an empty
 * signing key would give an encryption-key-only fingerprint.
 */
internal suspend fun FamilyMember.fingerprint(): KeyFingerprint {
    val signPublicKey = try {
        EncodingUtils.decodeBase64(signPublicKeyBase64).also { require(it.isNotEmpty()) { "Missing signing key" } }
    } catch (e: Throwable) {
        throw CryptoException.DecryptionFailure(e)
    }
    return KeyFingerprint.of(publicKeyBase64, signPublicKey)
}
