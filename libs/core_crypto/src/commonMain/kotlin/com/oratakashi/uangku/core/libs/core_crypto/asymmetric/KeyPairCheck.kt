package com.oratakashi.uangku.core.libs.core_crypto.asymmetric

import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import dev.whyoleg.cryptography.random.CryptographyRandom

private const val CHALLENGE_SIZE_BYTES = 32

/**
 * Whether [publicKeyBase64] is the public half of [privateKeyPem]: a random challenge sealed to
 * the public key must come back intact through the private key. A key that does not parse counts
 * as no match.
 */
internal suspend fun AsymmetricCryptor.isKeyPair(publicKeyBase64: String, privateKeyPem: SecretBytes): Boolean {
    val challenge = CryptographyRandom.nextBytes(CHALLENGE_SIZE_BYTES)
    return try {
        decrypt(privateKeyPem, encrypt(publicKeyBase64, challenge)).contentEquals(challenge)
    } catch (_: CryptoException) {
        false
    }
}

/** Same proof for a signing pair: a signature over a random challenge must verify. */
internal suspend fun EcdsaSigner.isKeyPair(signPublicKeyBase64: String, signPrivateKeyDer: SecretBytes): Boolean {
    val challenge = CryptographyRandom.nextBytes(CHALLENGE_SIZE_BYTES)
    return try {
        verify(signPublicKeyBase64, challenge, sign(signPrivateKeyDer, challenge))
    } catch (_: CryptoException) {
        false
    }
}
