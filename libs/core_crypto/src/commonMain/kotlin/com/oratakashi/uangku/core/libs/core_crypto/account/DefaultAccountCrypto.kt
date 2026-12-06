package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.AsymmetricCryptor
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.EcdsaSigner
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.SigningKeyPairMaterial
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SymmetricCipher
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfConstants
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfParameters
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.kdf.WrapKeys
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import dev.whyoleg.cryptography.random.CryptographyRandom

/**
 * Default [AccountCrypto], composing the derivation engine, RSA cryptor, symmetric cipher and
 * ECDSA signer.
 *
 * Two private keys per account, both wrapped with AES-GCM: the RSA one directly under the
 * unlockKey (`wrapped_private_key`), the signing one under
 * `HKDF(unlockKey, "uangku-sign-wrap-v1")` (`wrapped_sign_private_key`).
 *
 * @param minimumIterations the lowest PBKDF2 count accepted anywhere in the facade
 *   ([KdfParameters.MIN_ITERATIONS] in production). Only tests lower it, to run fast.
 *
 * @since 17 July 2026
 */
class DefaultAccountCrypto(
    private val keyDerivationEngine: KeyDerivationEngine,
    private val asymmetricCryptor: AsymmetricCryptor,
    private val symmetricCipher: SymmetricCipher,
    private val minimumIterations: Int = KdfParameters.MIN_ITERATIONS,
    private val signer: EcdsaSigner = EcdsaSigner(),
) : AccountCrypto {

    override suspend fun prepareRegistration(
        password: String,
        secretKey: UangkuSecretKey?,
        iterations: Int,
    ): RegistrationMaterial {
        requireIterations(iterations)
        val sk = secretKey ?: UangkuSecretKey.generate()
        val salt = randomSalt()
        val credentials = keyDerivationEngine.deriveCredentials(password, sk, KdfParameters(salt, iterations))
        val keyPair = asymmetricCryptor.generateKeyPair()
        val signKeyPair = signer.generateKeyPair()
        return RegistrationMaterial(
            secretKey = sk,
            saltBase64 = EncodingUtils.encodeBase64(salt),
            iterations = iterations,
            authKey = credentials.authKey,
            publicKeyBase64 = keyPair.publicKeyBase64,
            wrappedPrivateKeyBase64 = wrapPrivateKey(credentials.unlockKey, keyPair.privateKeyPem),
            signPublicKeyBase64 = signKeyPair.publicKeyBase64,
            wrappedSignPrivateKeyBase64 = wrapSignKey(credentials.unlockKey, signKeyPair.privateKeyDer),
            session = UnlockedSession(
                credentials.unlockKey, keyPair.privateKeyPem, keyPair.publicKeyBase64,
                signKeyPair.privateKeyDer, signKeyPair.publicKeyBase64,
            ),
        )
    }

    override suspend fun prepareLogin(
        password: String,
        secretKey: UangkuSecretKey,
        challenge: SaltChallenge,
    ): LoginPreparation {
        // The count comes from the server: a low one would make the authKey cheap to brute-force.
        requireIterations(challenge.iterations)
        val salt = EncodingUtils.decodeBase64(challenge.saltBase64)
        val credentials = keyDerivationEngine.deriveCredentials(
            password, secretKey, KdfParameters(salt, challenge.iterations),
        )
        return LoginPreparation(credentials.authKey, credentials.unlockKey)
    }

    override suspend fun completeLogin(preparation: LoginPreparation, vault: EncryptedVault): UnlockedSession {
        val privatePem = SecretBytes.wrap(
            symmetricCipher.open(preparation.unlockKey, SealedData.fromBase64(vault.wrappedPrivateKeyBase64)),
        )
        val signPrivateDer = try {
            WrapKeys.with(preparation.unlockKey, KdfConstants.INFO_SIGN_WRAP) { wrapKey ->
                SecretBytes.wrap(symmetricCipher.open(wrapKey, SealedData.fromBase64(vault.wrappedSignPrivateKeyBase64)))
            }
        } catch (e: Throwable) {
            privatePem.destroy()
            throw e
        }
        try {
            assertKeyPair(vault.publicKeyBase64, privatePem)
            assertSigningKeyPair(vault.signPublicKeyBase64, signPrivateDer)
        } catch (e: CryptoException.KeyMismatch) {
            privatePem.destroy()
            signPrivateDer.destroy()
            throw e
        }
        return UnlockedSession(
            preparation.unlockKey, privatePem, vault.publicKeyBase64,
            signPrivateDer, vault.signPublicKeyBase64,
        )
    }

    override suspend fun changeCredentials(
        session: UnlockedSession,
        newPassword: String,
        newSecretKey: UangkuSecretKey,
        iterations: Int,
    ): CredentialChangeMaterial {
        requireIterations(iterations)
        val salt = randomSalt()
        val credentials = keyDerivationEngine.deriveCredentials(newPassword, newSecretKey, KdfParameters(salt, iterations))
        // Re-wrap the SAME private keys with the new unlockKey — keypairs (and data) preserved.
        return CredentialChangeMaterial(
            saltBase64 = EncodingUtils.encodeBase64(salt),
            iterations = iterations,
            authKey = credentials.authKey,
            wrappedPrivateKeyBase64 = wrapPrivateKey(credentials.unlockKey, session.privateKeyPem),
            wrappedSignPrivateKeyBase64 = wrapSignKey(credentials.unlockKey, session.signPrivateKeyDer),
            session = UnlockedSession(
                credentials.unlockKey,
                SecretBytes.copyOf(session.privateKeyPem.copyBytes()),
                session.publicKeyBase64,
                SecretBytes.copyOf(session.signPrivateKeyDer.copyBytes()),
                session.signPublicKeyBase64,
            ),
        )
    }

    override suspend fun resetCredentials(
        newPassword: String,
        newSecretKey: UangkuSecretKey,
        iterations: Int,
    ): CredentialResetMaterial {
        requireIterations(iterations)
        val salt = randomSalt()
        val credentials = keyDerivationEngine.deriveCredentials(newPassword, newSecretKey, KdfParameters(salt, iterations))
        // Fresh keypairs — old data becomes unreadable, and old signatures no longer verify as this user.
        val keyPair = asymmetricCryptor.generateKeyPair()
        val signKeyPair: SigningKeyPairMaterial = signer.generateKeyPair()
        return CredentialResetMaterial(
            saltBase64 = EncodingUtils.encodeBase64(salt),
            iterations = iterations,
            authKey = credentials.authKey,
            publicKeyBase64 = keyPair.publicKeyBase64,
            wrappedPrivateKeyBase64 = wrapPrivateKey(credentials.unlockKey, keyPair.privateKeyPem),
            signPublicKeyBase64 = signKeyPair.publicKeyBase64,
            wrappedSignPrivateKeyBase64 = wrapSignKey(credentials.unlockKey, signKeyPair.privateKeyDer),
            session = UnlockedSession(
                credentials.unlockKey, keyPair.privateKeyPem, keyPair.publicKeyBase64,
                signKeyPair.privateKeyDer, signKeyPair.publicKeyBase64,
            ),
        )
    }

    private suspend fun wrapPrivateKey(unlockKey: SecretBytes, privateKeyPem: SecretBytes): String =
        symmetricCipher.seal(unlockKey, privateKeyPem.copyBytes()).toBase64()

    private suspend fun wrapSignKey(unlockKey: SecretBytes, signPrivateKeyDer: SecretBytes): String =
        WrapKeys.with(unlockKey, KdfConstants.INFO_SIGN_WRAP) { wrapKey ->
            symmetricCipher.seal(wrapKey, signPrivateKeyDer.copyBytes()).toBase64()
        }

    private fun requireIterations(iterations: Int) {
        if (iterations < minimumIterations) {
            throw CryptoException.WeakKdfParameters(iterations, minimumIterations)
        }
    }

    /**
     * Proves [publicKeyBase64] is the public half of [privateKeyPem]: a random challenge sealed to
     * the public key must come back intact through the private key. A key that does not parse
     * counts as a mismatch too.
     */
    private suspend fun assertKeyPair(publicKeyBase64: String, privateKeyPem: SecretBytes) {
        val challenge = CryptographyRandom.nextBytes(CHALLENGE_SIZE_BYTES)
        val matches = try {
            val sealed = asymmetricCryptor.encrypt(publicKeyBase64, challenge)
            asymmetricCryptor.decrypt(privateKeyPem, sealed).contentEquals(challenge)
        } catch (_: CryptoException) {
            false
        }
        if (!matches) throw CryptoException.KeyMismatch
    }

    /** Same proof for the signing pair: a signature over a random challenge must verify. */
    private suspend fun assertSigningKeyPair(signPublicKeyBase64: String, signPrivateKeyDer: SecretBytes) {
        val challenge = CryptographyRandom.nextBytes(CHALLENGE_SIZE_BYTES)
        val matches = try {
            signer.verify(signPublicKeyBase64, challenge, signer.sign(signPrivateKeyDer, challenge))
        } catch (_: CryptoException) {
            false
        }
        if (!matches) throw CryptoException.KeyMismatch
    }

    private fun randomSalt(): ByteArray = CryptographyRandom.nextBytes(KdfParameters.SALT_SIZE_BYTES)

    private companion object {
        const val CHALLENGE_SIZE_BYTES = 32
    }
}
