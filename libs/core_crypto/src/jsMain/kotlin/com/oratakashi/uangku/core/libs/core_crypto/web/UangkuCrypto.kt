@file:OptIn(ExperimentalJsExport::class, DelicateCoroutinesApi::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.account.DefaultAccountCrypto
import com.oratakashi.uangku.core.libs.core_crypto.account.EncryptedVault
import com.oratakashi.uangku.core.libs.core_crypto.account.SaltChallenge
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cache.LocalCacheKeyring
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCodec
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfParameters
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.promise
import kotlin.js.Promise
import com.oratakashi.uangku.core.libs.core_crypto.account.LoginPreparation as CoreLoginPreparation

/**
 * TypeScript entry point to the Zero-Knowledge (2SKD) toolkit — the very same `commonMain`
 * implementation Android and iOS run, over the browser's WebCrypto. Builds its graph by hand
 * (no Koin on the web). Never touches the network: it returns what the app sends.
 *
 * Every method returns a `Promise`. Failures reject with [UangkuCryptoError] (check `code`).
 * Binary values cross the boundary as base64 strings; secrets stay behind the opaque
 * [UnlockedSession] / [LoginPreparation] handles.
 *
 * **Zeroization limits on JS.** `destroy()` on a handle zeroes the Kotlin `ByteArray`s. It cannot
 * reach: password and Secret Key `string`s (immutable, interned, GC-managed — the caller's and
 * ours), the buffers WebCrypto copies keys into, or the returned Secret Key string. Treat a
 * browser tab as a weaker key container than Keystore/Keychain and keep sessions short.
 */
@JsExport
class UangkuCrypto {

    private val asymmetricCryptor = RsaOaepCryptor()
    private val symmetricCipher = AesGcmCipher()
    private val account = DefaultAccountCrypto(
        keyDerivationEngine = Pbkdf2HkdfKeyDerivationEngine(),
        asymmetricCryptor = asymmetricCryptor,
        symmetricCipher = symmetricCipher,
    )
    private val hybridEnvelope = HybridEnvelopeCryptor(asymmetricCryptor, symmetricCipher)
    private val cacheKeyring = LocalCacheKeyring(symmetricCipher)

    /**
     * The contract's default PBKDF2 iteration count for new registrations (600 000). An instance
     * property rather than a top-level export: Kotlin/JS ES modules emit top-level values as
     * `{ get() }` objects, which reads badly from TypeScript.
     */
    val defaultKdfIterations: Int = KdfParameters.DEFAULT_ITERATIONS

    /** Generates a new Secret Key (`UANGKU-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`) from the CSPRNG. */
    fun generateSecretKey(): Promise<String> = launch { UangkuSecretKey.generate().formatted }

    /**
     * Prepares registration material. Generates a Secret Key when [secretKey] is null.
     * Pass [defaultKdfIterations] unless the backend says otherwise.
     */
    fun prepareRegistration(password: String, secretKey: String?, iterations: Int): Promise<RegistrationResult> =
        launch {
            val material = account.prepareRegistration(password, secretKey?.let(UangkuSecretKey::parse), iterations)
            RegistrationResult(
                secretKey = material.secretKey.formatted,
                saltBase64 = material.saltBase64,
                iterations = material.iterations,
                authKey = material.authKey,
                publicKeyBase64 = material.publicKeyBase64,
                wrappedPrivateKeyBase64 = material.wrappedPrivateKeyBase64,
                session = UnlockedSession(material.session),
            )
        }

    /** Login step 1: derives the authKey from the `/auth/salt` challenge. */
    fun prepareLogin(password: String, secretKey: String, saltBase64: String, iterations: Int): Promise<LoginStart> =
        launch {
            val preparation = account.prepareLogin(
                password,
                UangkuSecretKey.parse(secretKey),
                SaltChallenge(saltBase64, iterations),
            )
            LoginStart(preparation.authKey, LoginPreparation(preparation))
        }

    /**
     * Login step 2: unwraps the private key. [prep] is consumed — destroyed on success and on
     * failure. Wrong password or Secret Key rejects with `INTEGRITY_CHECK_FAILURE`.
     */
    fun completeLogin(prep: LoginPreparation, wrappedPrivateKeyBase64: String): Promise<UnlockedSession> =
        launch {
            try {
                ensureAlive(prep.isDestroyed)
                // The core session aliases the preparation's unlockKey; give the session its own
                // copy so consuming (destroying) the preparation cannot zero the live session.
                val ownedPreparation = CoreLoginPreparation(
                    prep.core.authKey,
                    SecretBytes.wrap(prep.core.unlockKey.copyBytes()),
                )
                UnlockedSession(account.completeLogin(ownedPreparation, EncryptedVault(wrappedPrivateKeyBase64)))
            } finally {
                prep.destroy()
            }
        }

    /**
     * Changes password and Secret Key while logged in; the keypair is re-wrapped, data preserved.
     * [session] stays valid; destroy it once the server has accepted the change.
     */
    fun changeCredentials(
        session: UnlockedSession,
        newPassword: String,
        newSecretKey: String,
        iterations: Int,
    ): Promise<CredentialChangeResult> = launch {
        ensureAlive(session.isDestroyed)
        val material = account.changeCredentials(session.core, newPassword, UangkuSecretKey.parse(newSecretKey), iterations)
        CredentialChangeResult(
            saltBase64 = material.saltBase64,
            iterations = material.iterations,
            authKey = material.authKey,
            wrappedPrivateKeyBase64 = material.wrappedPrivateKeyBase64,
            session = UnlockedSession(material.session),
        )
    }

    /** Resets credentials without the old password: fresh keypair, old data becomes unreadable. */
    fun resetCredentials(newPassword: String, newSecretKey: String, iterations: Int): Promise<CredentialResetResult> =
        launch {
            val material = account.resetCredentials(newPassword, UangkuSecretKey.parse(newSecretKey), iterations)
            CredentialResetResult(
                saltBase64 = material.saltBase64,
                iterations = material.iterations,
                authKey = material.authKey,
                publicKeyBase64 = material.publicKeyBase64,
                wrappedPrivateKeyBase64 = material.wrappedPrivateKeyBase64,
                session = UnlockedSession(material.session),
            )
        }

    /** Encrypts UTF-8 [plaintext] to [publicKeyBase64] (`base64(PEM SPKI)`); resolves `{"v":2,"ek":…,"ct":…}`. */
    fun sealEnvelope(publicKeyBase64: String, plaintext: String): Promise<String> = launch {
        HybridEnvelopeCodec.encode(hybridEnvelope.seal(publicKeyBase64, plaintext.encodeToByteArray()))
    }

    /** Decrypts an envelope JSON with the session's private key; resolves the UTF-8 plaintext. */
    fun openEnvelope(session: UnlockedSession, envelopeJson: String): Promise<String> = launch {
        ensureAlive(session.isDestroyed)
        hybridEnvelope.open(session.core.privateKeyPem, HybridEnvelopeCodec.decode(envelopeJson)).decodeToString()
    }

    /**
     * Creates the device-local cache key for this account. Persist `wrappedCacheKeyBase64`; it can
     * only be opened again with this account's unlockKey (i.e. after the password is entered).
     */
    fun createCacheKey(session: UnlockedSession): Promise<CacheKeyResult> = launch {
        ensureAlive(session.isDestroyed)
        val material = cacheKeyring.create(session.core)
        CacheKeyResult(material.wrappedCacheKeyBase64, CacheKey(material.cacheKey))
    }

    /** Opens a stored wrapped cache key. A different account/session rejects with `INTEGRITY_CHECK_FAILURE`. */
    fun openCacheKey(session: UnlockedSession, wrappedCacheKeyBase64: String): Promise<CacheKey> = launch {
        ensureAlive(session.isDestroyed)
        CacheKey(cacheKeyring.open(session.core, wrappedCacheKeyBase64))
    }

    /**
     * Re-wraps [cacheKey] under [newSession] after [changeCredentials]; persist the result in place
     * of the old wrapped key. Cached chunks stay valid — nothing needs re-encrypting.
     */
    fun rewrapCacheKey(cacheKey: CacheKey, newSession: UnlockedSession): Promise<String> = launch {
        ensureAlive(cacheKey.isDestroyed || newSession.isDestroyed)
        cacheKeyring.rewrap(cacheKey.core, newSession.core)
    }

    /**
     * Encrypts a UTF-8 cache chunk (typically JSON) under [cacheKey]; resolves the base64
     * `ver‖iv‖ct‖tag` container. No AAD: put a chunk id inside [plaintext] and check it on open.
     */
    fun sealCacheChunk(cacheKey: CacheKey, plaintext: String): Promise<String> = launch {
        ensureAlive(cacheKey.isDestroyed)
        symmetricCipher.seal(cacheKey.core, plaintext.encodeToByteArray()).toBase64()
    }

    /** Decrypts a chunk sealed by [sealCacheChunk]. Tampering rejects with `INTEGRITY_CHECK_FAILURE`. */
    fun openCacheChunk(cacheKey: CacheKey, sealedBase64: String): Promise<String> = launch {
        ensureAlive(cacheKey.isDestroyed)
        symmetricCipher.open(cacheKey.core, SealedData.fromBase64(sealedBase64)).decodeToString()
    }

    private fun ensureAlive(isDestroyed: Boolean) {
        if (isDestroyed) {
            throw UangkuCryptoError(UangkuCryptoError.SESSION_DESTROYED, "Handle has already been destroyed")
        }
    }

    private fun <T> launch(block: suspend () -> T): Promise<T> = GlobalScope.promise {
        try {
            block()
        } catch (e: Throwable) {
            throw e.toUangkuCryptoError()
        }
    }
}
