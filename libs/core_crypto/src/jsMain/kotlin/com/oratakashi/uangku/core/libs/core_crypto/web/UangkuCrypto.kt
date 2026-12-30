@file:OptIn(ExperimentalJsExport::class, DelicateCoroutinesApi::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.account.DefaultAccountCrypto
import com.oratakashi.uangku.core.libs.core_crypto.account.EncryptedVault
import com.oratakashi.uangku.core.libs.core_crypto.account.PasskeyUnlock
import com.oratakashi.uangku.core.libs.core_crypto.account.PinUnlock
import com.oratakashi.uangku.core.libs.core_crypto.account.SaltChallenge
import com.oratakashi.uangku.core.libs.core_crypto.asymmetric.RsaOaepCryptor
import com.oratakashi.uangku.core.libs.core_crypto.cache.LocalCacheKeyring
import com.oratakashi.uangku.core.libs.core_crypto.cipher.AesGcmCipher
import com.oratakashi.uangku.core.libs.core_crypto.cipher.SealedData
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException
import com.oratakashi.uangku.core.libs.core_crypto.envelope.EnvelopeContext
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCodec
import com.oratakashi.uangku.core.libs.core_crypto.envelope.HybridEnvelopeCryptor
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilyInvites
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilyKeyring
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilyMember
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilySecret
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilySecretWrap
import com.oratakashi.uangku.core.libs.core_crypto.family.MemberKey
import com.oratakashi.uangku.core.libs.core_crypto.family.RotatedFamilyKey
import com.oratakashi.uangku.core.libs.core_crypto.family.SafetyNumberTrust
import com.oratakashi.uangku.core.libs.core_crypto.identity.KeyFingerprint
import com.oratakashi.uangku.core.libs.core_crypto.kdf.KdfParameters
import com.oratakashi.uangku.core.libs.core_crypto.kdf.Pbkdf2HkdfKeyDerivationEngine
import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.promise
import org.khronos.webgl.Uint8Array
import org.khronos.webgl.get
import org.khronos.webgl.set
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

    /**
     * Lowest PBKDF2 count accepted ([KdfParameters.MIN_ITERATIONS]). Internal, not exported:
     * only this module's tests lower it to run fast.
     */
    internal var minimumIterations: Int = KdfParameters.MIN_ITERATIONS

    private val account
        get() = DefaultAccountCrypto(
            keyDerivationEngine = Pbkdf2HkdfKeyDerivationEngine(),
            asymmetricCryptor = asymmetricCryptor,
            symmetricCipher = symmetricCipher,
            minimumIterations = minimumIterations,
        )
    private val pinUnlock
        get() = PinUnlock(account, symmetricCipher, iterations = minimumIterations)
    private val passkeyUnlock = PasskeyUnlock(asymmetricCryptor, symmetricCipher)
    private val hybridEnvelope = HybridEnvelopeCryptor(asymmetricCryptor, symmetricCipher)
    private val cacheKeyring = LocalCacheKeyring(symmetricCipher)
    private val familyKeyring = FamilyKeyring(asymmetricCryptor, hybridEnvelope)
    private val familyInvites = FamilyInvites(symmetricCipher)

    /**
     * The contract's default PBKDF2 iteration count for new registrations (600 000). An instance
     * property rather than a top-level export: Kotlin/JS ES modules emit top-level values as
     * `{ get() }` objects, which reads badly from TypeScript.
     */
    val defaultKdfIterations: Int = KdfParameters.DEFAULT_ITERATIONS

    /** Generates a new Secret Key (`ORATA-XXXXXX-XXXXXX-XXXXX-XXXXX-XXXXX`) from the CSPRNG. */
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
                signPublicKeyBase64 = material.signPublicKeyBase64,
                wrappedSignPrivateKeyBase64 = material.wrappedSignPrivateKeyBase64,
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
     * Login step 2: unwraps both private keys and checks that [publicKeyBase64] and
     * [signPublicKeyBase64] (the login response's `public_key` / `sign_public_key`) belong to
     * them. [prep] is consumed — destroyed on success and on failure. Wrong password or Secret
     * Key rejects with `INTEGRITY_CHECK_FAILURE`; a public key that is not the account's own
     * rejects with `KEY_MISMATCH`.
     */
    fun completeLogin(
        prep: LoginPreparation,
        wrappedPrivateKeyBase64: String,
        publicKeyBase64: String,
        wrappedSignPrivateKeyBase64: String,
        signPublicKeyBase64: String,
    ): Promise<UnlockedSession> =
        launch {
            try {
                ensureAlive(prep.isDestroyed)
                // The core session aliases the preparation's unlockKey; give the session its own
                // copy so consuming (destroying) the preparation cannot zero the live session.
                val ownedPreparation = CoreLoginPreparation(
                    prep.core.authKey,
                    SecretBytes.wrap(prep.core.unlockKey.copyBytes()),
                )
                val vault = EncryptedVault(
                    wrappedPrivateKeyBase64, publicKeyBase64, wrappedSignPrivateKeyBase64, signPublicKeyBase64,
                )
                UnlockedSession(account.completeLogin(ownedPreparation, vault))
            } finally {
                prep.destroy()
            }
        }

    /**
     * Seals the [session]'s unlockKey so this device can unlock with the 6-digit [pin]
     * (`docs/encryption.md` §11.1). [serverSecretBase64] is the `secret` of `POST /auth/pin/devices`:
     * use it here and drop it, never store it. Resolves the base64 blob to store, together with the
     * device `id`, under the app's non-extractable device key. [session] stays valid.
     *
     * Enrol only after a password login or after setting the PIN, not after [openPinUnlock]. A PIN
     * that is not 6 digits or a secret that is not 32 bytes rejects with `INVALID_ARGUMENT`, and so
     * does a session of [openPasskeyUnlock]: check [UnlockedSession.canSealPin] first.
     */
    fun sealPinUnlock(session: UnlockedSession, pin: String, serverSecretBase64: String): Promise<String> = launch {
        ensureAlive(session.isDestroyed)
        if (!session.canSealPin) {
            throw UangkuCryptoError(
                UangkuCryptoError.INVALID_ARGUMENT, "A session unlocked with a passkey cannot seal a PIN",
            )
        }
        pinUnlock.seal(session.core, pin, serverSecretBase64)
    }

    /**
     * Unlocks with the PIN: opens the [sealedUnlockKey] of [sealPinUnlock] with [serverSecretBase64] and the
     * wrapped keys, all from `POST /auth/pin/devices/{id}/unlock`, with the same key checks as [completeLogin].
     *
     * The server has already checked the PIN, so `INTEGRITY_CHECK_FAILURE` or `INVALID_CIPHERTEXT_FORMAT`
     * means the blob is no longer usable: delete it and ask for the password. `KEY_MISMATCH` as in [completeLogin].
     */
    fun openPinUnlock(
        sealedUnlockKey: String,
        pin: String,
        serverSecretBase64: String,
        wrappedPrivateKeyBase64: String,
        publicKeyBase64: String,
        wrappedSignPrivateKeyBase64: String,
        signPublicKeyBase64: String,
    ): Promise<UnlockedSession> = launch {
        val vault = EncryptedVault(
            wrappedPrivateKeyBase64, publicKeyBase64, wrappedSignPrivateKeyBase64, signPublicKeyBase64,
        )
        UnlockedSession(pinUnlock.open(sealedUnlockKey, pin, serverSecretBase64, vault))
    }

    /**
     * The PRF input (`prf.eval.first`) to ask a passkey for, the same for every user
     * (`docs/encryption.md` §11.2). A new array on every read. The app itself calls
     * `navigator.credentials`; this library only takes the PRF output.
     */
    val passkeyPrfInput: Uint8Array
        get() = PasskeyUnlock.prfInput().let { bytes -> Uint8Array(bytes.size).also { for (i in bytes.indices) it[i] = bytes[i] } }

    /**
     * Wraps the [session]'s private keys for a passkey, for `POST /user/passkeys`. Works in any
     * session, and the wraps outlive a password change (not a reset). [session] stays valid.
     *
     * [prfOutput] is the passkey's 32-byte PRF result for [passkeyPrfInput]. The call takes it over:
     * the array is zeroed before this returns. Never store, log or send it. Any other size, or an
     * array that was already used, rejects with `INVALID_ARGUMENT`.
     */
    fun sealPasskeyUnlock(session: UnlockedSession, prfOutput: Uint8Array): Promise<PasskeyWrapsResult> {
        val secret = takeOver(prfOutput)
        return launch {
            try {
                ensureAlive(session.isDestroyed)
                val wraps = passkeyUnlock.seal(session.core, secret)
                PasskeyWrapsResult(wraps.wrappedPrivateKeyBase64, wraps.wrappedSignPrivateKeyBase64)
            } finally {
                secret.fill(0)
            }
        }
    }

    /**
     * Unlocks with a passkey: opens its wraps (`passkey_wrapped_private_key` and
     * `passkey_wrapped_sign_private_key`) with [prfOutput], with the same key checks as
     * [completeLogin]. [prfOutput] is taken over as in [sealPasskeyUnlock].
     *
     * The session does everything a password session does except [sealPinUnlock]
     * ([UnlockedSession.canSealPin] is false). `INTEGRITY_CHECK_FAILURE` means the PRF output is not
     * the one the wraps were made with; `KEY_MISMATCH` as in [completeLogin].
     */
    fun openPasskeyUnlock(
        prfOutput: Uint8Array,
        wrappedPrivateKeyBase64: String,
        publicKeyBase64: String,
        wrappedSignPrivateKeyBase64: String,
        signPublicKeyBase64: String,
    ): Promise<UnlockedSession> {
        val secret = takeOver(prfOutput)
        return launch {
            val vault = EncryptedVault(
                wrappedPrivateKeyBase64, publicKeyBase64, wrappedSignPrivateKeyBase64, signPublicKeyBase64,
            )
            UnlockedSession(passkeyUnlock.open(secret, vault))
        }
    }

    /**
     * Changes password and Secret Key while logged in; both keypairs are re-wrapped, data
     * preserved. [session] stays valid; destroy it once the server has accepted the change.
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
            wrappedSignPrivateKeyBase64 = material.wrappedSignPrivateKeyBase64,
            session = UnlockedSession(material.session),
        )
    }

    /** Resets credentials without the old password: fresh keypairs, old data becomes unreadable. */
    fun resetCredentials(newPassword: String, newSecretKey: String, iterations: Int): Promise<CredentialResetResult> =
        launch {
            val material = account.resetCredentials(newPassword, UangkuSecretKey.parse(newSecretKey), iterations)
            CredentialResetResult(
                saltBase64 = material.saltBase64,
                iterations = material.iterations,
                authKey = material.authKey,
                publicKeyBase64 = material.publicKeyBase64,
                wrappedPrivateKeyBase64 = material.wrappedPrivateKeyBase64,
                signPublicKeyBase64 = material.signPublicKeyBase64,
                wrappedSignPrivateKeyBase64 = material.wrappedSignPrivateKeyBase64,
                session = UnlockedSession(material.session),
            )
        }

    /**
     * Fingerprint of another user's keys — [publicKeyBase64] (`public_key`) and
     * [signPublicKeyBase64] (`sign_public_key`) — to compare out of band before trusting them
     * (e.g. before wrapping the family key to them, or accepting envelopes they signed). The web
     * has no secure pin storage, so the app keeps the comparison result itself. Both keys are
     * required: a missing, non-base64 or unparseable key rejects with `DECRYPTION_FAILURE`.
     */
    fun keyFingerprint(publicKeyBase64: String, signPublicKeyBase64: String): Promise<KeyFingerprintResult> = launch {
        // An empty signing key would silently give an encryption-key-only fingerprint.
        val signPublicKey = try {
            EncodingUtils.decodeBase64(signPublicKeyBase64).also { require(it.isNotEmpty()) { "Missing signing key" } }
        } catch (e: Throwable) {
            throw CryptoException.DecryptionFailure(e)
        }
        val fingerprint = KeyFingerprint.of(publicKeyBase64, signPublicKey)
        KeyFingerprintResult(fingerprint.safetyNumber, fingerprint.qrPayload)
    }

    /**
     * Encrypts UTF-8 [plaintext] to [recipientPublicKeyBase64] for [context], signed by this
     * [session] as [userId] (the logged-in user's id; becomes `kid`). Resolves the envelope v3
     * JSON `{"v":3,"kid":…,"ek":…,"ct":…,"sig":…}`.
     */
    fun sealEnvelope(
        session: UnlockedSession,
        userId: String,
        recipientPublicKeyBase64: String,
        context: EnvelopeContextInput,
        plaintext: String,
    ): Promise<String> = launch {
        ensureAlive(session.isDestroyed)
        val envelope = hybridEnvelope.seal(
            recipientPublicKeyBase64, context.toCore(), session.core.signer(userId), plaintext.encodeToByteArray(),
        )
        HybridEnvelopeCodec.encode(envelope)
    }

    /** The `kid` (writer's user id) of an envelope, to look up the writer's pinned signing key. */
    fun envelopeSigner(envelopeJson: String): Promise<String> = launch {
        HybridEnvelopeCodec.decode(envelopeJson).signerId
    }

    /**
     * Verifies and decrypts an envelope v3 for [context] with the session's private key; resolves
     * the UTF-8 plaintext. [signerPublicKeyBase64] is the writer's `sign_public_key` from the
     * app's verified pins (use [envelopeSigner] to learn who wrote it). A signature that does not
     * match rejects with `SIGNATURE_INVALID` before anything is decrypted.
     */
    fun openEnvelope(
        session: UnlockedSession,
        envelopeJson: String,
        context: EnvelopeContextInput,
        signerPublicKeyBase64: String,
    ): Promise<String> = launch {
        ensureAlive(session.isDestroyed)
        hybridEnvelope.open(
            session.core.privateKeyPem, HybridEnvelopeCodec.decode(envelopeJson), context.toCore(), signerPublicKeyBase64,
        ).decodeToString()
    }

    /**
     * Re-seal (`docs/encryption.md` §7.3) an envelope whose writer has since reset their password:
     * verifies [envelopeJson] for [context] against any of [retainedSignerKeysBase64] (the writer's
     * `sign_public_key`s the app kept from its own verified pins, the pre-reset one included),
     * then seals the same content to [recipientPublicKeyBase64] for [newContext], signed by this
     * [session] as [userId]. Resolves the new envelope JSON.
     *
     * Rejects with `SIGNATURE_INVALID` if no retained key verifies (nothing is re-signed), and
     * `INVALID_ENVELOPE_CONTEXT` if [newContext] is another record/field/scope or an older revision.
     */
    fun resealEnvelope(
        session: UnlockedSession,
        userId: String,
        envelopeJson: String,
        context: EnvelopeContextInput,
        retainedSignerKeysBase64: Array<String>,
        recipientPublicKeyBase64: String,
        newContext: EnvelopeContextInput,
    ): Promise<String> = launch {
        ensureAlive(session.isDestroyed)
        val envelope = hybridEnvelope.reseal(
            session.core.privateKeyPem,
            HybridEnvelopeCodec.decode(envelopeJson),
            context.toCore(),
            retainedSignerKeysBase64.toList(),
            recipientPublicKeyBase64,
            newContext.toCore(),
            session.core.signer(userId),
        )
        HybridEnvelopeCodec.encode(envelope)
    }

    /**
     * A new family's key pair (`key_version` 1), its private key wrapped for this [session] as
     * [userId]. [familyId] is the id the app makes for `POST /family` (lowercase UUID). Generating
     * an RSA-4096 pair takes a few seconds.
     */
    fun createFamilyKey(session: UnlockedSession, userId: String, familyId: String): Promise<NewFamilyKeyResult> =
        launch {
            ensureAlive(session.isDestroyed)
            val created = familyKeyring.create(familyId, session.core, userId)
            NewFamilyKeyResult(
                publicKeyBase64 = created.key.publicKeyBase64,
                keyVersion = created.key.keyVersion.toInt(),
                wrappedPrivateKey = HybridEnvelopeCodec.encode(created.ownMemberKey.wrappedPrivateKey),
                familyKey = FamilyKey(created.key),
            )
        }

    /**
     * Opens this user's wrap of the family key from `GET /family/{id}/my-key` ([familyPublicKeyBase64],
     * [keyVersion], [wrappedPrivateKey]). [granterSignPublicKeysBase64] are the `sign_public_key`(s)
     * of the wrap's signer ([envelopeSigner]) from the app's verified pins: `session.signPublicKeyBase64`
     * when this user created or last rotated the family.
     *
     * Rejects with `SIGNATURE_INVALID` if none of them signed this wrap, and `KEY_MISMATCH` if
     * [familyPublicKeyBase64] is not the public half of the family key.
     */
    fun openFamilyKey(
        session: UnlockedSession,
        userId: String,
        familyId: String,
        keyVersion: Int,
        familyPublicKeyBase64: String,
        wrappedPrivateKey: String,
        granterSignPublicKeysBase64: Array<String>,
    ): Promise<FamilyKey> = launch {
        ensureAlive(session.isDestroyed)
        val key = familyKeyring.open(
            familyId, keyVersion.toLong(), familyPublicKeyBase64, HybridEnvelopeCodec.decode(wrappedPrivateKey),
            session.core, userId, granterSignPublicKeysBase64.toList(),
        )
        FamilyKey(key)
    }

    /**
     * Wraps [familyKey] for [member] (`POST /family/{id}/member-key`), signed by this [session] as
     * [userId]. Rejects with `UNTRUSTED_KEY` (nothing wrapped) unless the member's keys give the
     * safety number confirmed with them.
     */
    fun grantFamilyKey(
        session: UnlockedSession,
        userId: String,
        familyKey: FamilyKey,
        member: FamilyMemberInput,
    ): Promise<MemberKeyResult> = launch {
        ensureAlive(session.isDestroyed || familyKey.isDestroyed)
        familyKeyring.grant(familyKey.core, session.core, userId, member.toCore(), trustOf(arrayOf(member))).toResult()
    }

    /**
     * A new family key pair at `current.keyVersion + 1` (`POST /family/{id}/rotation/commit`), wrapped for
     * this user and each of [members]: every other member who keeps the key, without this user.
     * Every member must pass the safety-number check before anything is generated (`UNTRUSTED_KEY`);
     * a repeated user or this user among [members] rejects with `INVALID_ARGUMENT`.
     */
    fun rotateFamilyKey(
        session: UnlockedSession,
        userId: String,
        current: FamilyKey,
        members: Array<FamilyMemberInput>,
    ): Promise<RotatedFamilyKeyResult> = launch {
        ensureAlive(session.isDestroyed || current.isDestroyed)
        val rotated = familyKeyring.rotate(
            current.core, session.core, userId, members.map { it.toCore() }, trustOf(members),
        )
        rotated.toResult()
    }

    /**
     * [rotateFamilyKey] for a family with a Family Secret Key (`docs/encryption.md` §9.2): also seals the new
     * key under the same Secret Key ([RotatedFamilyKeyResult.secretWrap], the commit's
     * `secret_wrapped_private_key` and `secret_kek`). The secret must open [FamilySecretInput.currentSecretWrappedPrivateKey]
     * to [current]'s own key: `INTEGRITY_CHECK_FAILURE` for another Secret Key or generation, `KEY_MISMATCH` for
     * a wrap of another key.
     */
    fun rotateFamilyKeyWithSecret(
        session: UnlockedSession,
        userId: String,
        current: FamilyKey,
        members: Array<FamilyMemberInput>,
        secret: FamilySecretInput,
    ): Promise<RotatedFamilyKeyResult> = launch {
        ensureAlive(session.isDestroyed || current.isDestroyed)
        val familySecret = secret.open(current)
        try {
            val rotated = familyKeyring.rotate(
                current.core, session.core, userId, members.map { it.toCore() }, trustOf(members),
                familySecret, secret.currentSecretWrappedPrivateKey,
            )
            rotated.toResult()
        } finally {
            familySecret.destroy()
        }
    }

    /**
     * [rotateFamilyKey] that also replaces the Family Secret Key in the same commit (`secret_change: true`): use it
     * after removing a member, who still holds the old one. The Secret Key is generated here and returned as
     * [RotatedFamilyKeyResult.newSecretKey]; the new family key is never sealed under the old one.
     * [currentSecretGeneration] is the family's `secret_generation` now (0 without a Secret Key).
     *
     * Not for a `key_version` with a saved candidate whose wraps were sent: commit that one first, then rotate to the
     * next version with this. After `409` `secret_generation_changed`, seal the candidate again with
     * [sealFamilySecret], its `newSecretKey` and the stored generation + 1.
     */
    fun rotateFamilyKeyWithNewSecret(
        session: UnlockedSession,
        userId: String,
        current: FamilyKey,
        members: Array<FamilyMemberInput>,
        currentSecretGeneration: Int,
    ): Promise<RotatedFamilyKeyResult> = launch {
        ensureAlive(session.isDestroyed || current.isDestroyed)
        familyKeyring.rotateWithNewSecret(
            current.core, session.core, userId, members.map { it.toCore() }, trustOf(members), currentSecretGeneration.toLong(),
        ).toResult()
    }

    /**
     * The new [RotatedFamilyKeyResult.secretWrap] of an existing rotation [candidate] after the commit answered
     * `409` `secret_generation_changed`. [secret] is the family's secret now (a fresh `GET /family/{id}/secret-wrap`):
     * its `secret_kek`, or the typed Secret Key. It must open the current wrap to [current]'s own key, with the
     * same errors as [rotateFamilyKeyWithSecret]. Save the result with the candidate and commit that again; do not
     * rotate again.
     */
    fun resealFamilySecret(
        session: UnlockedSession,
        userId: String,
        current: FamilyKey,
        candidate: FamilyKey,
        secret: FamilySecretInput,
    ): Promise<FamilySecretWrapResult> = launch {
        ensureAlive(session.isDestroyed || current.isDestroyed || candidate.isDestroyed)
        val familySecret = secret.open(current)
        try {
            familyKeyring.resealSecret(
                current.core, candidate.core, familySecret, secret.currentSecretWrappedPrivateKey, session.core, userId,
            ).toResult()
        } finally {
            familySecret.destroy()
        }
    }

    /**
     * Seals [familyKey] under the Family Secret Key [secretKey] (`ORATA-…` or `UANGKU-…`, from [generateSecretKey]) at
     * [secretGeneration], with its KEK sealed to [familyKey] and signed by this [session] as [userId]: the
     * `secret_wrapped_private_key` and `secret_kek` of `POST /family` (generation 1, the key from
     * [createFamilyKey]) and `PUT /family/{id}/secret` (a new Secret Key, generation stored + 1).
     */
    fun sealFamilySecret(
        session: UnlockedSession,
        userId: String,
        familyKey: FamilyKey,
        secretKey: String,
        secretGeneration: Int,
    ): Promise<FamilySecretWrapResult> = launch {
        ensureAlive(session.isDestroyed || familyKey.isDestroyed)
        val secret = familyKeyring.deriveSecret(familyKey.familyId, UangkuSecretKey.parse(secretKey), secretGeneration.toLong())
        try {
            familyKeyring.sealSecret(familyKey.core, secret, session.core, userId).toResult()
        } finally {
            secret.destroy()
        }
    }

    /**
     * A member opens the family key with the Family Secret Key [secretKey] (from the invitation QR or typed)
     * and the response of `GET /family/{id}/secret-wrap` ([familyPublicKeyBase64], [keyVersion],
     * [secretGeneration], [secretWrappedPrivateKey]), then wraps it for themself: send
     * [SelfGrantedFamilyKeyResult.ownMemberKey] as `POST /family/{id}/my-key`. Later devices open it with
     * [openFamilyKey] and `session.signPublicKeyBase64` as the granter key.
     *
     * Rejects with `INTEGRITY_CHECK_FAILURE` for a wrong Secret Key (or a wrap of another family, version or
     * generation) and `KEY_MISMATCH` if [familyPublicKeyBase64] is not the key that opened.
     *
     * [expectedFamilyKeyFingerprint] is `familyKeyFingerprint` of the scanned QR; null only for a typed code. Rejects
     * with `UNTRUSTED_KEY` (nothing opened) if the server's family key is another one: the family was rotated since, or
     * the key is not the family's. Do not join again: scan a fresh QR and retry, or wait for an admin's `member-key`.
     */
    fun selfGrantFamilyKey(
        session: UnlockedSession,
        userId: String,
        familyId: String,
        keyVersion: Int,
        secretGeneration: Int,
        familyPublicKeyBase64: String,
        secretWrappedPrivateKey: String,
        secretKey: String,
        expectedFamilyKeyFingerprint: String?,
    ): Promise<SelfGrantedFamilyKeyResult> = launch {
        ensureAlive(session.isDestroyed)
        val secret = familyKeyring.deriveSecret(familyId, UangkuSecretKey.parse(secretKey), secretGeneration.toLong())
        try {
            val granted = familyKeyring.selfGrant(
                familyId, keyVersion.toLong(), familyPublicKeyBase64, secretWrappedPrivateKey, secret, session.core, userId,
                expectedFamilyKeyFingerprint,
            )
            SelfGrantedFamilyKeyResult(FamilyKey(granted.key), granted.ownMemberKey.toResult())
        } finally {
            secret.destroy()
        }
    }

    private suspend fun FamilySecretInput.open(current: FamilyKey): FamilySecret {
        val generation = secretGeneration.toLong()
        val kek = secretKek
        val key = secretKey
        return when {
            kek != null && key == null -> familyKeyring.openSecret(
                current.core, HybridEnvelopeCodec.decode(kek), generation, secretKekSignerKeysBase64.toList(),
            )
            key != null && kek == null -> familyKeyring.deriveSecret(current.familyId, UangkuSecretKey.parse(key), generation)
            else -> throw IllegalArgumentException("Give either secretKek or secretKey")
        }
    }

    private fun FamilySecretWrap.toResult() = FamilySecretWrapResult(
        keyVersion.toInt(), secretGeneration.toInt(), secretWrappedPrivateKey, HybridEnvelopeCodec.encode(secretKek),
    )

    /**
     * [openEnvelope] for family data (family name, family wallets and their transactions): decrypts
     * with [familyKey] after verifying the writer's [signerPublicKeyBase64] from the app's pins. A member's
     * `display_name` rejects with `INVALID_ARGUMENT`: use [openFamilyMemberName].
     */
    fun openFamilyEnvelope(
        familyKey: FamilyKey,
        envelopeJson: String,
        context: EnvelopeContextInput,
        signerPublicKeyBase64: String,
    ): Promise<String> = launch {
        ensureAlive(familyKey.isDestroyed)
        val core = context.toCore()
        requireNotName(core)
        hybridEnvelope.open(
            familyKey.core.privateKeyPem, HybridEnvelopeCodec.decode(envelopeJson), core, signerPublicKeyBase64,
        ).decodeToString()
    }

    /**
     * [resealEnvelope] for family data: opens with [familyKey] against the writer's retained keys,
     * then seals to `familyKey.publicKeyBase64` for [newContext], signed by this [session] as [userId]. Not for a
     * `display_name` (`INVALID_ARGUMENT`): the member opens it with [openFamilyMemberName] and seals it again.
     */
    fun resealFamilyEnvelope(
        session: UnlockedSession,
        userId: String,
        familyKey: FamilyKey,
        envelopeJson: String,
        context: EnvelopeContextInput,
        retainedSignerKeysBase64: Array<String>,
        newContext: EnvelopeContextInput,
    ): Promise<String> = launch {
        ensureAlive(session.isDestroyed || familyKey.isDestroyed)
        val core = context.toCore()
        requireNotName(core)
        val envelope = hybridEnvelope.reseal(
            familyKey.core.privateKeyPem,
            HybridEnvelopeCodec.decode(envelopeJson),
            core,
            retainedSignerKeysBase64.toList(),
            familyKey.core.publicKeyBase64,
            newContext.toCore(),
            session.core.signer(userId),
        )
        HybridEnvelopeCodec.encode(envelope)
    }

    /**
     * Moves one family record to the rotated key: verifies [envelopeJson] for [context] against the
     * writer's [writerSignKeysBase64] (from the app's verified pins, retained pre-reset keys included),
     * opens it with [from] and seals the same content to [to] for [newContext] (the record's next
     * revision), signed by this [session] as [userId].
     *
     * Rejects with `SIGNATURE_INVALID` if the writer does not verify (nothing is re-signed: stop the
     * rotation), `INVALID_ENVELOPE_CONTEXT` if [newContext] is another record or does not move
     * forward, and `INVALID_ARGUMENT` if [to] is not the next version of [from]'s family or the record is a
     * `family_members` one ([rekeyFamilyMemberName]).
     */
    fun rekeyFamilyEnvelope(
        session: UnlockedSession,
        userId: String,
        from: FamilyKey,
        to: FamilyKey,
        envelopeJson: String,
        context: EnvelopeContextInput,
        writerSignKeysBase64: Array<String>,
        newContext: EnvelopeContextInput,
    ): Promise<String> = launch {
        ensureAlive(session.isDestroyed || from.isDestroyed || to.isDestroyed)
        val envelope = familyKeyring.rekey(
            from.core, to.core, HybridEnvelopeCodec.decode(envelopeJson), context.toCore(),
            writerSignKeysBase64.toList(), newContext.toCore(), session.core, userId,
        )
        HybridEnvelopeCodec.encode(envelope)
    }

    /**
     * A member's `display_name` (`docs/encryption.md` §9.4), or null when there is none to show: it is blank, or it was
     * signed ([envelopeSigner]) by someone who is neither [memberId] nor in [adminIds], the family's current admins.
     * [signerPublicKeysBase64] are the signer's `sign_public_key`s from the app's verified pins; rejects with
     * `SIGNATURE_INVALID` if an allowed signer's keys do not verify it.
     */
    fun openFamilyMemberName(
        familyKey: FamilyKey,
        memberId: String,
        revision: Int,
        envelopeJson: String,
        adminIds: Array<String>,
        signerPublicKeysBase64: Array<String>,
    ): Promise<String?> = launch {
        ensureAlive(familyKey.isDestroyed)
        familyKeyring.openDisplayName(
            familyKey.core, memberId, revision.toLong(), HybridEnvelopeCodec.decode(envelopeJson), adminIds.toList(),
            signerPublicKeysBase64.toList(),
        )
    }

    /**
     * [rekeyFamilyEnvelope] for a `family_members` record of the manifest ([memberId] = `record_id`, [revision] =
     * `revision`); resolves the envelope for [revision] + 1. A name signed by someone who is neither the member nor in
     * [adminIds] is replaced by an empty one instead of stopping the rotation. Rejects with `SIGNATURE_INVALID` if an
     * allowed signer's [writerSignKeysBase64] do not verify it.
     */
    fun rekeyFamilyMemberName(
        session: UnlockedSession,
        userId: String,
        from: FamilyKey,
        to: FamilyKey,
        memberId: String,
        revision: Int,
        envelopeJson: String,
        adminIds: Array<String>,
        writerSignKeysBase64: Array<String>,
    ): Promise<String> = launch {
        ensureAlive(session.isDestroyed || from.isDestroyed || to.isDestroyed)
        val envelope = familyKeyring.rekeyDisplayName(
            from.core, to.core, memberId, revision.toLong(), HybridEnvelopeCodec.decode(envelopeJson), adminIds.toList(),
            writerSignKeysBase64.toList(), session.core, userId,
        )
        HybridEnvelopeCodec.encode(envelope)
    }

    /**
     * A time-based family invitation (`docs/encryption.md` §9.3). Send `POST /family/{id}/invite` with
     * `{ id, totp_seed: totpSeedBase64, unseal_key: unsealKeyBase64, sealed_preview: sealedPreview }`, then show
     * [familyInviteQrFrame] as a QR and [familyInviteCode] as text, rebuilt every 30 seconds. [familySecretKey]
     * (`ORATA-…` or `UANGKU-…`) is sealed into the QR for the member who joins; pass null for a family without one. The QR also
     * names [familyKey], the open family key, so the joiner refuses any other one.
     */
    fun createFamilyInvite(
        familyName: String,
        inviterName: String,
        familySecretKey: String?,
        familyKey: FamilyKey,
    ): Promise<FamilyInvite> = launch {
        ensureAlive(familyKey.isDestroyed)
        FamilyInvite(
            familyInvites.create(familyName, inviterName, familySecretKey?.let(UangkuSecretKey::parse), familyKey.core),
        )
    }

    /** The 8-character code at [epochSeconds] (Unix seconds, e.g. `Date.now() / 1000`). */
    fun familyInviteCode(invite: FamilyInvite, epochSeconds: Double): Promise<String> = launch {
        ensureAlive(invite.isDestroyed)
        familyInvites.code(invite.core, epochSeconds.toLong())
    }

    /** The QR payload at [epochSeconds] (JSON text): id, current code, preview key, the sealed Secret Key and the family key's fingerprint. */
    fun familyInviteQrFrame(invite: FamilyInvite, epochSeconds: Double): Promise<String> = launch {
        ensureAlive(invite.isDestroyed)
        familyInvites.qrFrame(invite.core, epochSeconds.toLong())
    }

    /**
     * Reads a scanned invitation QR. Join with `{ invitation_id: qr.id, code: qr.code }`. Rejects with
     * `INVALID_CIPHERTEXT_FORMAT` if it is not an invitation frame.
     */
    fun parseFamilyInviteQr(frame: String): Promise<FamilyInviteQr> = launch {
        FamilyInviteQr(familyInvites.parseQrFrame(frame))
    }

    /** Opens `sealed_preview` from `GET /family/invite/{id}/preview` with the scanned [qr]. */
    fun openFamilyInvitePreview(qr: FamilyInviteQr, sealedPreview: String): Promise<FamilyInvitePreviewResult> = launch {
        ensureAlive(qr.isDestroyed)
        val preview = familyInvites.openPreview(qr.core, sealedPreview)
        FamilyInvitePreviewResult(preview.familyName, preview.inviterName)
    }

    /**
     * After the join, opens the Family Secret Key in [qr] with the `unseal_key` the join returned; then
     * [selfGrantFamilyKey] with `qr.familyKeyFingerprint`. Rejects with `INVALID_ARGUMENT` if the QR carries none (type it instead).
     */
    fun openFamilyInviteSecret(qr: FamilyInviteQr, unsealKeyBase64: String): Promise<String> = launch {
        ensureAlive(qr.isDestroyed)
        familyInvites.openSecret(qr.core, unsealKeyBase64).formatted
    }

    /** A typed join code as the server compares it (spaces/dashes dropped, I/L → 1, O → 0), or null if it cannot be one. */
    fun normalizeFamilyInviteCode(input: String): String? = FamilyInvites.normalizeCode(input)

    private fun FamilyMemberInput.toCore() = FamilyMember(userId, publicKeyBase64, signPublicKeyBase64)

    private fun trustOf(members: Array<FamilyMemberInput>) = SafetyNumberTrust(
        members.mapNotNull { member -> member.verifiedSafetyNumber?.let { member.userId to it } }.toMap(),
    )

    private fun requireNotName(context: EnvelopeContext) =
        require(!FamilyKeyring.isDisplayName(context)) { "Use openFamilyMemberName or rekeyFamilyMemberName for a display_name" }

    private fun RotatedFamilyKey.toResult() = RotatedFamilyKeyResult(
        publicKeyBase64 = key.publicKeyBase64,
        keyVersion = key.keyVersion.toInt(),
        memberKeys = memberKeys.map { it.toResult() }.toTypedArray(),
        familyKey = FamilyKey(key),
        secretWrap = secretWrap?.toResult(),
        newSecretKey = newSecretKey?.formatted,
    )

    private fun MemberKey.toResult() =
        MemberKeyResult(userId, HybridEnvelopeCodec.encode(wrappedPrivateKey), recipientPublicKeyBase64)

    private fun EnvelopeContextInput.toCore() =
        EnvelopeContext(table, recordId, field, scope, revision.toLong())

    /**
     * Creates the device-local cache key for this account. Persist `wrappedCacheKeyBase64`; it can
     * only be opened again in a session of this account, however it was unlocked.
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
     * Re-wraps [cacheKey] for [newSession]; persist the result in place of the old wrapped key.
     * Not needed after [changeCredentials], which keeps the key pairs the wrap depends on.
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

    /** Copies the caller's [source] at once and zeroes it, so nothing it does later can matter. */
    private fun takeOver(source: Uint8Array): ByteArray {
        val copy = ByteArray(source.length) { source[it] }
        for (i in copy.indices) source[i] = 0
        return copy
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
