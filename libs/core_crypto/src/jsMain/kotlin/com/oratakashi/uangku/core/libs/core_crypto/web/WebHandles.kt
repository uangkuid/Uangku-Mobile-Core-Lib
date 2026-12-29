@file:OptIn(ExperimentalJsExport::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilyInviteQr as CoreFamilyInviteQr
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilyInvitation as CoreFamilyInvitation
import com.oratakashi.uangku.core.libs.core_crypto.family.FamilyKey as CoreFamilyKey
import com.oratakashi.uangku.core.libs.core_crypto.account.LoginPreparation as CoreLoginPreparation
import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession as CoreUnlockedSession

/**
 * Opaque handle to an unlocked account (private keys, and the unlockKey if it has one) living inside the Kotlin
 * heap. TypeScript sees only the public keys and its state, so the secrets never cross
 * into JS as values. Pass it back into [UangkuCrypto] methods.
 *
 * **Zeroization limits on JS:** [destroy] overwrites the Kotlin `ByteArray`s with zeros, but
 * copies the WebCrypto engine made while importing the key (and any intermediate `ArrayBuffer`s)
 * are outside our control and are only released by the garbage collector. Call [destroy] on
 * logout anyway: it is the best this runtime offers.
 */
@JsExport
class UnlockedSession internal constructor(internal val core: CoreUnlockedSession) {

    /** True once [destroy] has run; every method receiving this handle will then reject. */
    val isDestroyed: Boolean
        get() = core.unlockKey?.isDestroyed == true ||
            core.privateKeyPem.isDestroyed || core.signPrivateKeyDer.isDestroyed

    /**
     * Whether [UangkuCrypto.sealPinUnlock] accepts this session. False after
     * [UangkuCrypto.openPasskeyUnlock], which has no unlockKey to seal, and once destroyed.
     */
    val canSealPin: Boolean get() = core.unlockKey != null && !isDestroyed

    /**
     * The account's own public key (`base64(PEM SPKI)`), verified against the private key at
     * login. Seal the user's own data to this, not to a `public_key` from a later response.
     */
    val publicKeyBase64: String get() = core.publicKeyBase64

    /** The account's own signing public key (`base64(SPKI DER)`), verified at login. */
    val signPublicKeyBase64: String get() = core.signPublicKeyBase64

    /** Zeroizes the held secrets. Idempotent. */
    fun destroy() = core.destroy()
}

/**
 * Opaque handle carrying the unlockKey between login step 1 ([UangkuCrypto.prepareLogin]) and
 * step 2 ([UangkuCrypto.completeLogin]). Single use: [UangkuCrypto.completeLogin] destroys it
 * whether it succeeds or not. Same zeroization limits as [UnlockedSession].
 */
@JsExport
class LoginPreparation internal constructor(internal val core: CoreLoginPreparation) {

    /** True once destroyed (explicitly or by [UangkuCrypto.completeLogin]). */
    val isDestroyed: Boolean get() = core.unlockKey.isDestroyed

    /** Zeroizes the held unlockKey. Idempotent. */
    fun destroy() = core.unlockKey.destroy()
}

/**
 * Opaque handle to the device-local cache key ([UangkuCrypto.createCacheKey] /
 * [UangkuCrypto.openCacheKey]). Persist only the wrapped form; destroy this on lock/logout.
 * Same zeroization limits as [UnlockedSession].
 */
@JsExport
class CacheKey internal constructor(internal val core: SecretBytes) {

    /** True once [destroy] has run; methods receiving this handle will then reject. */
    val isDestroyed: Boolean get() = core.isDestroyed

    /** Zeroizes the held cache key. Idempotent. */
    fun destroy() = core.destroy()
}

/**
 * Opaque handle to an open family key ([UangkuCrypto.createFamilyKey], [UangkuCrypto.openFamilyKey],
 * [UangkuCrypto.rotateFamilyKey]). [publicKeyBase64] is proved to be the family key's public half:
 * seal family data to it, never to a `public_key` from a later response. Destroy it on logout and
 * when leaving the family. Same zeroization limits as [UnlockedSession].
 */
@JsExport
class FamilyKey internal constructor(internal val core: CoreFamilyKey) {

    val familyId: String get() = core.familyId

    /** The `key_version` this key pair belongs to. */
    val keyVersion: Int get() = core.keyVersion.toInt()

    /** The family `public_key` (`base64(PEM SPKI)`), verified. */
    val publicKeyBase64: String get() = core.publicKeyBase64

    /** True once [destroy] has run; methods receiving this handle will then reject. */
    val isDestroyed: Boolean get() = core.isDestroyed

    /** Zeroizes the private key. Idempotent. */
    fun destroy() = core.destroy()
}

/**
 * Handle to a time-based family invitation ([UangkuCrypto.createFamilyInvite]). The fields are what
 * `POST /family/{id}/invite` sends; the preview key stays inside and only reaches the QR. Destroy it once
 * someone joined or it expired.
 */
@JsExport
class FamilyInvite internal constructor(internal val core: CoreFamilyInvitation) {
    /** Send as `id`. */
    val id: String get() = core.id

    /** Send as `totp_seed`. */
    val totpSeedBase64: String get() = core.totpSeedBase64

    /** Send as `unseal_key`. */
    val unsealKeyBase64: String get() = core.unsealKeyBase64

    /** Send as `sealed_preview`. */
    val sealedPreview: String get() = core.sealedPreview

    val isDestroyed: Boolean get() = core.isDestroyed

    /** Zeroizes the keys. Idempotent. */
    fun destroy() = core.destroy()
}

/** A scanned invitation QR ([UangkuCrypto.parseFamilyInviteQr]). */
@JsExport
class FamilyInviteQr internal constructor(internal val core: CoreFamilyInviteQr) {
    /** Send as `invitation_id`; also the id of `GET /family/invite/{id}/preview`. */
    val id: String get() = core.id

    /** Send as `code`. */
    val code: String get() = core.code

    /** Whether the QR carries the Family Secret Key. */
    val hasSecretKey: Boolean get() = core.sealedSecret != null

    /** The inviter's family key: pass it to [UangkuCrypto.selfGrantFamilyKey]. Always set when [hasSecretKey]. */
    val familyKeyFingerprint: String? get() = core.familyKeyFingerprint

    val isDestroyed: Boolean get() = core.previewKey.isDestroyed

    /** Zeroizes the preview key. Idempotent. */
    fun destroy() = core.destroy()
}
