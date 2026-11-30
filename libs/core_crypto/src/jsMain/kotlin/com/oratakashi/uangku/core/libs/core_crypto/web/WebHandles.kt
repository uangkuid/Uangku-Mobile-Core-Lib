@file:OptIn(ExperimentalJsExport::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.account.LoginPreparation as CoreLoginPreparation
import com.oratakashi.uangku.core.libs.core_crypto.account.UnlockedSession as CoreUnlockedSession

/**
 * Opaque handle to an unlocked account (unlockKey + RSA private key) living inside the Kotlin
 * heap. TypeScript sees no fields — only [destroy] and [isDestroyed] — so the secrets never cross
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
    val isDestroyed: Boolean get() = core.unlockKey.isDestroyed || core.privateKeyPem.isDestroyed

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
