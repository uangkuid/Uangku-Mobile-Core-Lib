package com.oratakashi.uangku.core.libs.core_crypto.kdf

/**
 * HKDF domain-separation labels, byte-identical with the backend contract (§4.2).
 *
 * @since 17 July 2026
 */
internal object KdfConstants {
    const val INFO_SECRET_KEY = "uangku-secretkey-v1"
    const val INFO_AUTH = "uangku-auth-v1"

    /** Key that wraps the signing private key as `wrapped_sign_private_key` (§4.3). */
    const val INFO_SIGN_WRAP = "uangku-sign-wrap-v1"

    /**
     * Device-local only — NOT part of the backend contract. Derives the key that wraps the local
     * cache key ([com.oratakashi.uangku.core.libs.core_crypto.cache.LocalCacheKeyring]); the
     * distinct label keeps it independent of the authKey derived from the same unlockKey.
     */
    const val INFO_LOCAL_CACHE_WRAP = "uangku-local-cache-wrap-v1"

    /** Key that seals the unlockKey for unlocking with the PIN (§11.1). Changing it orphans every sealed blob. */
    const val INFO_PIN_UNLOCK = "uangku-pin-unlock-v1"
}
