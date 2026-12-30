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
     * cache key ([com.oratakashi.uangku.core.libs.core_crypto.cache.LocalCacheKeyring]) from the
     * signing private key. `v1` derived it from the unlockKey, which a passkey session does not have.
     */
    const val INFO_LOCAL_CACHE_WRAP = "uangku-local-cache-wrap-v2"

    /** Key that seals the unlockKey for unlocking with the PIN (§11.1). Changing it orphans every sealed blob. */
    const val INFO_PIN_UNLOCK = "uangku-pin-unlock-v1"

    /** The WebAuthn PRF input, the same for every user (§11.2). Changing it orphans every passkey. */
    const val PASSKEY_PRF_INPUT = "uangku-passkey-prf-v1"

    /** Key that wraps the RSA private key for a passkey (§11.2). */
    const val INFO_PASSKEY_WRAP = "uangku-passkey-wrap-v1"

    /** Key that wraps the signing private key for a passkey (§11.2). */
    const val INFO_PASSKEY_SIGN_WRAP = "uangku-passkey-sign-wrap-v1"
}
