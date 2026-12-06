package com.oratakashi.uangku.core.libs.core_crypto.storage

/**
 * Centralized constants for secure storage keys.
 * Eliminates magic strings and ensures consistency across the application.
 * These identifiers are shared between common and platform-specific implementations.
 *
 * @since 15 May 2026
 */
object SecureStorageKey {
    const val ACCESS_TOKEN = "ACCESS_TOKEN"
    const val REFRESH_TOKEN = "REFRESH_TOKEN"
    const val USER_ID = "USER_ID"

    /** Prefix of the per-user key pins kept by `identity.KeyPinStore`; the user id follows. */
    const val KEY_PIN_PREFIX = "KEY_PIN."

    /** Prefix of the signing keys `identity.KeyPinStore` retained per user; the user id follows. */
    const val SIGN_KEY_ARCHIVE_PREFIX = "SIGN_KEYS."
}

