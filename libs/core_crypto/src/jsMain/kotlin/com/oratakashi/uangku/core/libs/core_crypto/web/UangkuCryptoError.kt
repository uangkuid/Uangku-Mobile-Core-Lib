@file:OptIn(ExperimentalJsExport::class)

package com.oratakashi.uangku.core.libs.core_crypto.web

import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException

/**
 * The only error type the web facade rejects with. It is a JS `Error` (Kotlin/JS `Throwable`
 * extends `Error`), so `instanceof Error`, `.message` and `.stack` work as usual; branch on [code].
 *
 * Codes: `INTEGRITY_CHECK_FAILURE` (wrong password/Secret Key, or tampered data — GCM cannot tell
 * them apart), `UNSUPPORTED_VERSION`, `INVALID_CIPHERTEXT_FORMAT`, `INVALID_SECRET_KEY_FORMAT`,
 * `ENCRYPTION_FAILURE`, `DECRYPTION_FAILURE`, `KEY_GENERATION_FAILURE`, `KEY_DERIVATION_FAILURE`,
 * `NOT_AVAILABLE`, `KEY_MISMATCH` (the server's `public_key` is not the account's own — do not
 * seal to it), `WEAK_KDF_PARAMETERS` (iteration count below the minimum), `UNTRUSTED_KEY`,
 * `SIGNATURE_INVALID` (envelope forged, moved, rolled back, or signed by someone else — nothing
 * was decrypted), `INVALID_ENVELOPE_CONTEXT`, `SESSION_DESTROYED`, `INVALID_ARGUMENT`, `UNKNOWN`.
 *
 * The message never contains a password, key or plaintext: [CryptoException] messages are
 * non-sensitive by design, and anything else is replaced by a fixed text. No `cause` is attached,
 * because platform causes are not under that guarantee.
 */
@JsExport
class UangkuCryptoError internal constructor(
    val code: String,
    message: String,
) : Throwable(message) {

    /** Error codes produced by the facade itself (the rest mirror [CryptoException]). */
    internal companion object {
        const val SESSION_DESTROYED = "SESSION_DESTROYED"
        const val INVALID_ARGUMENT = "INVALID_ARGUMENT"
        const val UNKNOWN = "UNKNOWN"
    }
}

/** Maps any failure onto [UangkuCryptoError] without leaking non-vetted messages. */
internal fun Throwable.toUangkuCryptoError(): UangkuCryptoError = when (this) {
    is UangkuCryptoError -> this
    is CryptoException -> UangkuCryptoError(codeOf(this), message ?: codeOf(this))
    is IllegalArgumentException ->
        UangkuCryptoError(UangkuCryptoError.INVALID_ARGUMENT, "Malformed input (e.g. invalid base64)")
    else -> UangkuCryptoError(UangkuCryptoError.UNKNOWN, "Unexpected cryptographic failure")
}

private fun codeOf(e: CryptoException): String = when (e) {
    is CryptoException.EncryptionFailure -> "ENCRYPTION_FAILURE"
    is CryptoException.DecryptionFailure -> "DECRYPTION_FAILURE"
    is CryptoException.KeyGenerationFailure -> "KEY_GENERATION_FAILURE"
    is CryptoException.KeyDerivationFailure -> "KEY_DERIVATION_FAILURE"
    is CryptoException.IntegrityCheckFailure -> "INTEGRITY_CHECK_FAILURE"
    is CryptoException.InvalidSecretKeyFormat -> "INVALID_SECRET_KEY_FORMAT"
    is CryptoException.InvalidCiphertextFormat -> "INVALID_CIPHERTEXT_FORMAT"
    is CryptoException.UnsupportedVersion -> "UNSUPPORTED_VERSION"
    is CryptoException.NotAvailable -> "NOT_AVAILABLE"
    is CryptoException.KeyMismatch -> "KEY_MISMATCH"
    is CryptoException.WeakKdfParameters -> "WEAK_KDF_PARAMETERS"
    is CryptoException.UntrustedKey -> "UNTRUSTED_KEY"
    is CryptoException.SignatureInvalid -> "SIGNATURE_INVALID"
    is CryptoException.InvalidEnvelopeContext -> "INVALID_ENVELOPE_CONTEXT"
}
