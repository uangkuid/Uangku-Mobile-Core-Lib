package com.oratakashi.uangku.core.libs.core_crypto.account

import com.oratakashi.uangku.core.libs.core_crypto.key.SecretBytes
import com.oratakashi.uangku.core.libs.core_crypto.key.UangkuSecretKey

/**
 * Plain data-in/data-out types for the account facade. Every field the server needs is a
 * base64 string here — the app maps these onto its own request DTOs. This is the "no HTTP"
 * boundary of the library.
 *
 * Every account holds two keypairs: RSA-4096 (`public_key` / `wrapped_private_key`, receives
 * data) and ECDSA P-256 (`sign_public_key` / `wrapped_sign_private_key`, signs envelopes v3).
 *
 * @since 17 July 2026
 */

/** The `/auth/salt` response: per-user salt + iteration count. */
class SaltChallenge(val saltBase64: String, val iterations: Int)

/**
 * The key fields returned at login. All are required: login checks that each public key really
 * belongs to its unwrapped private key before anything is sealed to it or signed with it.
 */
class EncryptedVault(
    val wrappedPrivateKeyBase64: String,
    val publicKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val signPublicKeyBase64: String,
)

/** Output of registration — maps onto `POST /auth/register`. [secretKey] is shown to the user once. */
class RegistrationMaterial(
    val secretKey: UangkuSecretKey,
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val publicKeyBase64: String,
    val wrappedPrivateKeyBase64: String,
    val signPublicKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val session: UnlockedSession,
)

/** Step 1 of login: the authKey to send, carrying the unlockKey for step 2. */
class LoginPreparation(val authKey: String, internal val unlockKey: SecretBytes)

/** Output of an authenticated credential change — both keypairs (and thus data) preserved. */
class CredentialChangeMaterial(
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val wrappedPrivateKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val session: UnlockedSession,
)

/** Output of a password reset — fresh keypairs, so data under the old ones is unrecoverable. */
class CredentialResetMaterial(
    val saltBase64: String,
    val iterations: Int,
    val authKey: String,
    val publicKeyBase64: String,
    val wrappedPrivateKeyBase64: String,
    val signPublicKeyBase64: String,
    val wrappedSignPrivateKeyBase64: String,
    val session: UnlockedSession,
)
