package com.oratakashi.uangku.core.libs.core_crypto.asymmetric

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import java.security.Security

/**
 * On a device, `KeyFactory.getInstance("EC")` with no provider can land on the Android Keystore
 * provider ("To generate a key pair in Android Keystore, use KeyPairGenerator initialized with
 * KeyGenParameterSpec"), so decoding the signing key fails. Conscrypt (`AndroidOpenSSL`) does
 * plain PKCS#8/SPKI EC keys. On the host JVM (unit tests) Conscrypt is absent: use the default.
 */
internal actual fun ecdsaProvider(): CryptographyProvider =
    Security.getProvider(CONSCRYPT)?.let { CryptographyProvider.JDK(it) } ?: CryptographyProvider.Default

private const val CONSCRYPT = "AndroidOpenSSL"
