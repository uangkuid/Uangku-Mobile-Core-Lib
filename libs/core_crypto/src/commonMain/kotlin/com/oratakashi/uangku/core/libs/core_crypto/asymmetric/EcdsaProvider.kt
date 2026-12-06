package com.oratakashi.uangku.core.libs.core_crypto.asymmetric

import dev.whyoleg.cryptography.CryptographyProvider

/**
 * The provider [EcdsaSigner] uses by default. [CryptographyProvider.Default] everywhere except
 * Android devices, where the JCA default for `KeyFactory("EC")` can resolve to the Android
 * Keystore provider, which refuses to import PKCS#8/SPKI key material.
 */
internal expect fun ecdsaProvider(): CryptographyProvider
