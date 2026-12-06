package com.oratakashi.uangku.core.libs.core_crypto.asymmetric

import dev.whyoleg.cryptography.CryptographyProvider

internal actual fun ecdsaProvider(): CryptographyProvider = CryptographyProvider.Default
