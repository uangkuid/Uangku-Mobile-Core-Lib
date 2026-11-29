package com.oratakashi.uangku.core.libs.core_crypto.text

/** `String.prototype.normalize("NFC")` — ES2015, available in every supported browser and Node. */
internal actual fun String.normalizeNfc(): String = asDynamic().normalize("NFC") as String
