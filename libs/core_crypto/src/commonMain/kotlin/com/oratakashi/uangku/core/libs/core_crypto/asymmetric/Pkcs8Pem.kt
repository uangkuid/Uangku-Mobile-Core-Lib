package com.oratakashi.uangku.core.libs.core_crypto.asymmetric

import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException

/**
 * PKCS#8 private keys between the PEM bytes the library holds (`-----BEGIN PRIVATE KEY-----`) and the
 * DER the backend contract seals where a format is fixed (the Family Secret Key wrap, `docs/encryption.md`
 * §9.2). Pure text: the base64 body of the PEM is the DER, so no provider sees the key twice.
 */
internal object Pkcs8Pem {
    private const val BEGIN = "-----BEGIN PRIVATE KEY-----"
    private const val END = "-----END PRIVATE KEY-----"
    private const val LINE = 64

    /** @throws CryptoException.DecryptionFailure if [pem] is not a PKCS#8 PEM private key. */
    fun toDer(pem: ByteArray): ByteArray {
        val text = pem.decodeToString().trim()
        if (!text.startsWith(BEGIN) || !text.endsWith(END)) {
            throw CryptoException.DecryptionFailure(IllegalArgumentException("Not a PKCS#8 PEM private key"))
        }
        val body = text.substring(BEGIN.length, text.length - END.length).filterNot { it.isWhitespace() }
        return try {
            EncodingUtils.decodeBase64(body)
        } catch (e: Throwable) {
            throw CryptoException.DecryptionFailure(e)
        }
    }

    fun fromDer(der: ByteArray): ByteArray {
        val body = EncodingUtils.encodeBase64(der)
        return buildString(body.length + body.length / LINE + BEGIN.length + END.length + 4) {
            append(BEGIN).append('\n')
            body.chunked(LINE).forEach { append(it).append('\n') }
            append(END).append('\n')
        }.encodeToByteArray()
    }
}
