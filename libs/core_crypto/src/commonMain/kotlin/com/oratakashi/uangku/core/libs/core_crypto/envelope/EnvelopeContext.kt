package com.oratakashi.uangku.core.libs.core_crypto.envelope

import com.oratakashi.uangku.core.libs.core_crypto.exception.CryptoException

/**
 * Where an envelope v3 belongs: bound into both the AES-GCM AAD and the signature, so a
 * ciphertext moved to another record, field, owner or revision no longer opens.
 *
 * Canonical form (`docs/encryption.md` §4.3, PHP `EncryptionHelper::envelopeAad()`):
 * `uangku-env-v3|<table>|<recordId>|<field>|<scope>|<revision>`.
 *
 * Every part is validated on construction, which is what keeps the string unambiguous (no part
 * can contain `|`). Build it from what the reader knows (the row it asked for), never from the
 * envelope or the server's word about where it came from.
 *
 * @property table table name, `^[a-z][a-z0-9_]*$`.
 * @property recordId canonical lowercase UUID of the row (client-generated at create).
 * @property field column name, `^[a-z][a-z0-9_]*$`.
 * @property scope canonical lowercase UUID of the owning wallet / family (see the contract table).
 * @property revision ≥ 1; rises by one on every update of the row.
 *
 * @since 3 December 2026
 */
class EnvelopeContext(
    val table: String,
    val recordId: String,
    val field: String,
    val scope: String,
    val revision: Long,
) {
    init {
        if (!NAME.matches(table)) throw CryptoException.InvalidEnvelopeContext("table")
        if (!UUID.matches(recordId)) throw CryptoException.InvalidEnvelopeContext("recordId")
        if (!NAME.matches(field)) throw CryptoException.InvalidEnvelopeContext("field")
        if (!UUID.matches(scope)) throw CryptoException.InvalidEnvelopeContext("scope")
        if (revision < 1) throw CryptoException.InvalidEnvelopeContext("revision")
    }

    /** The canonical string; its UTF-8 bytes are the AAD. */
    val canonical: String =
        listOf(PREFIX, table, recordId, field, scope, revision.toString()).joinToString("|")

    /** UTF-8 of [canonical]. */
    fun aad(): ByteArray = canonical.encodeToByteArray()

    override fun equals(other: Any?): Boolean = other is EnvelopeContext && other.canonical == canonical

    override fun hashCode(): Int = canonical.hashCode()

    override fun toString(): String = "EnvelopeContext($canonical)"

    companion object {
        const val PREFIX = "uangku-env-v3"
        private val NAME = Regex("^[a-z][a-z0-9_]*$")
        private val UUID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    }
}
