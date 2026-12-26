package dev.keystone.crypto

/** Where a record lives. [ownerId] is the vault ID (LOCAL) or the file ID (FILE). */
public class RecordScope(
    public val kind: Kind,
    public val ownerId: ByteArray,
    public val versionMajor: Byte = 1,
    public val versionMinor: Byte = 0,
) {
    public enum class Kind(internal val aadTag: String) {
        LOCAL(Ctx.AAD_VAULT),
        FILE(Ctx.AAD_FILE),
    }

    init {
        require(ownerId.size == ID_BYTES) { "ownerId must be $ID_BYTES bytes" }
    }

    internal fun aad(recordId: ByteArray): ByteArray =
        kind.aadTag.toByteArray() + ownerId + recordId + byteArrayOf(versionMajor, versionMinor)

    internal companion object {
        const val ID_BYTES = 16
    }
}

public sealed interface RecordOpenResult {
    public class Ok(public val payload: SecretBytes) : RecordOpenResult

    public data object AuthFailed : RecordOpenResult

    public data object BadPadding : RecordOpenResult
}

/** Pads and encrypts each credential record under its own derived key. */
public class RecordCipher(private val aead: Aead, private val hkdf: Hkdf) {
    public fun seal(rootKey: SecretBytes, scope: RecordScope, recordId: ByteArray, payload: ByteArray): SealedBox {
        val padded = Padding.pad(payload)
        try {
            return recordKey(rootKey, recordId).use { aead.seal(it, padded, scope.aad(recordId)) }
        } finally {
            padded.fill(0)
        }
    }

    public fun open(rootKey: SecretBytes, scope: RecordScope, recordId: ByteArray, box: SealedBox): RecordOpenResult {
        val padded = recordKey(rootKey, recordId).use { aead.open(it, box, scope.aad(recordId)) }
            ?: return RecordOpenResult.AuthFailed
        try {
            val payload = Padding.unpad(padded) ?: return RecordOpenResult.BadPadding
            return RecordOpenResult.Ok(SecretBytes.of(payload))
        } finally {
            padded.fill(0)
        }
    }

    private fun recordKey(rootKey: SecretBytes, recordId: ByteArray): SecretBytes {
        require(recordId.size == RecordScope.ID_BYTES) { "recordId must be ${RecordScope.ID_BYTES} bytes" }
        return hkdf.derive(rootKey, ByteArray(0), Ctx.RECORD + recordId)
    }
}
