package dev.keystone.identity

import dev.keystone.crypto.SealedBox
import java.util.UUID

public class FileInfo(
    public val fileId: ByteArray,
    /** Unix seconds. Informational only; never used for expiry. */
    public val createdAt: Long,
    public val ownerId: UUID,
    public val delegateId: UUID,
    public val delegationId: UUID,
    public val recordCount: Int,
    public val suiteId: Byte,
)

public class WrappedShare(public val ephemeralPub: ByteArray, public val box: SealedBox)

public class EncryptedRecord(public val recordId: ByteArray, public val box: SealedBox) {
    /** The meta record has an all-zero ID and is not a credential. */
    public val isMeta: Boolean get() = recordId.all { it == 0.toByte() }
}

/** Everything needed to build a file. The record count is derived from [records]. */
public class UnsignedIdentityFile(
    public val fileId: ByteArray,
    public val createdAt: Long,
    public val ownerId: UUID,
    public val delegateId: UUID,
    public val delegationId: UUID,
    public val ownerKey: ByteArray,
    public val wrappedShare: WrappedShare,
    public val records: List<EncryptedRecord>,
)

/** A structurally valid file. Nothing in it is trusted until the signature is verified. */
public class ParsedIdentityFile(
    public val versionMajor: Byte,
    /** Part of each record's AAD, so readers must pass it on to the record cipher. */
    public val versionMinor: Byte,
    public val info: FileInfo,
    public val ownerKey: ByteArray,
    public val wrappedShare: WrappedShare,
    public val records: List<EncryptedRecord>,
    public val signature: ByteArray,
    /** Every byte before the SIGNATURE section header. */
    public val signedBytes: ByteArray,
)

public enum class MalformedReason {
    TOO_SHORT,
    TOO_LARGE,
    BAD_MAGIC,
    BAD_FLAGS,
    TRUNCATED_SECTION,
    BAD_SECTION_ORDER,
    BAD_SECTION_LENGTH,
    UNKNOWN_CRITICAL_SECTION,
    TRAILING_BYTES,
    RECORD_COUNT_MISMATCH,
    DUPLICATE_RECORD_ID,
    MISSING_META_RECORD,
    BAD_RESERVED_BYTES,
    TOO_MANY_RECORDS,
    TOO_MANY_NONCRITICAL,
    UNSUPPORTED_SUITE,
}

public sealed interface ParseResult {
    public class Ok(public val file: ParsedIdentityFile) : ParseResult

    public data class Malformed(public val reason: MalformedReason) : ParseResult

    public data class UnsupportedVersion(public val major: Int, public val minor: Int) : ParseResult
}
