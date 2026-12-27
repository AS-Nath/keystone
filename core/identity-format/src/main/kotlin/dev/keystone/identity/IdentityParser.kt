package dev.keystone.identity

import dev.keystone.crypto.SealedBox
import java.nio.ByteBuffer
import java.util.UUID

/**
 * One-shot parser for untrusted input. No recursion, and no allocation sized by a field
 * that has not been checked against the bytes actually present.
 */
internal class IdentityParser(private val bytes: ByteArray) {
    private class Failure(val reason: MalformedReason) : Exception()

    private var info: FileInfo? = null
    private var ownerKey: ByteArray? = null
    private var wrappedShare: WrappedShare? = null
    private val records = ArrayList<EncryptedRecord>()

    fun parse(): ParseResult =
        try {
            parseFile()
        } catch (failure: Failure) {
            ParseResult.Malformed(failure.reason)
        }

    private fun parseFile(): ParseResult {
        ensure(bytes.size <= IdentityFormat.MAX_FILE_BYTES, MalformedReason.TOO_LARGE)
        ensure(bytes.size >= IdentityFormat.MIN_FILE_BYTES, MalformedReason.TOO_SHORT)
        val magic = IdentityFormat.MAGIC
        ensure(bytes.copyOf(magic.size).contentEquals(magic), MalformedReason.BAD_MAGIC)
        val major = bytes[8]
        val minor = bytes[9]
        if (major.toInt() != IdentityFormat.VERSION_MAJOR) {
            return ParseResult.UnsupportedVersion(major.toInt() and 0xFF, minor.toInt() and 0xFF)
        }
        ensure(bytes[10] == 0.toByte() && bytes[11] == 0.toByte(), MalformedReason.BAD_FLAGS)

        var position = IdentityFormat.PREAMBLE_BYTES
        var nonCritical = 0
        while (true) {
            ensure(bytes.size - position >= IdentityFormat.SECTION_HEADER_BYTES, MalformedReason.TRUNCATED_SECTION)
            val header = ByteBuffer.wrap(bytes, position, IdentityFormat.SECTION_HEADER_BYTES)
            val type = header.getShort().toInt() and 0xFFFF
            // Read as unsigned into a Long so that lengths near 2^32 cannot wrap.
            val declared = header.getInt().toLong() and 0xFFFF_FFFFL
            val start = position + IdentityFormat.SECTION_HEADER_BYTES
            ensure(declared <= (bytes.size - start).toLong(), MalformedReason.TRUNCATED_SECTION)
            val length = declared.toInt()
            val end = start + length

            when {
                type in NON_CRITICAL -> ensure(
                    ++nonCritical <= IdentityFormat.MAX_NONCRITICAL,
                    MalformedReason.TOO_MANY_NONCRITICAL,
                )
                type == SectionType.SIGNATURE.code -> return finish(minor, position, start, length)
                else -> section(type, start, length)
            }
            position = end
        }
    }

    private fun section(type: Int, start: Int, length: Int) {
        val kind = SectionType.entries.firstOrNull { it.code == type }
            ?: throw Failure(MalformedReason.UNKNOWN_CRITICAL_SECTION)
        val expected = when {
            info == null -> SectionType.FILE_INFO
            ownerKey == null -> SectionType.OWNER_KEY
            wrappedShare == null -> SectionType.WRAPPED_SHARE
            else -> SectionType.RECORD
        }
        ensure(kind == expected, MalformedReason.BAD_SECTION_ORDER)
        val data = ByteBuffer.wrap(bytes, start, length)
        when (expected) {
            SectionType.FILE_INFO -> info = fileInfo(data, length)
            SectionType.OWNER_KEY -> {
                ensure(length == IdentityFormat.PUBLIC_KEY_BYTES, MalformedReason.BAD_SECTION_LENGTH)
                ownerKey = data.take(length)
            }
            SectionType.WRAPPED_SHARE -> {
                ensure(length == IdentityFormat.WRAPPED_SHARE_BYTES, MalformedReason.BAD_SECTION_LENGTH)
                val ephemeral = data.take(IdentityFormat.PUBLIC_KEY_BYTES)
                val nonce = data.take(IdentityFormat.NONCE_BYTES)
                wrappedShare = WrappedShare(ephemeral, SealedBox(nonce, data.take(IdentityFormat.WRAPPED_BOX_BYTES)))
            }
            else -> record(data, length)
        }
    }

    private fun fileInfo(data: ByteBuffer, length: Int): FileInfo {
        ensure(length == IdentityFormat.FILE_INFO_BYTES, MalformedReason.BAD_SECTION_LENGTH)
        val fileId = data.take(IdentityFormat.ID_BYTES)
        val createdAt = data.getLong()
        val owner = data.uuid()
        val delegate = data.uuid()
        val delegation = data.uuid()
        val count = data.getInt().toLong() and 0xFFFF_FFFFL
        ensure(count <= IdentityFormat.MAX_RECORDS, MalformedReason.TOO_MANY_RECORDS)
        val suite = data.get()
        ensure(suite == IdentityFormat.SUITE_1, MalformedReason.UNSUPPORTED_SUITE)
        ensure(data.take(3).all { it == 0.toByte() }, MalformedReason.BAD_RESERVED_BYTES)
        return FileInfo(fileId, createdAt, owner, delegate, delegation, count.toInt(), suite)
    }

    private fun record(data: ByteBuffer, length: Int) {
        val minimum = IdentityFormat.RECORD_FIXED_BYTES + IdentityFormat.TAG_BYTES
        ensure(length in minimum..IdentityFormat.MAX_RECORD_SECTION, MalformedReason.BAD_SECTION_LENGTH)
        ensure(records.size < IdentityFormat.MAX_RECORDS, MalformedReason.TOO_MANY_RECORDS)
        val recordId = data.take(IdentityFormat.ID_BYTES)
        val nonce = data.take(IdentityFormat.NONCE_BYTES)
        val ciphertextLength = data.getInt()
        ensure(ciphertextLength == length - IdentityFormat.RECORD_FIXED_BYTES, MalformedReason.BAD_SECTION_LENGTH)
        records.add(EncryptedRecord(recordId, SealedBox(nonce, data.take(ciphertextLength))))
    }

    private fun finish(minor: Byte, sectionStart: Int, start: Int, length: Int): ParseResult {
        val file = info
        val key = ownerKey
        val share = wrappedShare
        if (file == null || key == null || share == null) throw Failure(MalformedReason.BAD_SECTION_ORDER)
        ensure(length == IdentityFormat.SIGNATURE_BYTES, MalformedReason.BAD_SECTION_LENGTH)
        ensure(start + length == bytes.size, MalformedReason.TRAILING_BYTES)
        ensure(records.size == file.recordCount, MalformedReason.RECORD_COUNT_MISMATCH)
        val ids = records.mapTo(HashSet()) { ByteBuffer.wrap(it.recordId) }
        ensure(ids.size == records.size, MalformedReason.DUPLICATE_RECORD_ID)
        ensure(records.any { it.isMeta }, MalformedReason.MISSING_META_RECORD)
        return ParseResult.Ok(
            ParsedIdentityFile(
                versionMajor = IdentityFormat.VERSION_MAJOR.toByte(),
                versionMinor = minor,
                info = file,
                ownerKey = key,
                wrappedShare = share,
                records = records.toList(),
                signature = bytes.copyOfRange(start, start + length),
                signedBytes = bytes.copyOfRange(0, sectionStart),
            ),
        )
    }

    private fun ensure(condition: Boolean, reason: MalformedReason) {
        if (!condition) throw Failure(reason)
    }

    private fun ByteBuffer.take(count: Int): ByteArray = ByteArray(count).also { get(it) }

    private fun ByteBuffer.uuid(): UUID = UUID(getLong(), getLong())

    private companion object {
        val NON_CRITICAL = 0x8000..0xFFFE
    }
}
