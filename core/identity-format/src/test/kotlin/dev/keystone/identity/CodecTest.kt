package dev.keystone.identity

import dev.keystone.crypto.EcdsaP256Verifier
import dev.keystone.crypto.SoftwareP256Key
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.util.Random

class CodecTest {
    private val verifier = EcdsaP256Verifier()

    private fun parsed(bytes: ByteArray) = (codec.parse(bytes) as ParseResult.Ok).file

    private fun accepted(bytes: ByteArray): Boolean {
        val result = codec.parse(bytes)
        return result is ParseResult.Ok && result.file.verifySignature(owner.publicKey, verifier)
    }

    private fun assertReason(reason: MalformedReason, bytes: ByteArray) =
        assertEquals(ParseResult.Malformed(reason), codec.parse(bytes))

    /** TC-FMT-01. Counts include the meta record. */
    @Test
    @Verifies("FR-020", "FR-027")
    fun `round trip`() {
        for (count in listOf(1, 2, 11, IdentityFormat.MAX_RECORDS)) {
            val input = unsigned(List(count) { record(it) })
            val file = parsed(codec.build(input, owner))
            assertArrayEquals(input.fileId, file.info.fileId)
            assertEquals(input.createdAt, file.info.createdAt)
            assertEquals(input.ownerId, file.info.ownerId)
            assertEquals(input.delegateId, file.info.delegateId)
            assertEquals(input.delegationId, file.info.delegationId)
            assertEquals(count, file.info.recordCount)
            assertArrayEquals(input.records.last().recordId, file.records.last().recordId)
            assertArrayEquals(
                input.records.last().box.ciphertextAndTag,
                file.records.last().box.ciphertextAndTag,
            )
            assertTrue(file.verifySignature(owner.publicKey, verifier))
        }
        val largest = IdentityFormat.MAX_RECORD_SECTION - 32
        assertEquals(largest, parsed(build(listOf(record(0, largest)))).records[0].box.ciphertextAndTag.size)
    }

    @Test
    @Verifies("SEC-019")
    fun `a file signed with a foreign key is rejected`() {
        val forger = SoftwareP256Key.generate()
        assertFalse(parsed(build()).verifySignature(forger.publicKey, verifier))
        assertFalse(parsed(codec.build(unsigned(), forger)).verifySignature(owner.publicKey, verifier))
    }

    /** TC-FMT-03 */
    @Test
    @Verifies("FR-025")
    fun `truncation at every offset is rejected`() {
        val file = build()
        for (length in 0 until file.size) {
            assertTrue(codec.parse(file.copyOf(length)) is ParseResult.Malformed, "length $length")
        }
    }

    @Test
    @Verifies("FR-025", "SEC-019")
    fun `flipping any byte is rejected`() {
        val file = build()
        for (index in file.indices) {
            val bad = file.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertFalse(accepted(bad), "byte $index")
        }
    }

    @Test
    fun `preamble and size checks`() {
        val file = build()
        fun changed(index: Int, value: Int) = file.copyOf().also { it[index] = value.toByte() }
        assertReason(MalformedReason.TOO_LARGE, ByteArray(IdentityFormat.MAX_FILE_BYTES + 1))
        assertReason(MalformedReason.TOO_SHORT, ByteArray(369))
        assertReason(MalformedReason.BAD_MAGIC, changed(0, 0))
        assertReason(MalformedReason.BAD_FLAGS, changed(11, 1))
        assertEquals(ParseResult.UnsupportedVersion(2, 0), codec.parse(changed(8, 2)))
        assertEquals(1, parsed(changed(9, 1)).versionMinor.toInt())
    }

    @Test
    fun `hostile section lengths`() {
        for (length in listOf(0, -1, Int.MIN_VALUE, Int.MAX_VALUE)) {
            val file = build()
            ByteBuffer.wrap(file, 14, 4).putInt(length)
            assertTrue(codec.parse(file) is ParseResult.Malformed)
        }
    }

    @Test
    fun `section structure`() {
        val parts = split(build())
        // 0 preamble, 1 info, 2 owner key, 3 share, 4 meta, 5 credential, 6 signature
        fun edited(edit: MutableList<ByteArray>.() -> Unit) = parts.toMutableList().apply(edit).join()

        assertReason(MalformedReason.BAD_SECTION_ORDER, edited { add(1, removeAt(2)) })
        assertReason(MalformedReason.BAD_SECTION_ORDER, edited { add(5, parts[2]) })
        assertReason(MalformedReason.RECORD_COUNT_MISMATCH, edited { removeAt(5) })
        assertReason(MalformedReason.DUPLICATE_RECORD_ID, edited { set(5, parts[4]) })
        assertReason(MalformedReason.MISSING_META_RECORD, edited { set(4, parts[5].copyOf().also { it[21] = 9 }) })
        assertReason(MalformedReason.TRAILING_BYTES, edited { add(byteArrayOf(0)) })
        assertReason(MalformedReason.TRUNCATED_SECTION, edited { removeAt(6) })
        assertReason(MalformedReason.UNKNOWN_CRITICAL_SECTION, edited { add(4, section(5, ByteArray(1))) })
        assertReason(MalformedReason.BAD_SECTION_LENGTH, edited { set(2, section(2, ByteArray(64))) })
        assertReason(MalformedReason.BAD_SECTION_LENGTH, edited { set(3, section(3, ByteArray(124))) })
        assertReason(MalformedReason.BAD_SECTION_LENGTH, edited { set(5, section(4, ByteArray(47))) })
        assertReason(MalformedReason.BAD_SECTION_LENGTH, edited { set(6, section(0xFF, ByteArray(63))) })
        assertReason(
            MalformedReason.BAD_SECTION_ORDER,
            listOf(parts[0], section(0x8000, ByteArray(300)), parts[6]).join(),
        )
    }

    @Test
    fun `file info fields`() {
        // FILE_INFO payload starts at offset 18.
        fun changed(offset: Int, value: Int) = build().also { it[18 + offset] = value.toByte() }
        assertReason(MalformedReason.TOO_MANY_RECORDS, changed(72, 0x7F))
        assertReason(MalformedReason.UNSUPPORTED_SUITE, changed(76, 2))
        assertReason(MalformedReason.BAD_RESERVED_BYTES, changed(79, 1))
    }

    /** TC-FMT version case: minor additions are skipped but stay under the signature. */
    @Test
    @Verifies("FR-026", "NFR-033")
    fun `non-critical sections are skipped and bounded`() {
        val parts = split(build())
        val extra = section(0x8000, byteArrayOf(1))
        fun withExtras(count: Int) =
            parts.toMutableList().apply { repeat(count) { add(4, extra) } }.join()

        assertEquals(2, parsed(withExtras(16)).records.size)
        assertFalse(accepted(withExtras(1)))
        assertReason(MalformedReason.TOO_MANY_NONCRITICAL, withExtras(17))

        val body = parts.toMutableList().apply { add(4, extra); removeAt(size - 1) }.join()
        val signature = owner.sign("keystone/v1/file".toByteArray() + body)
        assertTrue(accepted(body + section(0xFF, signature)))
    }

    @Test
    fun `builder refuses invalid input`() {
        val bad = listOf(
            listOf(record(1)),
            listOf(record(0), record(0)),
            listOf(record(0), record(1), record(1)),
            List(IdentityFormat.MAX_RECORDS + 1) { record(it) },
            listOf(record(0, 15)),
            listOf(record(0, IdentityFormat.MAX_RECORD_SECTION)),
            List(600) { record(it, 16_000) },
        )
        for (records in bad) assertThrows(IllegalArgumentException::class.java) { build(records) }
    }

    /** A cheap stand-in until the nightly Jazzer run exists. */
    @Test
    fun `random damage never throws`() {
        val random = Random(1)
        val file = build()
        repeat(20_000) {
            val bad = file.copyOf()
            repeat(1 + random.nextInt(4)) { bad[random.nextInt(bad.size)] = random.nextInt().toByte() }
            codec.parse(bad)
        }
    }
}
