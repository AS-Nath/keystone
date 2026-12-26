package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class PaddingTest {
    @Test
    fun `round trip for lengths 0 to 600`() {
        for (length in 0..600) {
            val data = ByteArray(length) { (it + 1).toByte() }
            val padded = Padding.pad(data)
            assertEquals(0, padded.size % Padding.BLOCK)
            assertArrayEquals(data, Padding.unpad(padded))
        }
    }

    @Test
    fun `block boundary`() {
        assertEquals(256, Padding.pad(ByteArray(252)).size)
        assertEquals(512, Padding.pad(ByteArray(253)).size)
    }

    @Test
    fun `rejects bad input`() {
        assertNull(Padding.unpad(ByteArray(0)))
        assertNull(Padding.unpad(ByteArray(255)))
        // declared length one past the buffer
        assertNull(Padding.unpad(ByteArray(256).also { it[3] = 253.toByte() }))
        // declared length with the top bit set
        assertNull(Padding.unpad(ByteArray(256).also { it[0] = 0x80.toByte() }))
        // non-zero pad byte
        assertNull(Padding.unpad(Padding.pad(byteArrayOf(1)).also { it[255] = 1 }))
    }
}
