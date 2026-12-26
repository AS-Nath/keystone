package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom

@Verifies("SEC-013")
class SecretBytesTest {
    @Test
    fun `close zeroes the owned array`() {
        val raw = byteArrayOf(1, 2, 3)
        SecretBytes.of(raw).close()
        assertArrayEquals(ByteArray(3), raw)
    }

    @Test
    fun `standard use block closes the instance`() {
        val raw = byteArrayOf(1, 2, 3)
        SecretBytes.of(raw).use { }
        assertArrayEquals(ByteArray(3), raw)
    }

    @Test
    fun `access after close throws`() {
        val secret = SecretBytes.random(8, SecureRandom())
        secret.close()
        assertThrows(IllegalStateException::class.java) { secret.withBytes { } }
        assertThrows(IllegalStateException::class.java) { secret.copy() }
    }

    @Test
    fun `copy is independent`() {
        val original = SecretBytes.of(byteArrayOf(4, 5))
        val copy = original.copy()
        original.close()
        copy.withBytes { assertArrayEquals(byteArrayOf(4, 5), it) }
    }

    @Test
    fun `toString reveals nothing`() {
        assertTrue(SecretBytes.of(byteArrayOf(65, 66)).toString() == "SecretBytes(***)")
    }

    @Test
    fun `constant time comparison`() {
        assertTrue(secret("0102").constantTimeEquals(secret("0102")))
        assertFalse(secret("0102").constantTimeEquals(secret("0103")))
        assertFalse(secret("0102").constantTimeEquals(secret("010200")))
    }

    @Test
    @Verifies("SEC-003")
    fun `rng failure is not papered over`() {
        assertThrows(CryptoError.RngFailure::class.java) { SecretBytes.random(32, FailingRandom()) }
    }
}
