package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

@Verifies("SEC-002", "SEC-016")
class PasswordKdfTest {
    private val kdf = Argon2idKdf()
    private val salt = ByteArray(16) { 7 }
    private val floor = Argon2idParams(32 * 1024, 2, 1)

    /** TC-CRY-02: RFC 9106 section 5.3. */
    @Test
    fun `RFC 9106 Argon2id vector`() {
        val out = argon2id(
            password = ByteArray(32) { 1 },
            salt = ByteArray(16) { 2 },
            memoryKiB = 32,
            iterations = 3,
            parallelism = 4,
            outLen = 32,
            secret = ByteArray(8) { 3 },
            associated = ByteArray(12) { 4 },
        )
        assertArrayEquals(hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"), out)
    }

    @Test
    fun `same inputs give the same key and the password matters`() {
        val a = kdf.derive("correct".toCharArray(), salt, floor)
        val b = kdf.derive("correct".toCharArray(), salt, floor)
        val c = kdf.derive("Correct".toCharArray(), salt, floor)
        assertTrue(a.constantTimeEquals(b))
        assertFalse(a.constantTimeEquals(c))
    }

    /** TC-CRY-07 */
    @Test
    fun `parameters outside the limits are rejected`() {
        val bad = listOf(
            Triple(32 * 1024 - 1, 2, 1),
            Triple(32 * 1024, 1, 1),
            Triple(32 * 1024, 2, 0),
            Triple(Int.MAX_VALUE, 2, 1),
            Triple(32 * 1024, Int.MAX_VALUE, 1),
        )
        for ((memory, iterations, parallelism) in bad) {
            assertThrows(IllegalArgumentException::class.java) { Argon2idParams(memory, iterations, parallelism) }
        }
    }

    @Test
    @Verifies("NFR-001")
    fun `calibration raises iterations to the target`() {
        val result = calibrateIterations(500, Argon2idParams.DEFAULT) { it.iterations * 50L }
        assertEquals(10, result.iterations)
    }

    @Test
    @Verifies("NFR-001")
    fun `calibration never exceeds the time limit`() {
        val result = calibrateIterations(500, floor) { if (it.iterations > 2) 2_000 else 400 }
        assertEquals(2, result.iterations)
    }

    @Test
    fun `slow devices drop to the iteration floor`() {
        val result = calibrateIterations(500, Argon2idParams.DEFAULT) { 3_000 }
        assertEquals(Argon2idParams.MIN_ITERATIONS, result.iterations)
    }
}
