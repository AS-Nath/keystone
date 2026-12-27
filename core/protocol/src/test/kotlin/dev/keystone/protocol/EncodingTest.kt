package dev.keystone.protocol

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom

class EncodingTest {
    @Test
    fun `base64url round trip`() {
        for (size in 0..70) {
            val bytes = ByteArray(size) { (it * 37).toByte() }
            assertArrayEquals(bytes, Base64Url.decode(Base64Url.encode(bytes)))
        }
    }

    @Test
    fun `base64url is strict`() {
        // padding, standard alphabet, impossible length, non-zero trailing bits, whitespace
        for (bad in listOf("AA==", "+/8", "A", "AB", "AA A")) assertNull(Base64Url.decode(bad), bad)
    }

    @Test
    fun `pairing codes`() {
        val rng = SecureRandom()
        repeat(1000) { assertTrue(PairingCode.isValid(PairingCode.generate(rng))) }
        assertEquals("7K3QX901", PairingCode.normalize("7k3q-x9oi"))
        for (bad in listOf("", "7K3QX9M", "7K3QX9MDD", "7K3QX9MU")) assertNull(PairingCode.normalize(bad))
    }
}
