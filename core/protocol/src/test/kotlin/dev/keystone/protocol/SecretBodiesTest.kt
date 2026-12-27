package dev.keystone.protocol

import dev.keystone.crypto.SecretBytes
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

@Verifies("SEC-013")
class SecretBodiesTest {
    private fun secret(text: String) = SecretBytes.of(text.toByteArray())

    private fun SecretBytes.text() = withBytes { it.decodeToString() }

    @Test
    fun `any password survives escaping`() {
        val awkward = (0..127).map { it.toChar() }.joinToString("") + "é€😀\"}],\"email\":\"x"
        val body = SecretBodies.login("a\"b@example.test", secret(awkward)).text()
        val read = ProtocolJson.decodeFromString(LoginRequest.serializer(), body)
        assertEquals("a\"b@example.test", read.email)
        assertEquals(awkward, read.password)
    }

    @Test
    fun `password limits are in characters`() {
        SecretBodies.registerAccount("e", secret("😀".repeat(12))).close()
        SecretBodies.registerAccount("e", secret("é".repeat(256))).close()
        for (bad in listOf("😀".repeat(11), "a".repeat(257))) {
            assertThrows(IllegalArgumentException::class.java) { SecretBodies.registerAccount("e", secret(bad)) }
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecretBodies.login("e", SecretBytes.of(byteArrayOf(-1, -2)))
        }
    }

    @Test
    fun `delegation body matches what the Authority reads`() {
        val share = ByteArray(32) { (it * 11).toByte() }
        val body = SecretBodies.createDelegation("f", "d", "e", 300, SecretBytes.of(share.copyOf()), "7K3QX9MD")
        val read = ProtocolJson.decodeFromString(CreateDelegationRequest.serializer(), body.text())
        assertArrayEquals(share, Base64Url.decode(read.authorityShare))
        assertEquals("7K3QX9MD", read.pairingCode)
        assertNull(read.useLimit)
        assertThrows(IllegalArgumentException::class.java) {
            SecretBodies.createDelegation("f", "d", "e", 300, secret("short"), "c")
        }
    }
}
