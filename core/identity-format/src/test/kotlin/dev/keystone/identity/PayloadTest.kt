package dev.keystone.identity

import dev.keystone.crypto.SecretBytes
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer

@Verifies("SEC-013")
class PayloadTest {
    private val target = TargetPayload(TargetPayload.WEB_DOMAIN, "example.com")

    private fun secret(text: String) = SecretBytes.of(text.toByteArray())

    private fun framed(json: String, secret: ByteArray = ByteArray(0), declared: Int = secret.size) =
        SecretBytes.of(
            ByteBuffer.allocate(2).putShort(declared.toShort()).array() + secret + json.toByteArray(),
        )

    private val meta = """{"v":1,"type":"meta","display_name":"a","created_by":"b"}"""
    private val credential =
        """{"v":1,"type":"credential","label":"l","username":"u","target":{"kind":"web_domain","value":"a.b"}}"""

    @Test
    fun `password travels outside the JSON`() {
        // Not valid UTF-8, so this would fail if the password were ever decoded as text.
        val password = byteArrayOf(-1, 0, 34, 92, -2)
        val input = CredentialPayload("label", "user", SecretBytes.of(password.copyOf()), target, "note")
        val encoded = PayloadCodec.encode(input)
        encoded.withBytes {
            assertArrayEquals(password, it.copyOfRange(2, 7))
            assertEquals(false, it.decodeToString(7, it.size).contains("password"))
        }
        val decoded = PayloadCodec.decode(encoded) as CredentialPayload
        decoded.password.withBytes { assertArrayEquals(password, it) }
        assertEquals("example.com", decoded.target.value)
        assertEquals("CredentialPayload(***)", decoded.toString())
        decoded.close()
        assertThrows(IllegalStateException::class.java) { decoded.password.withBytes { } }
    }

    @Test
    fun `meta round trip and unknown fields`() {
        val decoded = PayloadCodec.decode(PayloadCodec.encode(MetaPayload("name", "owner"))) as MetaPayload
        assertEquals("name", decoded.displayName)
        assertEquals("owner", decoded.createdBy)
        val extended = meta.dropLast(1) + ""","later":true}"""
        assertEquals("a", (PayloadCodec.decode(framed(extended)) as MetaPayload).displayName)
    }

    @Test
    fun `invalid payloads give null`() {
        val bad = listOf(
            SecretBytes.of(ByteArray(1)),
            SecretBytes.of(meta.toByteArray()),
            framed("not json"),
            framed("[]"),
            framed("""{"type":"other"}"""),
            framed(meta.replace("\"v\":1", "\"v\":2")),
            framed(credential.replace("\"v\":1", "\"v\":2")),
            framed(credential.replace("web_domain", "x")),
            framed(credential.replace("\"label\":\"l\"", "\"label\":\"${"l".repeat(129)}\"")),
            framed(meta, secret = byteArrayOf(1)),
            framed(credential, secret = ByteArray(1025)),
            framed("", secret = byteArrayOf(1), declared = 200),
            SecretBytes.of(byteArrayOf(0, 0, -1, -2)),
        )
        for (payload in bad) assertNull(PayloadCodec.decode(payload))
    }

    @Test
    fun `limits are counted in bytes`() {
        assertThrows(IllegalArgumentException::class.java) {
            CredentialPayload("é".repeat(65), "u", secret("p"), target)
        }
        assertThrows(IllegalArgumentException::class.java) {
            CredentialPayload("l", "u", secret("p".repeat(1025)), target)
        }
    }
}
