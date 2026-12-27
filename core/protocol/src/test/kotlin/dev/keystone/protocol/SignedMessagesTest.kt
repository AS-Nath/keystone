package dev.keystone.protocol

import dev.keystone.crypto.EcdsaP256Verifier
import dev.keystone.crypto.SoftwareP256Key
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.util.UUID

/** Links a test to requirement IDs (test plan, traceability). */
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
annotation class Verifies(vararg val ids: String)

@Verifies("SEC-009", "SEC-018")
class SignedMessagesTest {
    private val vectors = ProtocolJson
        .parseToJsonElement(File(System.getProperty("keystone.vectors"), "signing-strings.json").readText())
        .jsonObject

    private fun text(name: String) = vectors.getValue(name).jsonPrimitive.content

    private fun hex(name: String) = text(name).chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private val challenge = hex("challenge")
    private val device = UUID.fromString(text("deviceId"))
    private val delegation = UUID.fromString(text("delegationId"))
    private val body = text("body").toByteArray()

    private fun operation(method: String = text("method"), path: String = text("path"), content: ByteArray = body) =
        SignedMessages.operation(challenge, device, method, path, content)

    @Test
    fun `matches the reference vectors`() {
        assertArrayEquals(hex("signIn"), SignedMessages.auth(challenge, device))
        assertArrayEquals(hex("unlock"), SignedMessages.unlock(challenge, delegation, device))
        assertArrayEquals(hex("operation"), operation())
        assertArrayEquals(hex("releaseAad"), SignedMessages.releaseAad(delegation, device))
        assertEquals(
            text("fingerprint"),
            Fingerprint.of(ByteArray(65) { it.toByte() }, ByteArray(65) { (it + 65).toByte() }),
        )
    }

    @Test
    fun `a signature covers exactly one request`() {
        val key = SoftwareP256Key.generate()
        val signature = key.sign(operation())
        val verifier = EcdsaP256Verifier()
        assertTrue(verifier.verify(key.publicKey, operation(), signature))
        val changed = listOf(
            operation(method = "DELETE"),
            operation(path = "/v1/revoke-all"),
            operation(content = ByteArray(0)),
        )
        for (message in changed) assertFalse(verifier.verify(key.publicKey, message, signature))
    }

    @Test
    fun `bad inputs are refused`() {
        val bad: List<() -> Unit> = listOf(
            { SignedMessages.auth(ByteArray(31), device) },
            { operation(method = "post") },
            { operation(path = "/delegations") },
            { operation(path = "/v1/audit?limit=1") },
            { operation(path = "/v1/é") },
            { operation(path = "/v1/" + "a".repeat(0x10000)) },
        )
        for (call in bad) assertThrows(IllegalArgumentException::class.java) { call() }
    }
}
