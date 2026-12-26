package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.security.SecureRandom

/** TC-CRY-13 */
@Verifies("SEC-018", "FR-030")
class EciesTest {
    private val ecies = Ecies(AesGcm(), HkdfSha256(), SecureRandom())
    private val recipient = SoftwareP256Key.generate()
    private val salt = ByteArray(16) { 3 }
    private val aad = "KSW1".toByteArray()
    private val message = SecretBytes.random(32, SecureRandom())

    private fun seal() = ecies.seal(recipient.publicKey, message, salt, aad)

    private fun open(
        envelope: Ecies.Envelope,
        key: SoftwareP256Key = recipient,
        withSalt: ByteArray = salt,
        withAad: ByteArray = aad,
    ) = ecies.open(envelope, key.publicKey, key, withSalt, withAad)

    @Test
    fun `round trip`() {
        val opened = open(seal())!!
        opened.withBytes { got -> message.withBytes { assertArrayEquals(it, got) } }
    }

    @Test
    fun `wrong key, salt or AAD fails`() {
        val envelope = seal()
        assertNull(open(envelope, key = SoftwareP256Key.generate()))
        assertNull(open(envelope, withSalt = ByteArray(16)))
        assertNull(open(envelope, withAad = "KSR1".toByteArray()))
    }

    @Test
    fun `bad ephemeral keys fail`() {
        val envelope = seal()
        val offCurve = envelope.ephemeralPub.copyOf().also { it[64] = (it[64] + 1).toByte() }
        val bad = listOf(offCurve, byteArrayOf(0), ByteArray(65), SoftwareP256Key.generate().publicKey)
        for (key in bad) assertNull(open(Ecies.Envelope(key, envelope.box)))
    }

    @Test
    fun `invalid recipient keys are rejected before use`() {
        val offCurve = recipient.publicKey.copyOf().also { it[64] = (it[64] + 1).toByte() }
        val tooBig = byteArrayOf(4) + ByteArray(64) { -1 }
        for (key in listOf(offCurve, tooBig, byteArrayOf(0), ByteArray(65))) {
            assertThrows(CryptoError.InvalidKeyMaterial::class.java) { ecies.seal(key, message, salt, aad) }
        }
    }

    @Test
    fun `rng failure aborts`() {
        val failing = Ecies(AesGcm(), HkdfSha256(), FailingRandom())
        assertThrows(CryptoError.RngFailure::class.java) { failing.seal(recipient.publicKey, message, salt, aad) }
    }

    /** RFC 5903 section 8.1. */
    @Test
    fun `ECDH known answer`() {
        val key = SoftwareP256Key.fromScalar(
            hex("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433"),
            ByteArray(65),
        )
        val peer = hex(
            "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63" +
                "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
        )
        key.agree(peer).withBytes {
            assertArrayEquals(hex("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de"), it)
        }
    }
}
