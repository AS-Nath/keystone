package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** TC-CRY-14 */
@Verifies("SEC-019")
class SignatureTest {
    private val verifier = EcdsaP256Verifier()
    private val key = SoftwareP256Key.generate()
    private val message = "message".toByteArray()
    private val order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")

    /** RFC 6979 appendix A.2.5, message "sample", SHA-256. */
    @Test
    fun `verification known answer`() {
        val publicKey = hex(
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6" +
                "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        )
        val signature = hex(
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716" +
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        )
        assertTrue(verifier.verify(publicKey, "sample".toByteArray(), signature))
    }

    @Test
    fun `only the exact signature verifies`() {
        val signature = key.sign(message)
        assertTrue(verifier.verify(key.publicKey, message, signature))
        assertFalse(verifier.verify(SoftwareP256Key.generate().publicKey, message, signature))
        assertFalse(verifier.verify(key.publicKey, "other".toByteArray(), signature))
        assertFalse(verifier.verify(key.publicKey, message, signature.copyOf(63)))
        assertFalse(verifier.verify(key.publicKey, message, signature + 0))
        assertFalse(verifier.verify(ByteArray(65), message, signature))
    }

    @Test
    fun `out of range r and s are rejected`() {
        val signature = key.sign(message)
        for (offset in listOf(0, 32)) {
            for (value in listOf(ByteArray(32), order, ByteArray(32) { -1 })) {
                val bad = signature.copyOf().also { value.copyInto(it, offset) }
                assertFalse(verifier.verify(key.publicKey, message, bad))
            }
        }
    }

    @Test
    fun `DER conversion is strict`() {
        val signature = key.sign(message)
        val der = EcdsaEncoding.p1363ToDer(signature)
        assertArrayEquals(signature, EcdsaEncoding.derToP1363(der))
        val trailing = der + 0
        val zero = hex("3006020100020100")
        for (bad in listOf(trailing, zero, byteArrayOf(1, 2, 3))) {
            assertThrows(CryptoError.InvalidParameters::class.java) { EcdsaEncoding.derToP1363(bad) }
        }
    }
}
