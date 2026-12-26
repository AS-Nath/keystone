package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.security.SecureRandom

@Verifies("SEC-001", "SEC-004", "SEC-016")
class AesGcmTest {
    private val aead = AesGcm()
    private val key = SecretBytes.random(32, SecureRandom())
    private val aad = "context".toByteArray()

    /** TC-CRY-03: AES-256 cases 13, 14 and 16 from the GCM specification submitted to NIST. */
    @Test
    fun `known answers`() {
        kat("00".repeat(32), "00".repeat(12), "", "", "530f8afbc74536b9a963b4f1c4cb738b")
        kat(
            "00".repeat(32), "00".repeat(12), "00".repeat(16), "",
            "cea7403d4d606b6e074ec5d3baf39d18" + "d0d1c8a799996bf0265b98b5d48ab919",
        )
        kat(
            "feffe9928665731c6d6a8f9467308308".repeat(2),
            "cafebabefacedbaddecaf888",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" +
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" +
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662" +
                "76fc6ece0f4e1768cddf8853bb2d551b",
        )
    }

    private fun kat(key: String, nonce: String, plain: String, aad: String, expected: String) {
        val box = AesGcm(FixedRandom(hex(nonce))).seal(secret(key), hex(plain), hex(aad))
        assertArrayEquals(hex(expected), box.ciphertextAndTag)
        assertArrayEquals(hex(plain), aead.open(secret(key), box, hex(aad)))
    }

    /** TC-CRY-04 */
    @Test
    fun `round trip`() {
        for (size in listOf(0, 1, 15, 16, 255, 256, 65_536)) {
            val plain = ByteArray(size) { it.toByte() }
            assertArrayEquals(plain, aead.open(key, aead.seal(key, plain, aad), aad))
        }
    }

    /** TC-CRY-05 */
    @Test
    fun `any flipped bit fails`() {
        val box = aead.seal(key, "secret".toByteArray(), aad)
        for (target in listOf(box.nonce, box.ciphertextAndTag, aad)) {
            for (bit in 0 until target.size * 8) {
                val mask = (1 shl (bit % 8)).toByte()
                target[bit / 8] = (target[bit / 8].toInt() xor mask.toInt()).toByte()
                assertNull(aead.open(key, box, aad))
                target[bit / 8] = (target[bit / 8].toInt() xor mask.toInt()).toByte()
            }
        }
    }

    @Test
    fun `malformed boxes return null`() {
        assertNull(aead.open(key, SealedBox(ByteArray(11), ByteArray(16)), aad))
        assertNull(aead.open(key, SealedBox(ByteArray(12), ByteArray(15)), aad))
    }

    @Test
    fun `only 256-bit keys are accepted`() {
        assertThrows(CryptoError.InvalidKeyMaterial::class.java) {
            aead.seal(SecretBytes.of(ByteArray(16)), ByteArray(1), aad)
        }
    }

    /** TC-CRY-06 */
    @Test
    @Verifies("SEC-003")
    fun `nonces do not repeat`() {
        val nonces = HashSet<List<Byte>>()
        repeat(100_000) { nonces.add(aead.seal(key, ByteArray(0), aad).nonce.toList()) }
        assertEquals(100_000, nonces.size)
    }

    /** TC-CRY-17 */
    @Test
    @Verifies("SEC-003")
    fun `rng failure aborts`() {
        assertThrows(CryptoError.RngFailure::class.java) { AesGcm(FailingRandom()).seal(key, ByteArray(1), aad) }
    }
}
