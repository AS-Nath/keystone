package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

/** TC-CRY-01: RFC 5869 appendix A, SHA-256 cases. */
@Verifies("SEC-016")
class HkdfTest {
    private val hkdf = HkdfSha256()

    private fun range(from: Int, to: Int) = ByteArray(to - from + 1) { (from + it).toByte() }

    private fun check(ikm: ByteArray, salt: ByteArray, info: ByteArray, expected: String) {
        val okm = hkdf.derive(SecretBytes.of(ikm), salt, info, expected.length / 2)
        okm.withBytes { assertArrayEquals(hex(expected), it) }
    }

    @Test
    fun `case 1`() = check(
        ByteArray(22) { 0x0b },
        range(0x00, 0x0c),
        range(0xf0, 0xf9),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    )

    @Test
    fun `case 2`() = check(
        range(0x00, 0x4f),
        range(0x60, 0xaf),
        range(0xb0, 0xff),
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c" +
            "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71" +
            "cc30c58179ec3e87c14c01d5c1f3434f1d87",
    )

    @Test
    fun `case 3`() = check(
        ByteArray(22) { 0x0b },
        ByteArray(0),
        ByteArray(0),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    )

    @Test
    fun `rejects impossible lengths`() {
        for (length in listOf(0, 8161)) {
            assertThrows(IllegalArgumentException::class.java) {
                hkdf.derive(secret("00"), ByteArray(0), ByteArray(0), length)
            }
        }
    }
}
