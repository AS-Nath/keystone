package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.security.SecureRandom

class KeyAndRecordTest {
    private val hkdf = HkdfSha256()
    private val aead = AesGcm()
    private val cipher = RecordCipher(aead, hkdf)
    private val owner = ByteArray(16) { 1 }
    private val recordId = ByteArray(16) { 2 }
    private val root = SecretBytes.random(32, SecureRandom())
    private val scope = RecordScope(RecordScope.Kind.FILE, owner)

    /** TC-CRY-09 */
    @Test
    @Verifies("SEC-006")
    fun `one share is not enough`() {
        val (fileShare, authorityShare) = KeySplitter.newShares(SecureRandom())
        val key = KeySplitter.deriveFileKey(owner, fileShare, authorityShare, hkdf)
        val box = cipher.seal(key, scope, recordId, "payload".toByteArray())
        for (share in listOf(fileShare, authorityShare)) {
            val alone = hkdf.derive(share, owner, Ctx.FILE_KEY)
            assertEquals(RecordOpenResult.AuthFailed, cipher.open(alone, scope, recordId, box))
        }
        val again = KeySplitter.deriveFileKey(owner, fileShare, authorityShare, hkdf)
        assertInstanceOf(RecordOpenResult.Ok::class.java, cipher.open(again, scope, recordId, box))
        assertFalse(key.constantTimeEquals(KeySplitter.deriveFileKey(owner, authorityShare, fileShare, hkdf)))
    }

    @Test
    fun `wrong sizes are rejected`() {
        val share = SecretBytes.random(32, SecureRandom())
        val short = SecretBytes.random(31, SecureRandom())
        assertThrows(IllegalArgumentException::class.java) {
            KeySplitter.deriveFileKey(ByteArray(15), share, share, hkdf)
        }
        assertThrows(IllegalArgumentException::class.java) { KeySplitter.deriveFileKey(owner, share, short, hkdf) }
        assertThrows(IllegalArgumentException::class.java) { RecordScope(RecordScope.Kind.FILE, ByteArray(15)) }
        assertThrows(IllegalArgumentException::class.java) { cipher.seal(root, scope, ByteArray(15), ByteArray(0)) }
    }

    /** TC-CRY-11 */
    @Test
    @Verifies("SEC-004")
    fun `records open only in their exact context`() {
        for (kind in RecordScope.Kind.entries) {
            val exact = RecordScope(kind, owner)
            val box = cipher.seal(root, exact, recordId, byteArrayOf(9, 8, 7))
            val opened = cipher.open(root, exact, recordId, box) as RecordOpenResult.Ok
            opened.payload.withBytes { assertArrayEquals(byteArrayOf(9, 8, 7), it) }

            val otherKind = RecordScope.Kind.entries.first { it != kind }
            val wrong = listOf(
                RecordScope(otherKind, owner),
                RecordScope(kind, ByteArray(16)),
                RecordScope(kind, owner, versionMajor = 2),
                RecordScope(kind, owner, versionMinor = 1),
            )
            for (scope in wrong) {
                assertEquals(RecordOpenResult.AuthFailed, cipher.open(root, scope, recordId, box))
            }
            assertEquals(RecordOpenResult.AuthFailed, cipher.open(root, exact, ByteArray(16), box))
        }
    }

    @Test
    fun `authentic but badly padded data is reported`() {
        val key = hkdf.derive(root, ByteArray(0), Ctx.RECORD + recordId)
        val aad = "KSF1".toByteArray() + owner + recordId + byteArrayOf(1, 0)
        val box = aead.seal(key, ByteArray(10), aad)
        assertEquals(RecordOpenResult.BadPadding, cipher.open(root, scope, recordId, box))
    }
}
