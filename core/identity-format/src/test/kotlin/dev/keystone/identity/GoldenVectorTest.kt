package dev.keystone.identity

import dev.keystone.crypto.AesGcm
import dev.keystone.crypto.Ctx
import dev.keystone.crypto.EcdsaP256Verifier
import dev.keystone.crypto.Ecies
import dev.keystone.crypto.HkdfSha256
import dev.keystone.crypto.KeySplitter
import dev.keystone.crypto.RecordCipher
import dev.keystone.crypto.RecordOpenResult
import dev.keystone.crypto.RecordScope
import dev.keystone.crypto.SecretBytes
import dev.keystone.crypto.SoftwareP256Key
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID

/** TC-FMT-02: the whole delegate read path against a checked-in file. */
@Verifies("FR-027", "NFR-033")
class GoldenVectorTest {
    private val aead = AesGcm()
    private val hkdf = HkdfSha256()

    private fun toHex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun uuidBytes(id: UUID) =
        ByteBuffer.allocate(16).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()

    @Test
    fun `reference file parses, verifies and decrypts`() {
        val vector = loadVector()
        val bytes = File(vectorDirectory, "reference.identity").readBytes()
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        assertEquals(vector.fileSha256, toHex(digest))

        val file = (codec.parse(bytes) as ParseResult.Ok).file
        assertTrue(file.verifySignature(hex(vector.ownerPublicKey), EcdsaP256Verifier()))

        val delegatePub = hex(vector.delegatePublicKey)
        val delegate = SoftwareP256Key.fromScalar(hex(vector.delegatePrivateScalar), delegatePub)
        val share = file.wrappedShare
        val fileShare = Ecies(aead, hkdf, SecureRandom()).open(
            Ecies.Envelope(share.ephemeralPub, share.box),
            delegatePub,
            delegate,
            file.info.fileId,
            Ctx.AAD_WRAP.toByteArray() + file.info.fileId + uuidBytes(file.info.delegateId),
        )!!
        val authorityShare = SecretBytes.of(hex(vector.authorityShare))
        val fileKey = KeySplitter.deriveFileKey(file.info.fileId, fileShare, authorityShare, hkdf)

        val scope = RecordScope(RecordScope.Kind.FILE, file.info.fileId, file.versionMajor, file.versionMinor)
        val cipher = RecordCipher(aead, hkdf)
        val payloads = file.records.map { record ->
            val opened = cipher.open(fileKey, scope, record.recordId, record.box) as RecordOpenResult.Ok
            opened.payload
        }
        assertEquals(vector.payloads, payloads.map { plain -> plain.withBytes { bytes -> toHex(bytes) } })
        val credential = payloads.mapNotNull { PayloadCodec.decode(it) as? CredentialPayload }.single()
        credential.password.withBytes { assertArrayEquals("not-a-real-password".toByteArray(), it) }
    }
}
