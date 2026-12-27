package dev.keystone.identity

import dev.keystone.crypto.Ctx
import dev.keystone.crypto.SignatureVerifier
import dev.keystone.crypto.Signer
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.UUID

public interface IdentityFileCodec {
    /** Structural checks only (format spec 6.2, steps 1 to 7). Uses no keys. */
    public fun parse(bytes: ByteArray): ParseResult

    public fun build(unsigned: UnsignedIdentityFile, signer: Signer): ByteArray
}

/**
 * True only if the embedded owner key equals [trustedOwnerKey] and the signature verifies under it.
 * [trustedOwnerKey] must come from the Authority, never from the file (ADR-010).
 */
public fun ParsedIdentityFile.verifySignature(trustedOwnerKey: ByteArray, verifier: SignatureVerifier): Boolean =
    MessageDigest.isEqual(ownerKey, trustedOwnerKey) &&
        verifier.verify(trustedOwnerKey, Ctx.FILE_SIG + signedBytes, signature)

public class DefaultIdentityFileCodec : IdentityFileCodec {
    override fun parse(bytes: ByteArray): ParseResult = IdentityParser(bytes).parse()

    override fun build(unsigned: UnsignedIdentityFile, signer: Signer): ByteArray {
        val body = body(unsigned)
        val signature = signer.sign(Ctx.FILE_SIG + body)
        require(signature.size == IdentityFormat.SIGNATURE_BYTES) { "signature must be 64 bytes" }
        val out = ByteBuffer.allocate(body.size + IdentityFormat.SECTION_HEADER_BYTES + signature.size)
            .put(body)
            .header(SectionType.SIGNATURE, signature.size)
            .put(signature)
            .array()
        // A writer must never emit a file that its own reader rejects.
        check(parse(out) is ParseResult.Ok) { "built file does not parse" }
        return out
    }

    private fun body(file: UnsignedIdentityFile): ByteArray {
        validate(file)
        val header = IdentityFormat.SECTION_HEADER_BYTES
        val recordBytes = file.records.sumOf {
            (header + IdentityFormat.RECORD_FIXED_BYTES + it.box.ciphertextAndTag.size).toLong()
        }
        val size = IdentityFormat.PREAMBLE_BYTES + header + IdentityFormat.FILE_INFO_BYTES +
            header + IdentityFormat.PUBLIC_KEY_BYTES + header + IdentityFormat.WRAPPED_SHARE_BYTES + recordBytes
        require(size + header + IdentityFormat.SIGNATURE_BYTES <= IdentityFormat.MAX_FILE_BYTES) { "file too large" }

        val out = ByteBuffer.allocate(size.toInt())
        out.put(IdentityFormat.MAGIC)
            .put(IdentityFormat.VERSION_MAJOR.toByte())
            .put(IdentityFormat.VERSION_MINOR.toByte())
            .putShort(0)
        out.header(SectionType.FILE_INFO, IdentityFormat.FILE_INFO_BYTES)
            .put(file.fileId)
            .putLong(file.createdAt)
            .putUuid(file.ownerId)
            .putUuid(file.delegateId)
            .putUuid(file.delegationId)
            .putInt(file.records.size)
            .put(IdentityFormat.SUITE_1)
            .put(ByteArray(3))
        out.header(SectionType.OWNER_KEY, IdentityFormat.PUBLIC_KEY_BYTES).put(file.ownerKey)
        out.header(SectionType.WRAPPED_SHARE, IdentityFormat.WRAPPED_SHARE_BYTES)
            .put(file.wrappedShare.ephemeralPub)
            .put(file.wrappedShare.box.nonce)
            .put(file.wrappedShare.box.ciphertextAndTag)
        for (record in file.records) {
            val ciphertext = record.box.ciphertextAndTag
            out.header(SectionType.RECORD, IdentityFormat.RECORD_FIXED_BYTES + ciphertext.size)
                .put(record.recordId)
                .put(record.box.nonce)
                .putInt(ciphertext.size)
                .put(ciphertext)
        }
        return out.array()
    }

    private fun validate(file: UnsignedIdentityFile) {
        require(file.fileId.size == IdentityFormat.ID_BYTES) { "bad fileId" }
        require(file.ownerKey.size == IdentityFormat.PUBLIC_KEY_BYTES) { "bad owner key" }
        val share = file.wrappedShare
        require(share.ephemeralPub.size == IdentityFormat.PUBLIC_KEY_BYTES) { "bad ephemeral key" }
        require(share.box.nonce.size == IdentityFormat.NONCE_BYTES) { "bad share nonce" }
        require(share.box.ciphertextAndTag.size == IdentityFormat.WRAPPED_BOX_BYTES) { "bad wrapped share" }
        require(file.records.size <= IdentityFormat.MAX_RECORDS) { "too many records" }
        require(file.records.count { it.isMeta } == 1) { "exactly one meta record is required" }
        require(file.records.map { ByteBuffer.wrap(it.recordId) }.toSet().size == file.records.size) {
            "record IDs must be unique"
        }
        val maxCiphertext = IdentityFormat.MAX_RECORD_SECTION - IdentityFormat.RECORD_FIXED_BYTES
        for (record in file.records) {
            require(record.recordId.size == IdentityFormat.ID_BYTES) { "bad recordId" }
            require(record.box.nonce.size == IdentityFormat.NONCE_BYTES) { "bad record nonce" }
            require(record.box.ciphertextAndTag.size in IdentityFormat.TAG_BYTES..maxCiphertext) {
                "bad record ciphertext length"
            }
        }
    }

    private fun ByteBuffer.header(type: SectionType, length: Int): ByteBuffer =
        putShort(type.code.toShort()).putInt(length)

    private fun ByteBuffer.putUuid(id: UUID): ByteBuffer =
        putLong(id.mostSignificantBits).putLong(id.leastSignificantBits)
}
