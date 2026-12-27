package dev.keystone.identity

import dev.keystone.crypto.SealedBox
import dev.keystone.crypto.SoftwareP256Key
import java.nio.ByteBuffer
import java.util.UUID

/** Links a test to requirement IDs (test plan, traceability). */
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
annotation class Verifies(vararg val ids: String)

val codec = DefaultIdentityFileCodec()
val owner = SoftwareP256Key.generate()

fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

fun record(index: Int, ciphertextSize: Int = 272): EncryptedRecord {
    val id = ByteBuffer.allocate(16).putInt(12, index).array()
    return EncryptedRecord(id, SealedBox(ByteArray(12) { 5 }, ByteArray(ciphertextSize) { index.toByte() }))
}

/** Structurally valid; the encrypted parts are filler. Record 0 is the meta record. */
fun unsigned(records: List<EncryptedRecord> = listOf(record(0), record(1))) = UnsignedIdentityFile(
    fileId = ByteArray(16) { 1 },
    createdAt = 1_798_000_000,
    ownerId = UUID(1, 2),
    delegateId = UUID(3, 4),
    delegationId = UUID(5, 6),
    ownerKey = owner.publicKey,
    wrappedShare = WrappedShare(owner.publicKey, SealedBox(ByteArray(12), ByteArray(48))),
    records = records,
)

fun build(records: List<EncryptedRecord> = listOf(record(0), record(1))): ByteArray =
    codec.build(unsigned(records), owner)

fun section(type: Int, payload: ByteArray): ByteArray =
    ByteBuffer.allocate(6 + payload.size).putShort(type.toShort()).putInt(payload.size).put(payload).array()

/** A file split into preamble and sections, so that tests can rearrange it. */
fun split(file: ByteArray): MutableList<ByteArray> {
    val parts = mutableListOf(file.copyOfRange(0, 12))
    var position = 12
    while (position < file.size) {
        val end = position + 6 + ByteBuffer.wrap(file, position + 2, 4).getInt()
        parts.add(file.copyOfRange(position, end))
        position = end
    }
    return parts
}

fun List<ByteArray>.join(): ByteArray = fold(ByteArray(0)) { all, part -> all + part }
