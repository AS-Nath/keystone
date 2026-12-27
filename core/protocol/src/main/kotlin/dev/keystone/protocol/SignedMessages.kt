package dev.keystone.protocol

import dev.keystone.crypto.Ctx
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.UUID

/** The exact bytes that devices sign and the Authority verifies (LLD 6.2). */
public object SignedMessages {
    public const val CHALLENGE_BYTES: Int = 32
    private val METHOD = Regex("[A-Z]{1,16}")

    public fun auth(challenge: ByteArray, deviceId: UUID): ByteArray =
        Ctx.AUTH + checked(challenge) + bytes(deviceId)

    public fun unlock(challenge: ByteArray, delegationId: UUID, deviceId: UUID): ByteArray =
        Ctx.UNLOCK + checked(challenge) + bytes(delegationId) + bytes(deviceId)

    /**
     * [path] includes `/v1` and excludes the query string. [body] must be the exact bytes sent,
     * so sign after serialising and never serialise twice.
     */
    public fun operation(
        challenge: ByteArray,
        deviceId: UUID,
        method: String,
        path: String,
        body: ByteArray,
    ): ByteArray {
        require(METHOD.matches(method)) { "method must be upper case letters" }
        require(path.startsWith("/v1/") && path.all { it.code in 0x21..0x7E && it != '?' && it != '#' }) {
            "path must start with /v1/ and have no query or fragment"
        }
        require(path.length <= 0xFFFF) { "path too long" }
        val request = ByteBuffer.allocate(1 + method.length + 2 + path.length)
            .put(method.length.toByte())
            .put(method.toByteArray(Charsets.US_ASCII))
            .putShort(path.length.toShort())
            .put(path.toByteArray(Charsets.US_ASCII))
            .array()
        val digest = MessageDigest.getInstance("SHA-256").digest(body)
        return Ctx.OP + checked(challenge) + bytes(deviceId) + request + digest
    }

    /** AAD of a released authority share: `"KSR1" ‖ delegation_id ‖ device_id`. */
    public fun releaseAad(delegationId: UUID, deviceId: UUID): ByteArray =
        Ctx.AAD_RELEASE.toByteArray() + bytes(delegationId) + bytes(deviceId)

    private fun checked(challenge: ByteArray): ByteArray {
        require(challenge.size == CHALLENGE_BYTES) { "challenge must be $CHALLENGE_BYTES bytes" }
        return challenge
    }

    private fun bytes(id: UUID): ByteArray =
        ByteBuffer.allocate(16).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()
}
