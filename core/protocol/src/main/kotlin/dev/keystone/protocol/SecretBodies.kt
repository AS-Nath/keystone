package dev.keystone.protocol

import dev.keystone.crypto.SecretBytes
import kotlinx.serialization.Serializable
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.util.Base64

/**
 * Request bodies that carry a secret, written straight to bytes so that no `String` holds it (ADR-016).
 * The non-secret fields go through the JSON library; the secret is appended by hand.
 * The caller closes the result after sending it.
 */
public object SecretBodies {
    private const val MIN_NEW_PASSWORD = 12
    private const val MAX_PASSWORD = 256
    private const val HEX = "0123456789abcdef"

    @Serializable
    private class Account(val email: String)

    @Serializable
    private class Delegation(
        val fileId: String,
        val delegateId: String,
        val delegateDeviceId: String,
        val shareTtlSeconds: Int,
        val pairingCode: String,
        val expiresAt: String? = null,
        val useLimit: Int? = null,
    )

    /** [password] is UTF-8 and is not closed here. */
    public fun registerAccount(email: String, password: SecretBytes): SecretBytes {
        require(characters(password) >= MIN_NEW_PASSWORD) { "password too short" }
        return login(email, password)
    }

    /** [password] is UTF-8 and is not closed here. */
    public fun login(email: String, password: SecretBytes): SecretBytes {
        require(characters(password) <= MAX_PASSWORD) { "password too long" }
        val head = ProtocolJson.encodeToString(Account.serializer(), Account(email))
        return password.withBytes { raw -> escape(raw).use { append(head, "password", it) } }
    }

    public fun createDelegation(
        fileId: String,
        delegateId: String,
        delegateDeviceId: String,
        shareTtlSeconds: Int,
        authorityShare: SecretBytes,
        pairingCode: String,
        expiresAt: String? = null,
        useLimit: Int? = null,
    ): SecretBytes {
        require(authorityShare.size == 32) { "authority share must be 32 bytes" }
        val body = Delegation(fileId, delegateId, delegateDeviceId, shareTtlSeconds, pairingCode, expiresAt, useLimit)
        val head = ProtocolJson.encodeToString(Delegation.serializer(), body)
        val encoded = authorityShare.withBytes { Base64.getUrlEncoder().withoutPadding().encode(it) }
        return SecretBytes.of(encoded).use { append(head, "authorityShare", it) }
    }

    /** Turns `{...}` into `{...,"name":"value"}`, where [value] is already escaped. */
    private fun append(head: String, name: String, value: SecretBytes): SecretBytes {
        val start = (head.dropLast(1) + ",\"$name\":\"").toByteArray(Charsets.UTF_8)
        val end = "\"}".toByteArray(Charsets.UTF_8)
        return value.withBytes {
            val out = ByteBuffer.allocate(start.size + it.size + end.size).put(start).put(it).put(end)
            SecretBytes.of(out.array())
        }
    }

    /** JSON string escaping on UTF-8 bytes. Sized exactly, so no partial copies are left behind. */
    private fun escape(raw: ByteArray): SecretBytes {
        var size = 0
        for (byte in raw) size += width(byte.toInt() and 0xFF)
        val out = ByteArray(size)
        var at = 0
        for (byte in raw) {
            val value = byte.toInt() and 0xFF
            when (width(value)) {
                1 -> out[at++] = byte
                2 -> {
                    out[at++] = '\\'.code.toByte()
                    out[at++] = byte
                }
                else -> {
                    for (char in "\\u00") out[at++] = char.code.toByte()
                    out[at++] = HEX[value shr 4].code.toByte()
                    out[at++] = HEX[value and 0x0F].code.toByte()
                }
            }
        }
        return SecretBytes.of(out)
    }

    private fun width(value: Int): Int =
        when {
            value < 0x20 -> 6
            value == '"'.code || value == '\\'.code -> 2
            else -> 1
        }

    /** Counts characters and rejects invalid UTF-8, wiping the temporary decode buffer. */
    private fun characters(password: SecretBytes): Int =
        password.withBytes { raw ->
            val chars = CharBuffer.allocate(raw.size)
            try {
                val decoder = Charsets.UTF_8.newDecoder()
                val result = decoder.decode(ByteBuffer.wrap(raw), chars, true)
                require(!result.isError) { "password is not valid UTF-8" }
                Character.codePointCount(chars.array(), 0, chars.position())
            } finally {
                chars.array().fill('\u0000')
            }
        }
}
