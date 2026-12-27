package dev.keystone.identity

import dev.keystone.crypto.SecretBytes
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.nio.ByteBuffer

/** The plaintext of a record (format spec 4.4, ADR-015). */
public sealed interface RecordPayload

@Serializable
public class TargetPayload(
    public val kind: String,
    public val value: String,
    @SerialName("cert_sha256") public val certSha256: List<String> = emptyList(),
) {
    init {
        require(kind == ANDROID_PACKAGE || kind == WEB_DOMAIN) { "unknown target kind" }
    }

    public companion object {
        public const val ANDROID_PACKAGE: String = "android_package"
        public const val WEB_DOMAIN: String = "web_domain"
    }
}

/** Owns [password], which is zeroed by [close]. The password is never part of the JSON. */
public class CredentialPayload(
    public val label: String,
    public val username: String,
    public val password: SecretBytes,
    public val target: TargetPayload,
    public val notes: String = "",
) : RecordPayload,
    AutoCloseable {
    init {
        require(label.utf8Size() <= 128) { "label too long" }
        require(username.utf8Size() <= 256) { "username too long" }
        require(password.size <= MAX_PASSWORD_BYTES) { "password too long" }
        require(notes.utf8Size() <= 1024) { "notes too long" }
    }

    override fun close(): Unit = password.close()

    override fun toString(): String = "CredentialPayload(***)"

    public companion object {
        public const val MAX_PASSWORD_BYTES: Int = 1024
    }
}

public class MetaPayload(public val displayName: String, public val createdBy: String) : RecordPayload

@Serializable
private class CredentialJson(
    val v: Int,
    val type: String,
    val label: String,
    val username: String,
    val target: TargetPayload,
    val notes: String = "",
)

@Serializable
private class MetaJson(
    val v: Int,
    val type: String,
    @SerialName("display_name") val displayName: String,
    @SerialName("created_by") val createdBy: String,
)

private fun String.utf8Size(): Int = toByteArray(Charsets.UTF_8).size

/** Layout: `u16 secret_len ‖ secret ‖ UTF-8 JSON`. */
public object PayloadCodec {
    private const val CREDENTIAL = "credential"
    private const val META = "meta"
    private const val VERSION = 1
    private const val LENGTH_BYTES = 2

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    /** The result holds the password, so the caller closes it. */
    public fun encode(payload: RecordPayload): SecretBytes =
        when (payload) {
            is CredentialPayload -> {
                val body = CredentialJson(
                    VERSION,
                    CREDENTIAL,
                    payload.label,
                    payload.username,
                    payload.target,
                    payload.notes,
                )
                payload.password.withBytes { frame(it, CredentialJson.serializer(), body) }
            }
            is MetaPayload -> {
                val body = MetaJson(VERSION, META, payload.displayName, payload.createdBy)
                frame(ByteArray(0), MetaJson.serializer(), body)
            }
        }

    /** Returns null for anything that is not a valid version 1 payload. Does not close [plaintext]. */
    public fun decode(plaintext: SecretBytes): RecordPayload? = plaintext.withBytes { decodeBytes(it) }

    private fun <T> frame(secret: ByteArray, serializer: KSerializer<T>, body: T): SecretBytes {
        val text = json.encodeToString(serializer, body).toByteArray(Charsets.UTF_8)
        val out = ByteBuffer.allocate(LENGTH_BYTES + secret.size + text.size)
            .putShort(secret.size.toShort())
            .put(secret)
            .put(text)
        return SecretBytes.of(out.array())
    }

    private fun decodeBytes(bytes: ByteArray): RecordPayload? {
        if (bytes.size < LENGTH_BYTES) return null
        val length = ByteBuffer.wrap(bytes).getShort().toInt() and 0xFFFF
        if (length > CredentialPayload.MAX_PASSWORD_BYTES || length > bytes.size - LENGTH_BYTES) return null
        val textStart = LENGTH_BYTES + length
        return try {
            // Only the bytes after the secret are ever turned into a String.
            val text = bytes.decodeToString(textStart, bytes.size, throwOnInvalidSequence = true)
            val element = json.parseToJsonElement(text)
            when (((element as? JsonObject)?.get("type") as? JsonPrimitive)?.content) {
                CREDENTIAL -> {
                    val body = json.decodeFromJsonElement(CredentialJson.serializer(), element)
                    if (body.v != VERSION) return null
                    credential(body, bytes.copyOfRange(LENGTH_BYTES, textStart))
                }
                META -> {
                    val body = json.decodeFromJsonElement(MetaJson.serializer(), element)
                    if (body.v != VERSION || length != 0) return null
                    MetaPayload(body.displayName, body.createdBy)
                }
                else -> null
            }
        } catch (_: CharacterCodingException) {
            null
        } catch (_: SerializationException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun credential(body: CredentialJson, password: ByteArray): CredentialPayload {
        val secret = SecretBytes.of(password)
        var owned = false
        try {
            val payload = CredentialPayload(body.label, body.username, secret, body.target, body.notes)
            owned = true
            return payload
        } finally {
            if (!owned) secret.close()
        }
    }
}
