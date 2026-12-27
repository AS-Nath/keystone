package dev.keystone.protocol

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Base64url without padding, the only encoding the API accepts for binary values. */
public object Base64Url {
    private val alphabet = Regex("[A-Za-z0-9_-]*")

    public fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Returns null for padding, foreign characters or a non-canonical final character. */
    public fun decode(text: String): ByteArray? {
        if (!alphabet.matches(text) || text.length % 4 == 1) return null
        val bytes = Base64.getUrlDecoder().decode(text)
        return bytes.takeIf { encode(it) == text }
    }
}

/** What the owner compares with the delegate's screen: SHA-256(signPub ‖ agreePub), first 16 bytes. */
public object Fingerprint {
    public fun of(signPub: ByteArray, agreePub: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(signPub + agreePub)
            .take(16)
            .joinToString("") { "%02x".format(it) }
            .chunked(4)
            .joinToString("-")
}

/** Eight Crockford Base32 characters, 40 bits. */
public object PairingCode {
    public const val LENGTH: Int = 8
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    public fun generate(rng: SecureRandom): String =
        buildString { repeat(LENGTH) { append(ALPHABET[rng.nextInt(ALPHABET.length)]) } }

    public fun isValid(code: String): Boolean = code.length == LENGTH && code.all { it in ALPHABET }

    /** Forgives what people type: case, spaces, hyphens, O for 0, I or L for 1. Null if still invalid. */
    public fun normalize(typed: String): String? =
        typed.uppercase()
            .filterNot { it == ' ' || it == '-' }
            .replace('O', '0')
            .replace('I', '1')
            .replace('L', '1')
            .takeIf { isValid(it) }
}
