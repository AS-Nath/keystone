package dev.keystone.identity

/** Constants from `docs/04-identity-format.md`. All integers in the format are big-endian. */
public object IdentityFormat {
    public val MAGIC: ByteArray get() = byteArrayOf(0x89.toByte(), 0x4B, 0x53, 0x49, 0x44, 0x0D, 0x0A, 0x1A)

    public const val VERSION_MAJOR: Int = 1
    public const val VERSION_MINOR: Int = 0
    public const val MAX_FILE_BYTES: Int = 8 * 1024 * 1024
    public const val MIN_FILE_BYTES: Int = 370
    public const val MAX_RECORDS: Int = 1000
    public const val MAX_RECORD_SECTION: Int = 17_000
    public const val MAX_NONCRITICAL: Int = 16
    public const val SUITE_1: Byte = 0x01

    internal const val PREAMBLE_BYTES = 12
    internal const val SECTION_HEADER_BYTES = 6
    internal const val ID_BYTES = 16
    internal const val PUBLIC_KEY_BYTES = 65
    internal const val NONCE_BYTES = 12
    internal const val TAG_BYTES = 16
    internal const val FILE_INFO_BYTES = 80
    internal const val WRAPPED_SHARE_BYTES = 125
    internal const val WRAPPED_BOX_BYTES = 48
    internal const val SIGNATURE_BYTES = 64

    /** record_id ‖ nonce ‖ ct_len */
    internal const val RECORD_FIXED_BYTES = 32
}

internal enum class SectionType(val code: Int) {
    FILE_INFO(1),
    OWNER_KEY(2),
    WRAPPED_SHARE(3),
    RECORD(4),
    SIGNATURE(0xFF),
}
