package dev.keystone.crypto

/**
 * Domain separation constants. Every `info` and AAD prefix in the codebase comes from here.
 * The byte arrays are getters so that no caller can mutate a shared constant.
 */
public object Ctx {
    public val FILE_KEY: ByteArray get() = "keystone/v1/file-key".toByteArray()
    public val RECORD: ByteArray get() = "keystone/v1/record".toByteArray()
    public val WRAP: ByteArray get() = "keystone/v1/wrap".toByteArray()
    public val UNLOCK: ByteArray get() = "keystone/v1/unlock".toByteArray()
    public val OP: ByteArray get() = "keystone/v1/op".toByteArray()
    public val AUTH: ByteArray get() = "keystone/v1/auth".toByteArray()
    public val FILE_SIG: ByteArray get() = "keystone/v1/file".toByteArray()

    public const val AAD_FILE: String = "KSF1"
    public const val AAD_VAULT: String = "KSV1"
    public const val AAD_WRAP: String = "KSW1"
    public const val AAD_SHARE: String = "KSS1"
    public const val AAD_VKWRAP: String = "KSK1"
    public const val AAD_RELEASE: String = "KSR1"
}
