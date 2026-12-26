package dev.keystone.crypto

public sealed class CryptoError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    public class AuthenticationFailed : CryptoError("authentication failed")
    public class InvalidKeyMaterial : CryptoError("invalid key material")
    public class InvalidParameters : CryptoError("invalid parameters")
    public class RngFailure(cause: Throwable) : CryptoError("random number generator failed", cause)
}
