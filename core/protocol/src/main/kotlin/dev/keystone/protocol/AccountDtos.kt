package dev.keystone.protocol

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

// Classes that carry a secret or a token are not data classes, so toString() cannot print it.

/** For the Authority to read. The app writes this body with [SecretBodies] instead (ADR-016). */
@Serializable
public class RegisterAccountRequest(public val email: String, public val password: String)

/** For the Authority to read. The app writes this body with [SecretBodies] instead (ADR-016). */
@Serializable
public class LoginRequest(public val email: String, public val password: String)

@Serializable
public class BootstrapSession(
    public val accountId: String,
    public val accessToken: String,
    public val expiresInSeconds: Int,
)

@Serializable
public data class RegisterDeviceRequest(
    val signPub: String,
    val agreePub: String,
    val replacesDeviceId: String? = null,
)

@Serializable
public data class DeviceView(
    val deviceId: String,
    val accountId: String,
    val signPub: String,
    val agreePub: String,
    val fingerprint: String,
    val registeredAt: String,
    val revokedAt: String? = null,
)

@Serializable
public data class DeviceList(val items: List<DeviceView>)

@Serializable
public data class LookupResponse(
    val accountId: String,
    val deviceId: String,
    val signPub: String,
    val agreePub: String,
    val fingerprint: String,
)

@Serializable
public enum class ChallengePurpose {
    @SerialName("auth")
    AUTH,

    @SerialName("unlock")
    UNLOCK,

    @SerialName("op")
    OPERATION,
}

@Serializable
public data class ChallengeRequest(
    val purpose: ChallengePurpose,
    val deviceId: String? = null,
    val delegationId: String? = null,
)

@Serializable
public data class ChallengeResponse(val challenge: String, val expiresInSeconds: Int)

@Serializable
public data class TokenRequest(val deviceId: String, val challenge: String, val signature: String)

@Serializable
public class TokenResponse(public val accessToken: String, public val expiresInSeconds: Int)
