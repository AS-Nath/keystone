package dev.keystone.protocol

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** The JSON settings both sides use. */
public val ProtocolJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
}

@Serializable
public enum class AuditEventType {
    DELEGATION_CREATED,
    DELEGATION_ACTIVATED,
    PAIRING_FAILED,
    UNLOCK_REQUESTED,
    UNLOCK_GRANTED,
    UNLOCK_DENIED,
    FILL,
    DELEGATION_EXPIRED,
    DELEGATION_REVOKED,
    DELEGATE_DEVICE_CHANGED,
}

@Serializable
public data class AuditEventDto(
    val id: String,
    val delegationId: String,
    val type: AuditEventType,
    val occurredAt: String,
    val deviceId: String? = null,
)

/** An event reported by a delegate device. The Authority accepts only `FILL`. */
@Serializable
public data class AuditEventUpload(
    val id: String,
    val delegationId: String,
    val type: AuditEventType,
    val occurredAt: String,
)

@Serializable
public data class AuditBatchRequest(val events: List<AuditEventUpload>)

@Serializable
public data class AuditBatchResponse(val accepted: Int)

@Serializable
public data class AuditPage(val items: List<AuditEventDto>, val nextCursor: String? = null)

public object ErrorCodes {
    public const val BAD_REQUEST: String = "bad_request"
    public const val UNAUTHENTICATED: String = "unauthenticated"
    public const val BAD_SIGNATURE: String = "bad_signature"
    public const val FORBIDDEN: String = "forbidden"
    public const val DENIED: String = "denied"
    public const val NOT_FOUND: String = "not_found"
    public const val CONFLICT: String = "conflict"
    public const val RATE_LIMITED: String = "rate_limited"
    public const val INTERNAL: String = "internal"
}

@Serializable
public data class ErrorResponse(val code: String, val message: String, val requestId: String? = null)

@Serializable
public data class HealthResponse(val status: String)
