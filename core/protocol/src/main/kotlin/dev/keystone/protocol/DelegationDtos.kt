package dev.keystone.protocol

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
public enum class DelegationState {
    @SerialName("pending")
    PENDING,

    @SerialName("active")
    ACTIVE,

    @SerialName("suspended")
    SUSPENDED,

    @SerialName("expired")
    EXPIRED,

    @SerialName("revoked")
    REVOKED,
}

/** For the Authority to read. The app writes this body with [SecretBodies] (ADR-016). */
@Serializable
public class CreateDelegationRequest(
    public val fileId: String,
    public val delegateId: String,
    public val delegateDeviceId: String,
    public val shareTtlSeconds: Int,
    public val authorityShare: String,
    public val pairingCode: String,
    public val expiresAt: String? = null,
    public val useLimit: Int? = null,
)

@Serializable
public data class DelegationView(
    val id: String,
    val fileId: String,
    val ownerId: String,
    val delegateId: String,
    val delegateDeviceId: String,
    val state: DelegationState,
    val shareTtlSeconds: Int,
    val useCount: Int,
    val createdAt: String,
    val expiresAt: String? = null,
    val useLimit: Int? = null,
    val pairingExpiresAt: String? = null,
    val endedAt: String? = null,
)

/** [DelegationView] plus the owner's registered signing key, the trust anchor for the file. */
@Serializable
public data class DelegationDetail(
    val id: String,
    val fileId: String,
    val ownerId: String,
    val delegateId: String,
    val delegateDeviceId: String,
    val state: DelegationState,
    val shareTtlSeconds: Int,
    val useCount: Int,
    val createdAt: String,
    val ownerSignPub: String,
    val expiresAt: String? = null,
    val useLimit: Int? = null,
    val pairingExpiresAt: String? = null,
    val endedAt: String? = null,
)

@Serializable
public data class DelegationPage(val items: List<DelegationView>, val nextCursor: String? = null)

@Serializable
public class RedeemRequest(public val code: String)

@Serializable
public data class RevokeAllResponse(val revokedCount: Int)

@Serializable
public data class UnlockRequest(val delegationId: String, val challenge: String, val signature: String)

@Serializable
public data class UnlockResponse(
    val ephemeralPub: String,
    val nonce: String,
    val ciphertext: String,
    val ttlSeconds: Int,
    val serverTime: String,
)
