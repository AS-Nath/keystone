# Keystone: High-Level Design (HLD)

| Field | Value |
|---|---|
| Document ID | KS-DOC-HLD |
| Version | 0.3 (draft) |
| Status | Draft for review |
| Depends on | `docs/01-SRS.md` (v0.2), `docs/02-threat-model.md`, `docs/03-crypto-design.md`, `docs/04-identity-format.md` |
| Resolves | SRS OI-2; threat model TM-2 |
| Feeds | `LLD.md`, `docs/api/openapi.yaml`, `docs/05-test-plan.md`, `docs/adr/` |

---

## 1. Purpose and Scope

This document describes the architecture of Keystone at the level of subsystems, major components, data, deployment, and key interactions. It explains **why** the structure is what it is, by linking each decision to a requirement, a threat, or a constraint. Class-level and schema-level detail belongs in `LLD.md`.

## 2. Architectural Drivers

The architecture is shaped far more by a few security-critical requirements than by functionality.

| # | Driver | Source | Architectural consequence |
|---|---|---|---|
| D1 | Revocation must be real even though files are portable | BO-2, FR-034, FR-037 | Split-key design. The file is insufficient without a server-held share |
| D2 | The server must learn nothing that decrypts credentials | BO-3, SEC-005 to SEC-007 | Authority holds one share only; no vault material; cryptography executes on clients |
| D3 | Delegate uses, but does not read, credentials | BO-1, FR-046 | Android Autofill as the only delivery path; no plaintext display UI in delegate mode |
| D4 | Phone-first, native Android | Project decision | Kotlin, Jetpack Compose, Android Keystore, BiometricPrompt |
| D5 | Crypto must be testable in isolation | NFR-030, NFR-031 | Standalone crypto module with no Android UI dependency |
| D6 | The file format outlives any one client | FR-027, NFR-033 | Format library is a separate module; specification precedes implementation |
| D7 | One developer, one semester | C2 | Modular monolith backend, polling instead of push, minimal infrastructure |
| D8 | Fail closed on uncertainty | NFR-010 | No cached-share use beyond TTL; denial responses are uniform |

## 3. System Context

```mermaid
flowchart LR
    Owner((Owner))
    Delegate((Delegate))

    subgraph KS[Keystone system]
        OApp[Keystone Android<br/>owner mode]
        DApp[Keystone Android<br/>delegate mode + Autofill]
        AU[Keystone Authority<br/>backend]
    end

    Target[Target apps and sites<br/>demo bank and email]
    Channel[Untrusted share channel<br/>chat, email, USB]

    Owner --> OApp
    Delegate --> DApp
    OApp <-->|HTTPS| AU
    DApp <-->|HTTPS| AU
    OApp -->|.identity file| Channel
    Channel -->|.identity file| DApp
    DApp -->|autofill| Target
```

The owner and delegate use the **same app binary** in different modes. A single user may be both an owner (of their own vault) and a delegate (of a parent's file). Mode is determined by what the user is doing, not by the account.

## 4. Architecture Overview

### 4.1 Subsystems

| Subsystem | Technology | Responsibility | Holds secrets? |
|---|---|---|---|
| **Keystone Android** | Kotlin, Jetpack Compose | Vault management, file export and import, delegation UI, unlock, autofill | Yes: vault, device keys, in-RAM file keys |
| **Keystone Authority** | Kotlin (Ktor), PostgreSQL | Accounts, device registry, delegation policy, authority shares, challenges, audit | Authority shares only (encrypted at rest) |
| **`core-crypto` library** | Pure Kotlin/JVM | All cryptographic operations. Shared by Android and Authority | No (operates on keys passed in) |
| **`identity-format` library** | Pure Kotlin/JVM | Parse and serialise `.identity` files | No |
| **Demo target site** | Static HTML + minimal backend | A fake bank and email login for the live demonstration | No |

### 4.2 Why a shared pure-JVM crypto library

The Authority must verify ECDSA signatures and perform ECIES encryption to device keys. The Android client performs the matching operations. Writing both in Kotlin and sharing one tested library removes an entire class of "client and server disagree on the byte layout" bugs. Keystore-bound operations (non-exportable keys) sit behind an interface (`DeviceKeyStore`) implemented only on Android.

## 5. Component View

### 5.1 Android application

```mermaid
flowchart TB
    subgraph app[app module]
        NAV[Navigation and DI wiring]
    end

    subgraph features[feature modules, MVVM]
        FAuth[feature-auth]
        FVault[feature-vault]
        FCred[feature-credentials]
        FDel[feature-delegation]
        FUnlock[feature-unlock]
        FAuto[feature-autofill]
        FAudit[feature-audit]
    end

    subgraph core[core modules]
        CCrypto[core-crypto<br/>pure JVM]
        CFormat[core-identity-format<br/>pure JVM]
        CSec[core-security<br/>Keystore, Biometric, wipe]
        CDb[core-database<br/>Room]
        CNet[core-network<br/>Retrofit, OkHttp]
        CProto[core-protocol<br/>shared DTOs and signing strings, pure JVM]
        CDomain[core-domain<br/>models, use cases]
    end

    app --> features
    features --> CDomain
    CDomain --> CCrypto
    CDomain --> CFormat
    CDomain --> CSec
    CDomain --> CDb
    CDomain --> CNet
    CNet --> CProto
    CSec --> CCrypto
```

| Module | Responsibility | Key requirements |
|---|---|---|
| `core-crypto` | Argon2id, AES-GCM, HKDF, ECIES, key splitting, record encrypt/decrypt. No Android imports | SEC-001 to SEC-004, SEC-006, SEC-016, NFR-030 |
| `core-identity-format` | Section framing, strict parser, serialiser, size and structure limits | FR-024 to FR-027 |
| `core-security` | `DeviceKeyStore` (Keystone-backed ECDSA and ECDH), biometric gate, secure wipe helpers, `FLAG_SECURE` utilities | SEC-008, SEC-012, SEC-013, FR-015 |
| `core-database` | Room entities and DAOs for encrypted local records | FR-011 |
| `core-protocol` | API DTOs and the canonical strings that clients and the Authority sign. Pure Kotlin/JVM, shared with the backend so both sides cannot drift apart | SEC-009, SEC-018 |
| `core-network` | API client, TLS configuration, authenticator, signed-operation interceptor | SEC-010 |
| `core-domain` | Use cases (create vault, export file, redeem, unlock, revoke), repository interfaces | all UC |
| `feature-*` | Compose screens and ViewModels, one per capability | UC-01 to UC-11 |

**Dependency rule:** arrows point inward. Features depend on domain; domain depends on core libraries; nothing in `core-crypto` or `core-identity-format` depends on Android or on anything above it. This is enforced by Gradle module boundaries (NFR-030, NFR-032).

### 5.2 Authority backend

```mermaid
flowchart TB
    subgraph api[HTTP layer]
        R[Routes + request validation]
        MW[Auth, rate limit, error mapping]
    end
    subgraph svc[Service layer]
        SAcc[AccountService]
        SDev[DeviceService]
        SDel[DelegationService]
        SUnl[UnlockService]
        SAud[AuditService]
    end
    subgraph infra[Infrastructure]
        Repo[(PostgreSQL repositories)]
        Key[ServerKeyProvider<br/>data key from env or KMS]
        Cry[core-crypto]
        Clock[Clock]
    end
    R --> MW --> svc
    svc --> Repo
    SDel --> Key
    SUnl --> Key
    svc --> Cry
    svc --> Clock
```

| Service | Responsibility |
|---|---|
| `AccountService` | Registration, login, account deletion (NFR-041) |
| `DeviceService` | Device registration, public key lookup and fingerprints, device change detection (FR-073) |
| `DelegationService` | Create, redeem with pairing code, revoke, revoke all, expiry sweep, state machine enforcement |
| `UnlockService` | Challenge issuance, signature verification, share release (ECIES to the device key), use counting |
| `AuditService` | Append-only event recording and owner-scoped queries |

**Style:** a modular monolith. One deployable, strict internal service boundaries, no message broker. Microservices would add operational cost with no benefit at this scale (D7).

## 6. Key Interactions

Detailed cryptographic sequences are in `docs/03-crypto-design.md` (section 5). The sequences below show the **system-level** view.

### 6.1 Create vault and export a file

```mermaid
sequenceDiagram
    autonumber
    actor O as Owner
    participant App as Owner app
    participant Core as core-domain / crypto
    participant DB as Room (local)
    participant AU as Authority

    O->>App: Create vault, set master password
    App->>Core: createVault(password)
    Core->>DB: store wrapped VK, header, empty vault
    O->>App: Add credentials
    App->>Core: encrypt each record under VK
    Core->>DB: store encrypted records
    O->>App: Export, choose credentials and delegate, set policy
    App->>AU: lookup delegate
    AU-->>App: device public key and fingerprint
    App->>Core: build file (split key, encrypt, wrap, sign)
    App->>AU: create delegation (encrypted authority share, pairing hash, policy)
    AU-->>App: delegation id (pending)
    App->>O: file saved, pairing code shown
```

### 6.2 Delegate redeems and uses a file

```mermaid
sequenceDiagram
    autonumber
    actor D as Delegate
    participant App as Delegate app
    participant AU as Authority
    participant AF as Autofill service
    participant T as Target login

    D->>App: Open .identity file, enter pairing code
    App->>App: structural parse
    App->>AU: fetch delegation, verify, redeem(code)
    AU-->>App: active
    Note over App: later, at point of use
    D->>App: Unlock (biometric)
    App->>AU: challenge, signed response
    AU-->>App: share (TTL 5 min)
    App->>App: derive FK in RAM, decrypt records in RAM
    D->>T: Focus login field
    T->>AF: Autofill request
    AF->>D: Show matching entry (label only)
    D->>AF: Select
    AF->>T: Fill username and password (not displayed)
    AF->>AU: audit event
```

### 6.3 Kill switch

```mermaid
sequenceDiagram
    autonumber
    actor O as Owner
    participant App as Owner app
    participant AU as Authority

    O->>App: Revoke (one or all)
    App->>O: Biometric confirmation
    App->>AU: signed revoke request
    AU->>AU: transaction: state=revoked, delete authority_share, write audit
    AU-->>App: confirmed
    Note over AU: Any later unlock request is denied
```

## 7. Delegation State Machine

```mermaid
stateDiagram-v2
    [*] --> pending: owner creates delegation
    pending --> active: delegate redeems pairing code
    pending --> expired: pairing window or policy expiry passes
    pending --> revoked: owner revokes
    active --> suspended: delegate registers a new device
    active --> expired: policy expiry or use limit reached
    active --> revoked: owner revokes
    suspended --> revoked: owner re-binds (new delegation issued) or revokes
    suspended --> expired: policy expiry passes
    expired --> [*]
    revoked --> [*]
```

**Rules**

- `expired` and `revoked` are terminal. The authority share is deleted on entry to either.
- Only `active` delegations can release a share.
- **Correction to the SRS:** the earlier draft of FR-033 allowed `suspended` to return to `active`. Under the re-export rebinding decision (`03-crypto-design.md` 5.6, open issue CD-2), re-binding creates a **new** delegation with fresh keys, so the old one moves to `revoked`. FR-033 has been updated accordingly.
- Expiry is evaluated by the Authority at request time and by a periodic sweep. The client clock is never consulted (AT-14).
- The state transition table is enforced in one place (`DelegationService`) and covered by exhaustive tests (every state against every event).

## 8. Data Architecture

### 8.1 Authority data model

```mermaid
erDiagram
    ACCOUNT ||--o{ DEVICE : registers
    ACCOUNT ||--o{ DELEGATION : "owns"
    ACCOUNT ||--o{ DELEGATION : "is delegate of"
    DELEGATION ||--|| AUTHORITY_SHARE : holds
    DELEGATION ||--o{ AUDIT_EVENT : records
    DEVICE ||--o{ CHALLENGE : "issued to"
    ACCOUNT ||--o{ SESSION : has

    ACCOUNT {
        uuid id PK
        string email UK
        string password_hash
        timestamp created_at
    }
    DEVICE {
        uuid id PK
        uuid account_id FK
        bytes sign_pub
        bytes agree_pub
        string fingerprint
        timestamp registered_at
        timestamp revoked_at
    }
    DELEGATION {
        uuid id PK
        uuid file_id UK
        uuid owner_id FK
        uuid delegate_id FK
        uuid delegate_device_id FK
        string state
        timestamp expires_at
        int use_limit
        int use_count
        bytes pairing_hash
        int pairing_attempts
        timestamp pairing_expires_at
        int share_ttl_seconds
        timestamp last_release_expires_at
        timestamp created_at
        timestamp ended_at
    }
    AUTHORITY_SHARE {
        uuid delegation_id PK
        bytes ciphertext
        bytes nonce
        timestamp deleted_at
    }
    CHALLENGE {
        bytes id PK
        uuid device_id FK
        uuid delegation_id FK "nullable"
        string purpose "auth, unlock or op"
        timestamp expires_at
        boolean consumed
    }
    SESSION {
        bytes token_hash PK
        uuid account_id FK
        uuid device_id FK
        timestamp expires_at
    }
    AUDIT_EVENT {
        uuid id PK
        uuid delegation_id FK
        string event_type
        uuid device_id
        timestamp occurred_at
    }
```

**Notes**

- Each device holds **two** public keys (signing and key-agreement), matching the one-key-per-purpose rule.
- `AUTHORITY_SHARE.ciphertext` is the server-encrypted share. On revocation or expiry, the row's ciphertext is overwritten and `deleted_at` is set (or the row is deleted outright). Nothing in this model lets an operator recover it.
- No credential labels, targets, usernames, or vault IDs exist anywhere in the schema (DR-003).
- `AUDIT_EVENT` has no update or delete operation exposed by any service (FR-053).

### 8.2 Android local data

| Store | Content | Protection |
|---|---|---|
| Room: `vault` | `vault_id`, name, header (Argon2id params, `salt_v`, wrapped VK under KEK, wrapped VK under biometric key) | Wrapped keys; header is not secret |
| Room: `credential` | `record_id`, `vault_id`, `nonce`, `ciphertext`, timestamps | Record AES-GCM under per-record key from VK |
| Room: `imported_file` | `file_id`, `delegation_id`, path, state cache, last verified | No secrets. Files live in app-private storage |
| Android Keystore | Owner signing key; device signing key; device agreement key; biometric wrap key | Non-exportable; user-authentication gated |
| In RAM only | VK, KEK, FK, record keys, plaintext | Zeroed on lock or TTL expiry |
| `SharedPreferences` / DataStore | Non-sensitive settings (auto-lock timeout, Authority base URL) | Not secret |

Database filenames and the file store are excluded from backup (SEC-012).

## 9. Interface Summary (Authority API)

Full contract in `docs/api/openapi.yaml`. All endpoints are versioned under `/v1`, JSON over HTTPS.

| Endpoint | Caller | Purpose | Requirements |
|---|---|---|---|
| `POST /v1/accounts` | Any | Register account; returns a bootstrap token | FR-001 |
| `POST /v1/auth/login` | Any | Password login that yields a bootstrap token, for registering a device | FR-004 |
| `POST /v1/devices` | Bootstrap token | Register device public keys; optional `replacesDeviceId` | FR-002, FR-003, FR-073 |
| `GET /v1/devices`, `DELETE /v1/devices/{id}` | Authenticated | List and deregister devices | FR-005 |
| `POST /v1/auth/challenge`, `POST /v1/auth/token` | Device | Single-use challenge (purposes `auth`, `unlock`, `op`), then signed response to session token | FR-004, SEC-009 |
| `GET /v1/accounts/lookup?email=` | Owner | Find delegate and device fingerprint | UC-06 |
| `POST /v1/delegations` | Owner | Create delegation with encrypted share and pairing hash | FR-030, FR-031 |
| `POST /v1/delegations/{id}/redeem` | Delegate | Present pairing code | FR-071, FR-072 |
| `GET /v1/delegations`, `GET /v1/delegations/{id}` | Owner or delegate | List; read state and file cross-check data, including the owner's registered signing key | UC-09, SEC-019 |
| `POST /v1/delegations/{id}/revoke` | Owner | Kill switch (signed) | FR-034, FR-036, FR-037 |
| `POST /v1/revoke-all` | Owner | Revoke every delegation | FR-035 |
| `POST /v1/unlock` | Delegate | Signed response; receive share | FR-042, SEC-018 |
| `POST /v1/audit/events` | Delegate | Report queued autofill events in a batch | FR-051 |
| `GET /v1/audit` | Owner | Query audit log | FR-052 |
| `DELETE /v1/accounts/me` | Owner | Delete account and data | NFR-041 |

**Cross-cutting API rules**

- Every owner-only endpoint checks that the caller **owns** the delegation. Every delegate endpoint checks that the caller **is** the bound delegate **on the bound device**. These checks live in the service layer, not only in routes.
- Denials for unlock are uniform (same status, same body, same timing class) regardless of cause. The cause goes to the audit log only.
- Sensitive operations (create delegation, revoke, revoke all, delete account) are signed by the account's device key over a fresh single-use challenge, the HTTP method, the path, and a hash of the body (`X-KS-Challenge` and `X-KS-Signature` headers), in addition to the bearer token. A stolen session token cannot revoke or delegate, and a captured request cannot be replayed. See `LLD.md` section 6.2.
- Rate limits per IP, account, and device (SEC-015).

## 10. Android Autofill Architecture

```mermaid
flowchart LR
    Sys[Android Autofill framework] -->|onFillRequest| AS[KeystoneAutofillService]
    AS --> M[Matcher<br/>package + cert hash, or verified domain]
    M --> Cache[(In-RAM session<br/>decrypted records)]
    AS -->|dataset with label only| Sys
    Sys -->|user picks| Auth[Authentication activity<br/>biometric, FLAG_SECURE]
    Auth --> AS
    AS -->|fill values| Sys
    AS --> Rep[Audit reporter]
```

| Concern | Design |
|---|---|
| No session | If locked or the share TTL has expired, the service offers only an "Unlock Keystone" authentication dataset, which starts the unlock flow |
| Matching | For native apps: package name **and** signing-certificate hash must match a record's `target`. For web: the browser-reported web domain must equal the record's registrable domain, and the browser must be a supported one. Partial or subdomain-confusable matches are rejected (AT-08, FR-047) |
| Display | Datasets show the record `label` only. The password never appears in any presentation view (FR-046) |
| Authorisation | Each fill is tied to a user selection and a live session |
| Reporting | Fill events are queued and reported (`POST /v1/audit/events`). Reporting failure does not block the fill, but is surfaced to the delegate as a warning |
| Risk | Android Autofill support inside browsers varies (OI-5). The week-2 spike decides whether the demo targets browsers or a native demo app |

## 11. Deployment View

```mermaid
flowchart LR
    subgraph Phones[Android devices]
        P1[Owner phone]
        P2[Delegate phone]
    end
    subgraph Host[Single host or small VM]
        RP[Caddy reverse proxy<br/>TLS termination]
        AUTH[Authority container<br/>Ktor]
        PG[(PostgreSQL container)]
        DEMO[Demo target site container]
        SEC[[Server data key<br/>Docker secret or env]]
        RP --> AUTH
        RP --> DEMO
        AUTH --> PG
        SEC -.-> AUTH
    end
    P1 -->|HTTPS| RP
    P2 -->|HTTPS| RP
```

| Environment | Setup |
|---|---|
| Development | Docker Compose: Authority, PostgreSQL, demo site. Android emulator plus one physical device. Local TLS with a development CA trusted via the app's network security config (debug builds only) |
| Test / CI | GitHub Actions: build, unit tests, lint, static analysis; backend integration tests against a PostgreSQL service container |
| Demo | One cloud VM or a laptop on the same network as the phones. Real TLS certificate if public, or a development CA installed on the demo phones |

**Server key management (resolves OI-2):** the Authority's data key is supplied by environment secret (Docker secret) and loaded once into memory; it is **never** in the database or the repository. The code accesses it through a `ServerKeyProvider` interface so a KMS-backed implementation could replace it in a production setting. This keeps the prototype simple while preserving the separation required by AT-03.

**Certificate pinning (resolves TM-2):** not in the MVP. Standard certificate validation with a restricted network security config (`cleartextTrafficPermitted="false"`). Pinning is documented as a hardening step, because pin rotation adds operational risk for a short project.

## 12. Technology Choices and Justification

| Area | Choice | Reason | Alternatives considered |
|---|---|---|---|
| App language | Kotlin | Native Keystone, Autofill, Biometric access; also shareable with backend | Flutter or React Native (weaker Keystone/Autofill integration) |
| UI | Jetpack Compose + Material 3 | Modern, testable, less boilerplate | XML views |
| App architecture | MVVM + clean layering, unidirectional state | Testable, matches NFR-032 | MVI (heavier) |
| DI | Hilt | Standard, compile-time validation | Koin |
| Local DB | Room | Typed, migrations, well supported | SQLCipher (adds dependency; field-level encryption already covers the need) |
| Crypto | libsodium (Argon2id), Tink or JCA (AES-GCM, HKDF), Android Keystore (EC) | Vetted libraries only (SEC-016) | Hand-rolled primitives (rejected) |
| Backend | Ktor (Kotlin) | Shares `core-crypto` and DTO models with the app; lightweight | Node/Express (no code sharing); Spring Boot (heavier) |
| Database | PostgreSQL | Transactions for atomic revocation (NFR-012); robust | SQLite (acceptable for tests only) |
| Data access | Exposed or jOOQ | Typed SQL, simple migrations (Flyway) | Raw JDBC |
| Network | Retrofit + OkHttp + kotlinx.serialization | Standard | Ktor client |
| Background | WorkManager | Reporting retries, periodic state refresh | Foreground services (unneeded) |
| Owner notifications | In-app polling for pending state changes | Meets MVP. FCM is a stretch (FR-061) | FCM (extra infrastructure) |
| Build | Gradle (Kotlin DSL), version catalog | Multi-module | Maven |
| CI | GitHub Actions | Free, simple | Others |
| Diagrams | Mermaid in markdown | Versioned with code, renders on GitHub | Draw.io exports |

## 13. Cross-Cutting Concerns

| Concern | Approach |
|---|---|
| **Error handling** | Sealed result types in the domain layer. No exceptions across module boundaries for expected failures. Errors map to user-safe messages (NFR-022) |
| **Logging** | Structured, redacting logger. Secrets are typed (`Secret<T>`) so they cannot be string-interpolated into logs. No secrets in logs, crash reports or analytics (SEC-014) |
| **Configuration** | Build-time for client (base URL), environment variables for server |
| **Time** | Authority clock only for expiry, challenge lifetime, and audit. An injectable `Clock` for deterministic tests |
| **Concurrency** | Coroutines on the client; DB transactions with row-level locking for share release and revocation (NFR-012). The state machine uses compare-and-set updates to prevent races between revoke and unlock |
| **Secrets in memory** | `ByteArray` with explicit wipe, scoped use blocks (`useKey { }`). Best-effort, documented limitation |
| **Lifecycle** | Process death clears keys. Vault auto-locks on inactivity and on backgrounding after a grace period (FR-016) |
| **Observability** | Server request IDs, rate-limit counters, and metrics for denial reasons. Audit log is separate from the operational log |
| **Privacy** | Data minimisation (NFR-040). Account deletion cascades to devices, delegations, shares, and audit events (NFR-041) |
| **Internationalisation** | English only in MVP. Strings in resources for later translation |

## 14. Quality Attribute Strategies

| Attribute | Strategy | Requirements |
|---|---|---|
| **Security** | Split-key, server blindness, per-file keys, signed files, device-bound keys, single-use challenges, fail-closed | SEC-001 to SEC-019 |
| **Reliability** | Atomic DB transactions, atomic local writes (write-to-temp then rename), idempotent revocation | NFR-011, NFR-012 |
| **Availability** | Single instance acceptable. Failure mode is deny-by-default, communicated clearly | NFR-010 |
| **Performance** | Argon2id parameters auto-tuned; per-record encryption is cheap; server operations are O(1) lookups | NFR-001 to NFR-004 |
| **Usability** | Two-tap kill switch; guided import; plain-language errors; delegate mode has a minimal surface | NFR-020 to NFR-022 |
| **Maintainability** | Module boundaries, dependency rule, test pyramid, versioned format | NFR-030 to NFR-034 |
| **Testability** | Pure-JVM crypto and format libraries, injectable clock and key provider, fake `DeviceKeyStore` | NFR-031 |

## 15. Testing Strategy (Overview)

| Level | Scope | Tools |
|---|---|---|
| Unit | Crypto, format codec, state machine, matchers, use cases | JUnit 5, MockK, Turbine |
| Property and fuzz | Format parser, record round-trips | jqwik, Jazzer |
| Integration (backend) | Routes plus real PostgreSQL | Ktor test host, Testcontainers |
| Integration (client) | Room, Keystore-backed ops on a device | AndroidX Test, instrumented tests |
| UI | Compose screens, navigation | Compose test rules |
| Security | Tamper, replay, revocation, expiry, cross-account access | Custom suite mapped to AT-01 to AT-15 |
| End-to-end demo | Create vault, export, import, unlock, autofill on demo site, revoke, deny | Scripted, with a checklist |

The requirement-to-test matrix is built in `docs/05-test-plan.md`.

## 16. Architecture Decision Records (planned)

| ADR | Decision |
|---|---|
| ADR-001 | Split-key design for meaningful revocation |
| ADR-002 | Android Autofill as the MVP delegate client; Chrome extension deferred |
| ADR-003 | P-256 instead of X25519; minimum API 31 |
| ADR-004 | Argon2id with device-calibrated parameters and a floor |
| ADR-005 | Ktor modular-monolith backend sharing the crypto library |
| ADR-006 | Polling instead of FCM for the MVP |
| ADR-007 | Re-binding by re-export (new delegation, fresh keys) |
| ADR-008 | Fail-closed behaviour when the Authority is unreachable |
| ADR-009 | JSON record payloads with length-hiding padding |
| ADR-010 | Owner signs whole file; embedded owner key is display-only |
| ADR-011 | No certificate pinning in MVP |
| ADR-012 | Time-bound Keystone authentication (10 s window) because `KeyAgreement` cannot use a biometric `CryptoObject` |
| ADR-013 | Share refreshes within the TTL do not consume the delegation's use limit |

## 17. Risks and Mitigations (Architectural)

| ID | Risk | Mitigation |
|---|---|---|
| AR-1 | Autofill unreliable in browsers | Week-2 spike; fallback to a native demo app |
| AR-2 | Libsodium binding unmaintained or hard to build | Spike (CD-1). Fallback: a pure-Kotlin/JVM Argon2 implementation with test vectors, or Bouncy Castle Argon2 |
| AR-3 | Keystone ECDH behaves differently across OEMs | Test on at least two physical devices; keep the key-agreement interface abstract |
| AR-4 | Scope growth | Stretch items remain behind interfaces (`ApprovalStrategy`, `NotificationChannel`) and are not started until the MVP demo works |
| AR-5 | Race between revoke and unlock | Transactional compare-and-set on delegation state; test with concurrent requests |
| AR-6 | Misconfigured TLS in debug leaks into release | Separate network security configs per build type; CI check that release disallows cleartext and user CAs |

## 18. Traceability Matrix (Requirements to Components)

| Requirements | Component(s) |
|---|---|
| FR-001 to FR-005 | `feature-auth`, `AccountService`, `DeviceService`, `core-security` |
| FR-010 to FR-017 | `feature-vault`, `feature-credentials`, `core-database`, `core-crypto` |
| FR-020 to FR-027 | `core-identity-format`, `core-crypto`, `feature-delegation` |
| FR-030 to FR-039 | `feature-delegation`, `DelegationService` |
| FR-040 to FR-047 | `feature-unlock`, `feature-autofill`, `UnlockService` |
| FR-050 to FR-053 | `AuditService`, `feature-audit` |
| FR-070 to FR-074 | `DelegationService`, `DeviceService`, `feature-delegation` |
| SEC-001 to SEC-004, SEC-016 | `core-crypto` |
| SEC-005 to SEC-007, SEC-018 | `core-crypto`, `UnlockService`, `ServerKeyProvider` |
| SEC-008, SEC-012, SEC-013 | `core-security`, Android manifest and backup rules |
| SEC-009, SEC-015 | `UnlockService`, rate-limit middleware |
| SEC-010 | `core-network`, network security config, Caddy |
| SEC-019 | `core-identity-format`, `core-crypto` |
| NFR-010 to NFR-012 | Unlock flow, Room transactions, DB transactions |
| NFR-030 to NFR-034 | Gradle module structure, CI |

## 19. Open Issues

| # | Issue | Resolve by |
|---|---|---|
| H-1 | Exposed versus jOOQ for data access. | Backend spike |
| H-2 | Whether the demo uses a physical second phone for the delegate or two emulator profiles. | Week 2 |
| H-3 | Whether to add a periodic "heartbeat" fetch so owners see delegation state changes quickly, or only refresh on app open. | LLD |
| H-4 | How sharing of the pairing code is prompted in the UI (for example a share-sheet hint that discourages sending it with the file). | LLD / UX |
| H-5 | Whether account recovery for owners exists at all. Currently none, matching the "no server-side vault material" principle. | Product decision |
