# Keystone: Software Requirements Specification

| Field | Value |
|---|---|
| Document ID | KS-DOC-01 |
| Version | 0.4 (draft) |
| Status | Draft for review |
| Depends on | `00-vision-scope.md`, `02-threat-model.md` |
| Standard | Structured after IEEE 830 / ISO 29148 |

---

## 1. Introduction

### 1.1 Purpose

This document specifies the functional and non-functional requirements of Keystone, a system that lets an identity owner delegate the *use* of credentials without disclosing them.

### 1.2 Scope

Keystone comprises three subsystems:

| Subsystem | Description |
|---|---|
| **Keystone Android** | Native Kotlin app. Owner mode (vault, delegation, revocation) and Delegate mode (import, unlock, autofill). |
| **Keystone Authority** | Backend service. Holds key shares, delegation policy, device public keys, and the audit log. Never holds credentials. |
| **`.identity` format** | Platform-independent encrypted container specification. |

### 1.3 Definitions

See the glossary in `00-vision-scope.md`.

### 1.4 Requirement conventions

- **Priority:** `M` = Must (MVP), `S` = Should, `C` = Could (stretch).
- **IDs:** `FR-xxx` functional, `NFR-xxx` non-functional, `SEC-xxx` security, `IR-xxx` interface.
- Each requirement has a verification method: **T** test, **I** inspection, **D** demonstration, **A** analysis.
- Requirements use "shall" for mandatory and "should" for desirable behaviour.

## 2. Overall Description

### 2.1 Product perspective

```mermaid
flowchart LR
    subgraph OwnerPhone[Owner's Android phone]
        OA[Keystone Android<br/>Owner mode]
    end
    subgraph Server[Trust boundary: server]
        AU[Keystone Authority]
        DB[(Authority DB<br/>no credentials)]
        AU --- DB
    end
    subgraph DelegateDevice[Delegate's Android phone]
        DA[Keystone Android<br/>Delegate mode]
        AF[Autofill service]
        DA --- AF
    end
    OA -- register, delegate, revoke --> AU
    DA -- request key share --> AU
    OA -. ".identity file<br/>(out-of-band share)" .-> DA
```

### 2.2 Actors

| Actor | Description |
|---|---|
| **Owner** | Creates vaults, exports files, grants and revokes delegations, reviews audit logs. |
| **Delegate** | Imports a file and uses credentials through autofill. Cannot view plaintext passwords through the app. |
| **Authority** | System actor. Verifies delegation status and releases key shares. |
| **Successor** | Future-work actor. Not implemented in the MVP. |

### 2.3 Operating environment

- Android 12 (API 31) or later, with a screen lock enabled. API 31 is required for hardware-backed ECDH key agreement in the Android Keystore (see `03-crypto-design.md`, section 3).
- Authority hosted on a server reachable over HTTPS (TLS 1.2+).
- Biometric hardware recommended; device credential fallback allowed.

### 2.4 Assumptions and dependencies

As in `00-vision-scope.md` section 8 (A1 to A4). Additionally: the delegate has already registered a Keystone account and device.

### 2.5 Use case overview

```mermaid
flowchart LR
    Owner((Owner))
    Delegate((Delegate))
    AuthoritySys((Authority))

    subgraph Keystone
        UC1[UC-01 Register account and device]
        UC2[UC-02 Create vault]
        UC3[UC-03 Manage credentials]
        UC4[UC-04 Export identity file]
        UC5[UC-05 Export subset file]
        UC6[UC-06 Grant delegation]
        UC7[UC-07 Revoke delegation / kill switch]
        UC8[UC-08 Review audit log]
        UC9[UC-09 Import identity file]
        UC10[UC-10 Unlock for use]
        UC11[UC-11 Autofill login]
    end

    Owner --- UC1 & UC2 & UC3 & UC4 & UC5 & UC6 & UC7 & UC8
    Delegate --- UC1 & UC9 & UC10 & UC11
    UC10 --- AuthoritySys
    UC6 --- AuthoritySys
    UC7 --- AuthoritySys
```

### 2.6 Use case specifications

#### UC-01 Register account and device

| | |
|---|---|
| Actors | Owner, Delegate |
| Preconditions | App installed; network available |
| Main flow | 1. User enters email and chooses an account password. 2. App generates a device keypair in Android Keystore. 3. App sends the device public key and account credentials to the Authority. 4. Authority creates the account and registers the device. |
| Postcondition | Account exists; device public key bound to account. |
| Alternate | Email already used: error shown. |

#### UC-02 Create vault

| | |
|---|---|
| Actor | Owner |
| Preconditions | Owner registered and authenticated |
| Main flow | 1. Owner names the vault and sets a master password. 2. App derives a key-encryption key with Argon2id. 3. App generates a random vault key and stores it wrapped. 4. Empty encrypted vault is saved locally. |
| Postcondition | Vault exists on the device only. |

#### UC-03 Manage credentials

| | |
|---|---|
| Actor | Owner |
| Preconditions | Vault unlocked via biometric or master password |
| Main flow | Owner adds, edits, deletes, or searches credentials (site, username, password, notes, login URL or Android package name). |
| Postcondition | Encrypted vault updated. |

#### UC-04 Export identity file

| | |
|---|---|
| Actor | Owner |
| Preconditions | Vault unlocked; at least one credential |
| Main flow | 1. Owner selects "Export all". 2. App creates a fresh file key and splits it into the file share and the Authority share. 3. App uploads the Authority share to the Authority, bound to a new delegation record. 4. App writes the `.identity` file via the Storage Access Framework. 5. Owner shares the file by any channel. |
| Postcondition | File exists; Authority holds its share; delegation is `pending`. |

#### UC-05 Export subset file

Same as UC-04, but the owner first selects a subset of credentials. Only those are re-encrypted under the new file key. The file contains no data about excluded credentials.

#### UC-06 Grant delegation

| | |
|---|---|
| Actors | Owner, Authority |
| Preconditions | Delegate has a registered account; file exported |
| Main flow | 1. Owner selects the delegate by email; the app shows the delegate's device fingerprint. 2. Owner sets policy: expiry (absolute or duration), optional allowed-use limit. 3. App generates a one-time pairing code (FR-070), which the owner passes to the delegate out of band. 4. App wraps the file share for the delegate's device public key. 5. Authority records the delegation as `pending`. It becomes `active` when the delegate redeems the pairing code (FR-071). |
| Postcondition | Delegation `active` with its policy. |

#### UC-07 Revoke delegation (kill switch)

| | |
|---|---|
| Actors | Owner, Authority |
| Preconditions | Owner authenticated with biometric |
| Main flow | 1. Owner selects one delegation, or "Revoke all". 2. App confirms with biometric prompt. 3. Authority marks delegation(s) `revoked` and destroys the stored key share. |
| Postcondition | Subsequent unlock attempts fail. |
| Notes | Cannot retract any key material already released and cached. See SEC-011. |

#### UC-08 Review audit log

Owner views a chronological list: delegate, credential, action (unlock requested, granted, denied, fill performed, revoked), timestamp, device.

#### UC-09 Import identity file

| | |
|---|---|
| Actor | Delegate |
| Preconditions | Delegate registered |
| Main flow | 1. Delegate opens the file. 2. App validates magic bytes, version, and the owner's signature over the file. 3. Delegate enters the pairing code. 4. App stores the file in app-private storage. 5. Delegation moves to `active` at the Authority. |
| Alternate | Corrupt or tampered file: rejected with a clear error. |

#### UC-10 Unlock for use

| | |
|---|---|
| Actors | Delegate, Authority |
| Preconditions | File imported; delegation `active` and not expired |
| Main flow | 1. Delegate authenticates locally (biometric or device credential). 2. App requests the key share, proving possession of the device key by signing a server challenge. 3. Authority verifies delegation status, expiry, and device identity, then releases the share with a short lifetime. 4. App reconstructs the file key in memory only. |
| Postcondition | Credentials usable until the session lifetime ends. |
| Alternate | Revoked or expired: access denied and an audit event written. |

#### UC-11 Autofill login

| | |
|---|---|
| Actor | Delegate |
| Preconditions | Session unlocked; Keystone set as the system autofill service |
| Main flow | 1. Delegate opens a login screen. 2. Autofill service matches the app package or web domain to a credential. 3. Delegate picks the matching entry (label only). 4. Service fills the fields; the password is never shown. 5. An audit event is sent. |

## 3. Functional Requirements

### 3.1 Account and device management

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-001 | The system shall allow a user to register an account with a unique email address. | M | T | UC-01 |
| FR-002 | The system shall generate a non-exportable device keypair in the Android Keystore at registration. | M | I, T | UC-01 |
| FR-003 | The system shall bind each registered device public key to exactly one account at the Authority. | M | T | UC-01 |
| FR-004 | The system shall authenticate API requests using a short-lived session token. | M | T | UC-01 |
| FR-005 | The system should allow a user to deregister a device. | S | T | UC-01 |

### 3.2 Vault and credential management

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-010 | The owner shall be able to create a named vault protected by a master password. | M | T | UC-02 |
| FR-011 | The system shall store vault contents encrypted at rest on the device. | M | T, I | UC-02 |
| FR-012 | The owner shall be able to add a credential with: label, username, password, login URL or Android package name, and notes. | M | T | UC-03 |
| FR-013 | The owner shall be able to edit and delete credentials. | M | T | UC-03 |
| FR-014 | The owner shall be able to search credentials by label. | S | T | UC-03 |
| FR-015 | The system shall unlock the vault by biometric once the master password has been used at least once per app session. | M | D | UC-03 |
| FR-016 | The system shall lock the vault automatically after a configurable inactivity period (default 60 seconds). | M | T | UC-03 |
| FR-017 | The system should provide a password generator. | C | T | UC-03 |

### 3.3 `.identity` files

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-020 | The owner shall be able to export all credentials of a vault as a `.identity` file. | M | T | UC-04 |
| FR-021 | The owner shall be able to export a chosen subset of credentials as a `.identity` file. | M | T | UC-05 |
| FR-022 | A subset file shall contain no ciphertext, metadata, or labels of excluded credentials. | M | T, I | UC-05 |
| FR-023 | Each exported file shall use a fresh, independently random file key. | M | T | UC-04 |
| FR-024 | The file shall begin with a fixed magic number and a format version. | M | I | UC-09 |
| FR-025 | The system shall reject any file whose integrity check fails, before any decrypted data is used. | M | T | UC-09 |
| FR-026 | The system shall reject files with an unsupported format version with a clear error. | M | T | UC-09 |
| FR-027 | The format shall be specified independently of Android so other clients can implement it. | M | I | UC-04 |

### 3.4 Delegation and revocation

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-030 | The owner shall be able to bind a file to a named delegate. | M | T | UC-06 |
| FR-031 | The owner shall be able to set an expiry (absolute time or duration from first use) on a delegation. | M | T | UC-06 |
| FR-032 | The system shall deny key-share release after a delegation's expiry. | M | T | UC-06, UC-10 |
| FR-033 | The system shall model each delegation with states `pending`, `active`, `suspended`, `expired`, `revoked`, and permit only defined transitions (`pending` to `active`, `revoked` or `expired`; `active` to `suspended`, `expired` or `revoked`; `suspended` to `revoked` or `expired`). `expired` and `revoked` are terminal. Re-binding a suspended delegation creates a new delegation and revokes the old one. | M | T, I | UC-06, UC-07 |
| FR-034 | The owner shall be able to revoke a single delegation (kill switch). | M | T | UC-07 |
| FR-035 | The owner shall be able to revoke all delegations in one action. | M | T | UC-07 |
| FR-036 | Revocation shall require biometric or device-credential confirmation on the owner's device. | M | T | UC-07 |
| FR-037 | Upon revocation the Authority shall delete the corresponding key share. | M | T | UC-07 |
| FR-038 | The owner should be able to limit a delegation to a maximum number of unlock sessions. A share refresh requested within the lifetime of the previous release belongs to the same session and shall not count against the limit. | S | T | UC-06 |
| FR-039 | The owner should be able to revoke access to a single credential within a delegation. | C | T | UC-07 |

### 3.5 Delegate usage

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-040 | The delegate shall be able to import a `.identity` file via the system file picker or a share intent. | M | T | UC-09 |
| FR-041 | The delegate shall authenticate locally before every unlock. | M | T | UC-10 |
| FR-042 | The client shall prove device possession by signing a server-issued challenge to request a key share. | M | T | UC-10 |
| FR-043 | The client shall reconstruct the file key only in memory and shall never persist it. | M | I, T | UC-10 |
| FR-044 | The client shall expire the unlocked session after the lifetime stated by the Authority and discard key material. | M | T | UC-10 |
| FR-045 | The system shall provide an Android Autofill service that matches credentials by package name or web domain. | M | D | UC-11 |
| FR-046 | The delegate UI shall never display, log, or offer to copy a plaintext password. | M | I, T | UC-11 |
| FR-047 | The autofill service shall fill username and password fields only for the matched target, not for any other app or domain. | M | T | UC-11 |

### 3.6 Audit

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-050 | The Authority shall record an audit event for: delegation created, activated, unlock requested, unlock granted, unlock denied, expired, and revoked. | M | T | UC-08 |
| FR-051 | The delegate client shall report each autofill event to the Authority. | S | T | UC-11 |
| FR-052 | The owner shall be able to view the audit log for each delegation. | M | D | UC-08 |
| FR-053 | Audit entries shall be append-only from the perspective of all API clients. | M | T | UC-08 |

### 3.7 Stretch requirements

| ID | Requirement | Pri | Ver |
|---|---|---|---|
| FR-060 | The owner may require per-unlock approval. The Authority holds the request pending until the owner approves with a biometric-signed challenge. | C | T |
| FR-061 | The owner shall be notified of pending approval requests by push notification. A notification alone shall never constitute approval. | C | T |
| FR-062 | A Chrome Manifest V3 extension may serve as an additional delegate client. | C | D |

### 3.8 Pairing and device binding

| ID | Requirement | Pri | Ver | Source |
|---|---|---|---|---|
| FR-070 | The system shall generate a one-time pairing code, valid for at most 15 minutes, for each new delegation. | M | T | UC-06 |
| FR-071 | A delegation shall not become `active` until the intended delegate account presents the correct pairing code. | M | T | UC-06, UC-09 |
| FR-072 | The Authority shall store the pairing code only as a keyed hash, shall treat it as single-use, and shall revoke the delegation after 5 failed redemption attempts, so that the owner must issue a new file. | M | T | UC-06 |
| FR-073 | When a delegate registers a replacement device (declared at registration; the old device is revoked), all of that delegate's active delegations shall become `suspended` until the owner re-binds each one. Registering an additional device without declaring a replacement shall not suspend any delegation, because each delegation is bound to a single device. | M | T | UC-01 |
| FR-074 | The system should prompt the owner, on revocation, to rotate the passwords of the credentials involved. | C | D | UC-07 |

## 4. Security Requirements

| ID | Requirement | Ver |
|---|---|---|
| SEC-001 | Credentials shall be encrypted with AES-256-GCM. | I, T |
| SEC-002 | Keys derived from passwords shall use Argon2id with documented parameters. | I, T |
| SEC-003 | All nonces shall be unique per key; random 96-bit nonces shall be generated by a cryptographically secure RNG. | T, A |
| SEC-004 | File metadata required for decryption shall be authenticated (AEAD associated data). | T |
| SEC-005 | The Authority shall never receive, store, or log plaintext credentials or the full file key. | I, T |
| SEC-006 | The Authority shall hold at most one share of any file key. Share and file alone shall each be insufficient to decrypt. | A, T |
| SEC-007 | A full dump of the Authority database shall not enable decryption of any credential. | A, T |
| SEC-008 | Device private keys shall be non-exportable and, where available, hardware-backed. | I |
| SEC-009 | Key-share requests shall use single-use server challenges to prevent replay. | T |
| SEC-010 | All client-server traffic shall use TLS 1.2 or later with certificate validation. | T, I |
| SEC-011 | Released key shares shall have a short lifetime (default 5 minutes). The residual risk of cached material after revocation shall be documented. | T, A |
| SEC-012 | The app shall set `FLAG_SECURE` on screens showing sensitive data and exclude them from backups and screenshots. | I, T |
| SEC-013 | Sensitive byte arrays shall be zeroed after use where the platform permits. | I |
| SEC-014 | No secret shall appear in logs, crash reports, or analytics. | I, T |
| SEC-015 | The system shall rate-limit key-share requests and failed authentication per account and device. | T |
| SEC-016 | The system shall use only vetted cryptographic libraries. No custom primitives. | I |
| SEC-017 | The system shall document that it cannot prevent a technically capable, malicious delegate from extracting a credential at the point of fill. | I |
| SEC-018 | A released key share shall be encrypted to the requesting device's public key in addition to TLS protection. | T |
| SEC-019 | The owner shall sign each exported file. Delegates shall verify that signature before using any file content. | T |

## 5. Non-Functional Requirements

### 5.1 Performance

| ID | Requirement | Ver |
|---|---|---|
| NFR-001 | Argon2id derivation shall complete in under 1.5 s on a mid-range device (2022-era, 4 GB RAM). | T |
| NFR-002 | Unlocking a file with an Authority round-trip shall complete in under 3 s on a typical connection. | T |
| NFR-003 | Autofill suggestions shall appear within 1 s of focusing a login field after unlock. | T |
| NFR-004 | Importing or exporting a file of 500 credentials shall complete in under 2 s. | T |

### 5.2 Reliability and availability

| ID | Requirement | Ver |
|---|---|---|
| NFR-010 | If the Authority is unreachable, the client shall fail closed with a clear message and shall not unlock. | T |
| NFR-011 | Vault writes shall be atomic. A crash mid-write shall not corrupt the vault. | T |
| NFR-012 | The Authority shall use database transactions so a revocation is never partially applied. | T |

### 5.3 Usability

| ID | Requirement | Ver |
|---|---|---|
| NFR-020 | A first-time delegate shall be able to import a file and complete one autofill login within 5 minutes with no instructions beyond the on-screen prompts. | D |
| NFR-021 | The kill switch shall be reachable within two taps from the app's home screen. | I |
| NFR-022 | Error messages shall state what happened and what the user can do, without exposing cryptographic detail. | I |
| NFR-023 | The UI should follow Material 3 and support dark mode. | I |

### 5.4 Maintainability and portability

| ID | Requirement | Ver |
|---|---|---|
| NFR-030 | The cryptographic core shall be a separate Gradle module with no Android UI dependencies. | I |
| NFR-031 | Cryptographic code shall have at least 90% line coverage. Overall unit coverage shall be at least 70%. | T |
| NFR-032 | The architecture shall follow MVVM with separated data, domain, and presentation layers. | I |
| NFR-033 | The `.identity` format shall be versioned to permit backward-compatible evolution. | I |
| NFR-034 | The API shall be described by an OpenAPI specification kept in the repository. | I |

### 5.5 Privacy

| ID | Requirement | Ver |
|---|---|---|
| NFR-040 | The Authority shall store only the minimum personal data needed: email, device public keys, delegation metadata, and audit events. | I |
| NFR-041 | The owner shall be able to delete their account and all associated Authority data. | T |

## 6. Interface Requirements

| ID | Requirement |
|---|---|
| IR-001 | **User interface:** Jetpack Compose, portrait-first, accessible (content descriptions, minimum 48 dp touch targets). |
| IR-002 | **Authority API:** JSON over HTTPS, described in `docs/api/openapi.yaml`. |
| IR-003 | **File interface:** `.identity` files read and written through the Storage Access Framework, with a registered MIME type (`application/x-keystone-identity`). |
| IR-004 | **Autofill:** implements `android.service.autofill.AutofillService`. |
| IR-005 | **Biometrics:** AndroidX BiometricPrompt, with device-credential fallback. |

## 7. Data Requirements

| ID | Requirement |
|---|---|
| DR-001 | A credential record holds: id, label, username, password, target (URL or package), notes, created and modified timestamps. |
| DR-002 | A delegation record at the Authority holds: id, owner id, delegate id, file id, state, key share (encrypted at rest with a server key), expiry, use limit, use count, created and revoked timestamps. |
| DR-003 | The Authority stores no credential labels, URLs, or usernames. |
| DR-004 | Audit events hold: id, delegation id, event type, timestamp, device id. They contain no secrets. |

## 8. Traceability Preview

| Use case | Requirements |
|---|---|
| UC-01 | FR-001 to FR-005 |
| UC-02, UC-03 | FR-010 to FR-017, SEC-001, SEC-002 |
| UC-04, UC-05 | FR-020 to FR-027, FR-023, SEC-004, SEC-006 |
| UC-06, UC-07 | FR-030 to FR-039, FR-070 to FR-074, SEC-006, SEC-011 |
| UC-09, UC-10 | FR-024 to FR-026, FR-040 to FR-044, FR-071, SEC-009, SEC-018, SEC-019 |
| UC-11 | FR-045 to FR-047, FR-051 |
| UC-08 | FR-050 to FR-053 |

A full requirements-to-design-to-test matrix will be maintained in `docs/05-test-plan.md`.

## 9. Open Issues

| # | Issue | Owner | Resolve by |
|---|---|---|---|
| OI-1 | ~~Exact Argon2id parameters.~~ **Resolved:** see `03-crypto-design.md`, section 4. | Crypto design | Closed |
| OI-2 | ~~Authority share protection.~~ **Resolved:** AES-256-GCM under a server data key supplied by environment secret behind a `ServerKeyProvider` interface (`HLD.md`, section 11). | HLD | Closed |
| OI-3 | ~~Delegate identification.~~ **Resolved:** email lookup plus out-of-band pairing code (FR-070 to FR-072). | Threat model | Closed |
| OI-4 | ~~Lost delegate device.~~ **Resolved:** fail closed; delegations are suspended until the owner re-binds (FR-073). | Threat model | Closed |
| OI-5 | Whether web (browser) autofill via the Android Autofill framework is reliable enough for the demo, or whether the demo should target a native test app. | Prototype spike | Week 2 |
