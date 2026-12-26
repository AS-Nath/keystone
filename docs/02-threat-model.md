# Keystone: Threat Model

| Field | Value |
|---|---|
| Document ID | KS-DOC-02 |
| Version | 0.2 (draft) |
| Status | Draft for review |
| Depends on | `00-vision-scope.md`, `01-SRS.md` |
| Method | Asset identification, DFD with trust boundaries, STRIDE, attack/mitigation table |
| Resolves | SRS open issues OI-3, OI-4 |

---

## 1. Purpose

This document states what Keystone protects, from whom, and how. It also states what Keystone does **not** protect against. The architecture in `HLD.md` and the key hierarchy in `03-crypto-design.md` are derived from the decisions made here.

## 2. Security Goals

| ID | Goal |
|---|---|
| G1 | **Confidentiality:** Credentials are readable only by the owner, or used (not read) by an authorised delegate. |
| G2 | **Server blindness:** The Authority cannot decrypt credentials, even if fully compromised. |
| G3 | **Effective revocation:** After the kill switch, new unlock attempts fail. |
| G4 | **Integrity:** A tampered `.identity` file is detected and rejected before use. |
| G5 | **Least privilege:** A subset file exposes nothing about excluded credentials. |
| G6 | **Accountability:** Every unlock and fill is auditable by the owner. |

## 3. Assets

| ID | Asset | Sensitivity | Where it lives |
|---|---|---|---|
| A1 | Plaintext credentials | Critical | Owner's device RAM during use; delegate's RAM during fill |
| A2 | Vault key and master password | Critical | Owner's device (wrapped); master password in the owner's head |
| A3 | File key (per `.identity` file) | Critical | Reconstructed in RAM only |
| A4 | File share (inside the file) | High | `.identity` file, wrapped for the delegate |
| A5 | Authority share | High | Authority DB, encrypted at rest |
| A6 | Device private keys | High | Android Keystore, non-exportable |
| A7 | Delegation policy (expiry, state, limits) | Medium | Authority DB |
| A8 | Audit log | Medium | Authority DB |
| A9 | Account data (email, public keys) | Medium | Authority DB |
| A10 | Session tokens | Medium | Client memory and server |

## 4. Actors and Adversaries

### 4.1 Trusted actors

| Actor | Trust level |
|---|---|
| Owner | Fully trusted over their own data |
| Delegate | **Trusted but constrained.** Assumed honest, possibly careless or technically weak. Not assumed to be a skilled attacker (assumption A3). |

### 4.2 Adversaries

| ID | Adversary | Capability | In scope? |
|---|---|---|---|
| ADV-1 | **Casual snooper** | Looks over the delegate's shoulder, picks up an unlocked phone | Yes |
| ADV-2 | **File thief** | Obtains a copy of the `.identity` file (leaked chat, stolen backup, wrong recipient) | Yes |
| ADV-3 | **Network attacker** | Intercepts, replays, or modifies traffic | Yes |
| ADV-4 | **Compromised Authority** | Full read access to the server and its database | Yes |
| ADV-5 | **Device thief** | Steals a delegate's or owner's phone | Yes |
| ADV-6 | **Malicious app on delegate's phone** | Tries to capture autofilled data, abuse the autofill service, or overlay a fake login | Yes, partially |
| ADV-7 | **Phishing site / fake login page** | Tricks autofill into filling credentials into the wrong target | Yes |
| ADV-8 | **Malicious, technically capable delegate** | Root, debugger, memory inspection on their own device | **Partially out of scope.** See section 8. |
| ADV-9 | **Compromised owner device** | Malware on the owner's phone | **Out of scope** (assumption A1) |
| ADV-10 | **Coercion / social engineering of the owner** | Pressuring the owner into approving requests | Out of scope for MVP; mitigated by UI where feasible |

## 5. Architecture Under Analysis

### 5.1 Key-split summary

```
file_key = HKDF( file_share  ||  authority_share )
```

- `file_share` is stored inside the `.identity` file, wrapped (encrypted) for the delegate's device public key.
- `authority_share` is stored by the Authority, encrypted at rest, and released only to the authenticated delegate device while the delegation is active.
- Neither share alone reveals anything about `file_key`.
- Credentials in the file are encrypted with `file_key` (AES-256-GCM).

### 5.2 Data flow diagram with trust boundaries

```mermaid
flowchart TB
    subgraph TB1[TB1: Owner's phone, trusted]
        OApp[Owner app]
        OKS[(Android Keystore<br/>owner device key)]
        OVault[(Encrypted vault)]
        OApp --- OKS
        OApp --- OVault
    end

    subgraph TB2[TB2: Authority server, trusted for availability and policy, NOT for confidentiality]
        API[Authority API]
        DB[(DB: users, device pubkeys,<br/>delegations, encrypted shares,<br/>audit log)]
        API --- DB
    end

    subgraph TB3[TB3: Delegate's phone, semi-trusted]
        DApp[Delegate app]
        DKS[(Android Keystore<br/>delegate device key)]
        File[(.identity file)]
        AF[Autofill service]
        DApp --- DKS
        DApp --- File
        DApp --- AF
    end

    Target[TB4: Target app or website<br/>untrusted]

    OApp -- "F1: register, create delegation,<br/>upload authority_share, revoke" --> API
    OApp -- "F2: export .identity file<br/>(out-of-band channel: untrusted)" --> File
    DApp -- "F3: challenge-response,<br/>request authority_share" --> API
    API -- "F4: share released (short-lived)" --> DApp
    AF -- "F5: fill username and password" --> Target
    DApp -- "F6: audit events" --> API
```

**Trust boundaries:** TB1/TB2 and TB3/TB2 cross the network (TLS). F2 crosses an arbitrary, untrusted channel (messaging apps, email, USB). TB3/TB4 is the autofill boundary, which is where phishing and malicious-app attacks occur.

## 6. STRIDE Analysis

| Category | Threat | Affected flow / asset | Mitigation | Req. |
|---|---|---|---|---|
| **S**poofing | Attacker impersonates a delegate to the Authority | F3 / A5 | Challenge signed by non-exportable device key; session token short-lived | FR-042, SEC-008, SEC-009 |
| **S**poofing | Fake login page tricks autofill | F5 / A1 | Match by verified package name or domain; never fill on partial match | FR-047 |
| **S**poofing | Attacker registers as the delegate before the real person | F1 / A7 | Pairing code (OI-3 resolution, section 7.1) | FR-030 |
| **T**ampering | Modified `.identity` file | F2 / A4 | Authenticated encryption; header as associated data; reject before use | FR-025, SEC-004 |
| **T**ampering | Downgrade to an old format version | F2 | Version in authenticated header; reject unsupported versions | FR-026 |
| **T**ampering | Modified API requests | F1, F3 | TLS; server-side authorisation on every call | SEC-010 |
| **R**epudiation | Delegate denies using an account | F6 / A8 | Server-side audit log; append-only | FR-050, FR-053 |
| **R**epudiation | Owner denies revoking or granting | F1 / A8 | Revocation requires biometric; logged with device id | FR-036 |
| **I**nfo disclosure | File thief reads credentials | F2 / A1 | File alone is insufficient: needs `authority_share` and the delegate's private key | SEC-006 |
| **I**nfo disclosure | Authority breach | A5 / A1 | Server holds half the key only; shares encrypted at rest | SEC-005, SEC-007 |
| **I**nfo disclosure | Network sniffing | F3, F4 | TLS 1.2+ with certificate validation | SEC-010 |
| **I**nfo disclosure | Screenshots, screen recording, recents thumbnail | A1 | `FLAG_SECURE`; no plaintext password display | SEC-012, FR-046 |
| **I**nfo disclosure | Logs or backups leak secrets | A1, A3 | No secrets in logs; backups excluded | SEC-012, SEC-014 |
| **D**enial of service | Flooding unlock requests | F3 | Rate limits per account and device | SEC-015 |
| **D**enial of service | Authority outage blocks delegates | F3 | Fail closed with clear message (accepted trade-off) | NFR-010 |
| **E**levation | Delegate extends their own expiry | F3 / A7 | Policy stored and enforced server-side only | FR-032 |
| **E**levation | Delegate re-exports the file to a third party | F2 | Share is wrapped for one device public key; a copy fails to unwrap elsewhere | FR-030, SEC-006 |
| **E**levation | Delegate calls owner-only API endpoints | F1 | Role checks per endpoint; owner-bound tokens | FR-004 |

## 7. Design Decisions Resolving Open Issues

### 7.1 OI-3: How is a delegate identified?

**Decision:** Email lookup **plus an out-of-band pairing code**.

1. The owner enters the delegate's email. The Authority finds the account and returns the delegate's device public key and a **fingerprint** (short, human-comparable).
2. The owner's app generates a one-time **pairing code** (8 characters, valid 15 minutes) displayed on the owner's screen.
3. The owner tells the delegate the code in person or by phone call. It never travels with the file.
4. The delegate enters the code when importing the file. The delegation moves from `pending` to `active` only when the code is correct and the delegate's account matches. After 5 wrong attempts the delegation is revoked and the owner must issue a new file.

**Why:** Email alone permits an attacker who guesses or registers a similar address to be picked as the delegate. The pairing code ties the file to the intended person through a second channel. It also makes a file thief (ADV-2) fail even if they have the delegate's email, because they lack the code and the device key.

### 7.2 OI-4: What happens when a delegate loses their device?

**Decision:** **Fail closed. Re-registration never inherits access.**

- Delegations are bound to a specific delegate device public key.
- If the delegate registers a **replacement** device (the old one is revoked), existing delegations stay bound to the old key and enter a `suspended` condition (a sub-state of `active` that cannot unlock).
- The owner is notified, and must explicitly **re-bind** each delegation. The owner's app re-wraps the file share to the new device public key and the delegate re-enters a fresh pairing code.
- The owner can alternatively revoke immediately.

**Why:** Allowing a self-service recovery by the delegate would turn "stolen phone plus email access" into a bypass of the owner's control. The owner stays the sole authority over who may use their identity.

**Consequence:** The delegate-state machine gains a transition `active -> suspended -> active/revoked`. This is added to the SRS state model in the next revision (see section 11).

## 8. Honest Limits: The Malicious Delegate (ADV-8)

Keystone cannot guarantee the following, and does not claim to:

| Limitation | Why it cannot be solved in software |
|---|---|
| A rooted or debugger-equipped delegate can read the password from process memory at fill time | The device is under their control. The OS, not the app, is the root of trust |
| Another app with accessibility permissions might read filled fields | The Android platform allows this when the user grants such permissions |
| A delegate who types the password into a malicious site manually cannot be stopped | No software can control what a trusted human does |
| Released shares cached before revocation remain usable until they expire | A key already given cannot be taken back; only its lifetime can be bounded |

**What Keystone does promise:**

- A careless or non-technical delegate cannot see, copy, forward, or accidentally leak the password.
- A stolen or leaked file is useless on its own.
- After revocation, no new share is released. The exposure window is bounded by the share lifetime (default 5 minutes, SEC-011).
- Misuse leaves a trail.

**Recommended mitigations for high-value accounts (documentation, not code):** Prefer provider-level delegation where available (family access, OAuth grants, passkeys). Change the password after a delegation ends for critical accounts. Keystone could later prompt the owner to do this when a delegation is revoked.

## 9. Attack / Mitigation Table

| ID | Attack scenario | Adversary | Result without mitigation | Mitigation | Residual risk |
|---|---|---|---|---|---|
| AT-01 | The file is sent to the wrong person or leaked | ADV-2 | Credentials exposed | Needs `authority_share` plus the bound delegate device key and pairing code | Low |
| AT-02 | Authority database is dumped | ADV-4 | All credentials exposed | Server holds only half the key, encrypted at rest | Low. Attacker still needs the files |
| AT-03 | Authority database and file both stolen | ADV-4 + ADV-2 | Possible decryption | Authority shares are encrypted under a server key kept outside the DB; file share is wrapped to a device key held in the Android Keystore | Medium. Documented as a combined-compromise scenario |
| AT-04 | Attacker replays an old unlock request | ADV-3 | Share released | Single-use, server-issued, time-limited challenges | Low |
| AT-05 | Man-in-the-middle on the API | ADV-3 | Share intercepted | TLS with cert validation (optionally pinning in later versions) | Low |
| AT-06 | Delegate's phone stolen while unlocked | ADV-5 | Fill possible | Local biometric required for each unlock; session lifetime short; owner can revoke | Medium. Phone in an unlocked, authenticated state |
| AT-07 | Delegate's phone stolen while locked | ADV-5 | Nothing usable | Device key bound to user authentication | Low |
| AT-08 | Fake banking app triggers autofill | ADV-6, ADV-7 | Credentials filled into attacker's app | Strict match on package name and signing certificate hash, or verified domain; explicit user selection | Medium. Requires correct matching rules |
| AT-09 | Tampering with the file to alter policy or redirect keys | ADV-2 | Altered access | AEAD with header as associated data; policy enforced server-side | Low |
| AT-10 | Brute-forcing the owner's master password from a stolen vault | ADV-5 | Vault decrypted | Argon2id with strong parameters; Keystore-wrapped key | Low to medium. Depends on password strength |
| AT-11 | Owner tricked into revoking or approving wrongly | ADV-10 | Unwanted change | Clear confirmation UI with detail; biometric | Accepted |
| AT-12 | Delegate shares screen or records it during fill | ADV-1 | Password not visible anyway | `FLAG_SECURE`; password never rendered | Low |
| AT-13 | Rapid unlock requests to exhaust limits or lock owner out | ADV-3 | Denial of service | Rate limiting; per-device throttling | Low |
| AT-14 | Delegate extends their own access by modifying the local clock | ADV-8 | Expired access still works | Expiry enforced by the Authority, not the client clock | Low |
| AT-15 | Delegate extracts password from memory at fill | ADV-8 | Credential obtained | Not preventable (see section 8). Mitigate with revocation, short expiry, password rotation | **Accepted** |

## 10. Security Assumptions (Consolidated)

1. The owner's phone is free of malware and has a screen lock.
2. The owner picks a strong master password.
3. The Android Keystore performs as documented, hardware-backed where available.
4. The Authority's server-side encryption key is stored separately from its database (in the prototype: environment secret; in production: a KMS).
5. TLS is correctly deployed and certificate validation is not disabled.
6. The pairing code is shared through a channel other than the one used to send the file.
7. Cryptographic libraries (Bouncy Castle, JCA, Android Keystore) are correct.

## 11. Impact on Other Documents

| Document | Change required |
|---|---|
| `01-SRS.md` | Add the `suspended` condition to FR-033. Add requirements for the pairing code (new FR-070 to FR-072). Add device re-binding (FR-073). Mark OI-3 and OI-4 resolved. |
| `HLD.md` | Reflect the three trust boundaries and the Authority's server-side key management. |
| `03-crypto-design.md` | Specify HKDF construction, share wrapping to X25519, and Authority share encryption. |
| `05-test-plan.md` | Derive tests from the attack table: AT-01 to AT-14 map to concrete test cases. |

### Proposed new requirements

| ID | Requirement | Pri | Ver |
|---|---|---|---|
| FR-070 | The system shall generate a one-time pairing code, valid for at most 15 minutes, for each new delegation. | M | T |
| FR-071 | The delegation shall not become `active` until the correct pairing code is presented by the intended delegate account. | M | T |
| FR-072 | The pairing code shall be stored only as a salted hash at the Authority and shall be single-use. | M | T |
| FR-073 | When a delegate registers a replacement device, existing delegations shall be suspended until the owner re-binds them. | M | T |
| FR-074 | The system should prompt the owner, on revocation, to rotate passwords for the credentials involved. | C | D |

## 12. Open Issues from this Document

| # | Issue | Resolve by |
|---|---|---|
| TM-1 | Package-name matching: is the signing certificate hash verification feasible in the demo? | Autofill spike |
| TM-2 | Should certificate pinning be in the MVP? | HLD |
| TM-3 | Exact share lifetime and re-fetch cadence (5 minutes proposed). | `03-crypto-design.md` |
| TM-4 | Whether the pairing code should also be bound to a fingerprint comparison for higher assurance. | `03-crypto-design.md` |
