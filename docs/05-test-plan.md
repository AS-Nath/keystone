# Keystone: Test Plan

| Field | Value |
|---|---|
| Document ID | KS-DOC-05 |
| Version | 0.1 (draft) |
| Status | Draft for review |
| Depends on | `docs/01-SRS.md` (v0.4), `docs/02-threat-model.md`, `docs/03-crypto-design.md`, `docs/04-identity-format.md`, `HLD.md`, `LLD.md` |

---

## 1. Purpose and Scope

This plan defines how every requirement in the SRS is verified, who or what performs the verification, and what counts as done. It also turns the attack table of the threat model (AT-01 to AT-15) into concrete security tests.

**In scope:** crypto library, file format, Authority backend, Android app (owner and delegate modes), autofill service, demo site, end-to-end scenarios.

**Out of scope:** load testing beyond the modest targets in the NFRs, penetration testing by third parties, iOS, stretch requirements FR-060 to FR-062 (test cases are sketched in section 12 so they are ready if the features are built).

## 2. Test Strategy

### 2.1 Principles

1. **Test the protocol on the JVM first.** The crypto, format, protocol, and backend can be tested end to end with no device (LLD section 15, steps 1 to 4). This catches most defects cheaply.
2. **Security properties are tested as properties, not features.** "A database dump cannot decrypt anything" is a test, not an assumption.
3. **Negative tests outnumber positive tests** in the security-critical code. Every authentication tag, signature, challenge, and state transition has a "break it" test.
4. **Canary secrets.** Tests inject distinctive strings (for example `KS_CANARY_PASSWORD_9f3a`) as credentials and then scan every artefact (logs, database dumps, files, network captures, logcat) for them. Any hit fails the test.
5. **Every requirement has at least one test or inspection.** Traceability is maintained in section 11 and checked in CI.

### 2.2 Test levels

| Level | Scope | Tools | Run |
|---|---|---|---|
| **Unit** | Single class: crypto, codec, state machine, matcher, use cases with fakes | JUnit 5, MockK, Turbine, Kotest assertions | Every commit |
| **Property and fuzz** | Parser, record round trips, KDF inputs | jqwik, Jazzer | Property tests every commit; fuzz nightly and before milestones |
| **Backend integration** | Routes and services against real PostgreSQL | Ktor test host, Testcontainers | Every commit |
| **Protocol end to end (JVM)** | Owner, delegate, and Authority in one JVM using the real service classes and software key stores | JUnit 5 | Every commit |
| **Android instrumented** | Keystore, Room, file storage, biometric flows on device or emulator | AndroidX Test, UI Automator | Pre-merge on emulator; nightly on a physical device |
| **UI** | Compose screens and navigation | Compose test rules | Every commit (JVM Robolectric where possible) |
| **Security** | Attack-derived tests (section 9) | Mixture of the above, plus manual steps | Before each milestone |
| **System and demo** | Full scenario on two phones and the demo site | Scripted manual run | Before each milestone and before submission |
| **Static and inspection** | Architecture rules, lint, dependency audit, secret scanning, manifest checks | Konsist or ArchUnit, detekt, ktlint, Android lint, OWASP dependency-check, gitleaks | Every commit |

### 2.3 Environments

| Environment | Description |
|---|---|
| E-JVM | Developer machine and CI. JDK 17, Docker for PostgreSQL |
| E-EMU | Android emulator API 31 and API 34, with a screen lock and a virtual fingerprint configured |
| E-DEV1 | Physical phone A (owner), Android 12 or later, hardware-backed Keystore, fingerprint enrolled |
| E-DEV2 | Physical phone B (delegate), different manufacturer if possible (OEM Keystore differences, risk AR-3) |
| E-SRV | Docker Compose stack: Authority, PostgreSQL, demo site, Caddy with TLS |

### 2.4 Entry and exit criteria

| Milestone | Entry | Exit |
|---|---|---|
| Crypto and format (LLD steps 1, 2) | Code compiles | All TC-CRY and TC-FMT pass; line coverage of `core/crypto` at least 90%; 1-hour fuzz run clean |
| Backend (step 4) | Steps 1 to 3 done | All TC-BE pass; JVM end-to-end scenarios E2E-01 to E2E-04 pass without Android |
| Owner app (steps 5 to 8) | Backend running | TC-AND for vault, export, revoke pass on E-DEV1 |
| Delegate and autofill (steps 9, 10) | Owner flows done | TC-AND for import and unlock, all TC-AF, E2E-01 to E2E-06 pass on E-DEV1 and E-DEV2 |
| Final | Feature freeze | All Must requirements verified; all TC-SEC pass or are documented as accepted risk; no open Severity 1 or 2 defects |

### 2.5 Defect severity

| Severity | Definition | Example |
|---|---|---|
| 1 Critical | Secret disclosure, authentication bypass, or revocation failure | Share released after revoke |
| 2 High | A Must requirement fails, data loss, crash in a main flow | Vault corrupted by a crash during write |
| 3 Medium | A Should requirement fails, incorrect error message, workaround exists | Wrong message for expired file |
| 4 Low | Cosmetic or documentation | Typo |

Severity 1 defects block any demo or merge until fixed, and each gets a regression test.

## 3. Test Data and Fakes

| Item | Description |
|---|---|
| Canary credentials | Set of 20 credentials with unique strings in every field, including Unicode and maximum-length values |
| Key fixtures | Fixed test keys and a fixed file (golden vector) in `docs/test-vectors/`. Test scope only |
| Seeded RNG | Deterministic `SecureRandom` replacement, **test scope only**, forbidden in `main` source sets by a lint rule |
| `FakeClock` | Manual time advancement, used for expiry, TTL, and challenge tests |
| `SoftwareDeviceKeyStore` | JCA keys in memory, same interface as the Keystore implementation |
| `FakeBiometricGate` | Programmable success, cancel, failure, not available |
| Demo accounts | `owner@test.local`, `delegate@test.local`, `delegate2@test.local`, `mallory@test.local` |
| Demo target | Fake bank and email login pages with known package name, signing certificate, and domain |

## 4. Unit and Property Tests: `core/crypto`

| ID | Test | Expected result | Verifies |
|---|---|---|---|
| TC-CRY-01 | HKDF-SHA-256 known-answer tests (RFC 5869 vectors) | Outputs match vectors | SEC-016 |
| TC-CRY-02 | Argon2id known-answer tests (RFC 9106 vectors) | Outputs match | SEC-002, SEC-016 |
| TC-CRY-03 | AES-256-GCM known-answer tests (NIST vectors) | Outputs match | SEC-001, SEC-016 |
| TC-CRY-04 | AEAD round trip for sizes 0, 1, 15, 16, 255, 256, 65,536 bytes | Plaintext recovered | SEC-001 |
| TC-CRY-05 | Flip each bit class in nonce, ciphertext, tag, and AAD | `open` returns null every time | SEC-004 |
| TC-CRY-06 | Generate 100,000 sealed boxes under one key | No duplicate nonces | SEC-003 |
| TC-CRY-07 | `Argon2idParams` below floor (memory < 32 MiB or iterations < 2) | Construction rejected | SEC-002 |
| TC-CRY-08 | `calibrate()` on reference machine | Result at or above floor, derivation time within 500 to 1,500 ms | NFR-001 |
| TC-CRY-09 | Key splitting: derive FK from both shares; attempt record decryption using only `file_share` or only `authority_share` as the IKM | Decryption fails for single-share keys; succeeds with both | SEC-006 |
| TC-CRY-10 | Assert all `Ctx` strings are pairwise distinct and no AAD tag is a prefix of another | Pass | Key separation |
| TC-CRY-11 | `RecordCipher` round trip in LOCAL and FILE scopes. Then: wrong scope, different owner id, different record id, different version bytes | Only the exact match decrypts | SEC-004 |
| TC-CRY-12 | `Padding`: round trip for all lengths 0 to 600; reject declared length too large; reject non-zero pad bytes; confirm padded length multiple of 256 | As stated | Format section 4.4 |
| TC-CRY-13 | ECIES round trip; wrong recipient key; tampered ephemeral key; invalid curve point; point at infinity | Only correct recipient opens; invalid inputs rejected before use | SEC-018, FR-030 |
| TC-CRY-14 | Signature: valid, wrong key, altered message, wrong length, `r = 0`, `s = 0`, `r >= n` | Only valid accepted | SEC-019 |
| TC-CRY-15 | `VaultCrypto`: create, unlock with correct and wrong password, change password keeps VK, header parameters downgraded by tampering | Wrong password and tampered header give null; VK unchanged after password change | FR-010, SEC-002 |
| TC-CRY-16 | `SecretBytes`: zeroed on close, use after close throws, `toString` has no content | Pass | SEC-013 |
| TC-CRY-17 | No fallback RNG: simulate `SecureRandom` failure | Operation aborts with `RngFailure` | SEC-003 |

## 5. Unit, Property, and Fuzz Tests: `core/identity-format`

| ID | Test | Expected result | Verifies |
|---|---|---|---|
| TC-FMT-01 | Build then parse for 0, 1, 10, and 999 credentials (plus the meta record), including maximum-size fields | Parsed equals built | FR-020, FR-027 |
| TC-FMT-02 | Golden vector: parse the checked-in reference file and decrypt with fixed keys | Hash and contents match expected | FR-027, NFR-033 |
| TC-FMT-03 | Truncate a valid file at every byte offset | Every case returns `Malformed`, none crash | FR-025 |
| TC-FMT-04 | Flip each byte of a valid file in turn, then parse and verify signature | Every case rejected at parse or at signature verification | FR-025, SEC-019 |
| TC-FMT-05 | Section length values 0, 1, `0xFFFFFFFF`, `2^31`, values near `2^32 - 6` | No crash, no large allocation, rejected | Format section 6 |
| TC-FMT-06 | Structural errors: duplicate record ids, missing meta record, wrong section order, extra trailing bytes, unknown critical type, non-zero flags, non-zero reserved bytes, unsupported suite | Each yields the specific `MalformedReason` | FR-024, FR-025 |
| TC-FMT-07 | Version handling: major 2 rejected; minor 1 with a non-critical section accepted and skipped, with the signature still covering it | As stated | FR-026, NFR-033 |
| TC-FMT-08 | Subset export of 2 of 10 credentials. Scan the whole file bytes for any ID, label, or ciphertext of the other 8 | No trace | FR-022 |
| TC-FMT-09 | Fuzz the parser for at least 1 hour | No crash, hang, or out-of-memory | Robustness |
| TC-FMT-10 | The builder re-parses its own output and fails fast if invalid | Deliberately corrupt builder (test double) triggers the check | LLD 5.4 |
| TC-FMT-11 | Limits: 1,000 records accepted, 1,001 rejected; 8 MiB accepted, one byte larger rejected | As stated | Format section 6.1 |
| TC-FMT-12 | Non-critical section count above 16 | Rejected | Format section 6.1 |
| TC-FMT-13 | Property: for any random valid input, `parse(build(x)) == x` | Pass over 10,000 cases | FR-020 |

## 6. Backend and Protocol Tests (JVM)

All run against PostgreSQL in a Testcontainer with the real service classes, `FakeClock`, and `SoftwareDeviceKeyStore` standing in for clients.

| ID | Test | Expected result | Verifies |
|---|---|---|---|
| TC-BE-01 | Register an account; register the same email again | Second rejected with a conflict | FR-001 |
| TC-BE-02 | Register a device; public keys stored; same key under a second account | First succeeds; duplicate binding rejected | FR-002, FR-003 |
| TC-BE-03 | Auth: valid challenge and signature give a token; wrong signature, expired challenge, reused challenge all denied | As stated | FR-004, SEC-009 |
| TC-BE-04 | Create delegation validation: ttl 59 and 901 rejected, past expiry rejected, `useLimit` 0 rejected, delegate device not belonging to delegate rejected | Each rejected | FR-030, FR-031 |
| TC-BE-05 | Redeem: correct code; wrong code; expired window (advance 16 minutes); fifth wrong attempt | Active; denied; denied; delegation becomes `revoked` | FR-070 to FR-072 |
| TC-BE-06 | Pairing code storage: database content for `pairing_hash` is not the code and differs for two delegations with the same code | Pass | FR-072 |
| TC-BE-07 | Unlock happy path: returned envelope decrypts only with the delegate device's agreement key; share equals the one uploaded | As stated | FR-042, SEC-018 |
| TC-BE-08 | Unlock denial matrix: revoked, expired, suspended, pending, unknown delegation, wrong device, replayed challenge, bad signature, expired challenge | Identical status and body in all cases; specific cause only in the audit log | D8, SEC-009, FR-032 |
| TC-BE-09 | Use limit: limit 2; two unlock sessions succeed; third denied. A refresh within TTL does not count | As stated | FR-038 |
| TC-BE-10 | Revoke: state becomes `revoked`, share row ciphertext is empty and `deleted_at` set, subsequent unlock denied; revoke again is idempotent | As stated | FR-034, FR-037 |
| TC-BE-11 | Revoke all with three delegations | All `revoked`, all shares destroyed | FR-035 |
| TC-BE-12 | Race: 50 concurrent unlock requests while one revoke executes | After revoke commits, no unlock succeeds; no unlock succeeds on a share that was deleted; no deadlock | NFR-012, AR-5 |
| TC-BE-13 | State machine, exhaustive: every ordered pair of the five states against every event | Only transitions in the table succeed; others return conflict | FR-033 |
| TC-BE-14 | Expiry sweep with `FakeClock`: pending past pairing window, active past `expires_at`, suspended past `expires_at` | Moved to `expired`; shares destroyed; audit events written | FR-032, FR-033 |
| TC-BE-15 | Audit events exist for each type in FR-050, with correct delegation and device | Present | FR-050 |
| TC-BE-16 | Append-only: connect as `keystone_app` and attempt `UPDATE` and `DELETE` on `audit_event` | Both denied by the database | FR-053 |
| TC-BE-17 | Authorisation: user B reads, revokes, or unlocks user A's delegation; owner calls a delegate endpoint; delegate calls an owner endpoint | `404` for foreign resources, `403` for role errors | FR-004, LLD 12.10 |
| TC-BE-18 | Sensitive operations without signature, with a signature over a different body, a different path, a reused challenge, another device's key | All rejected | SEC-009 |
| TC-BE-19 | Rate limits: exceed each limit in LLD 12.8 | `429` with `Retry-After`; counter resets after the window | SEC-015 |
| TC-BE-20 | Account deletion | All related devices, delegations, shares, sessions, and audit rows gone | NFR-041 |
| TC-BE-21 | **Database dump test.** Run a full scenario with canary credentials, dump every table, search for canaries, any plaintext share, and any full file key. Then attempt to decrypt the exported file using only the dump | No canary found; decryption fails | SEC-005, SEC-007, BO-3 |
| TC-BE-22 | **Log scan.** Run a full scenario at maximum log level, scan server logs for canaries, shares, tokens, challenges, signatures | No hit | SEC-005, SEC-014 |
| TC-BE-23 | Delegation creation atomicity: force failure after the delegation insert but before the share insert | Whole transaction rolled back | NFR-012 |
| TC-BE-24 | Replacement device: register a replacement for the delegate | Active delegations become `suspended`; unlocks denied; audit events written. Registering an additional (non-replacement) device suspends nothing | FR-073 |
| TC-BE-25 | Startup without `KEYSTONE_DATA_KEY` or `KEYSTONE_PEPPER`, or with wrong length | Process refuses to start | LLD 12.9 |
| TC-BE-26 | Server-side password hashing: stored value is Argon2id, differs for equal passwords | Pass | NFR-040 |
| TC-BE-27 | Minimal data: inspect schema and a populated database for fields beyond email, public keys, delegation metadata, audit | None | NFR-040, DR-003 |
| TC-BE-28 | OpenAPI conformance: every route and DTO matches `docs/api/openapi.yaml` | Pass | NFR-034, IR-002 |
| TC-BE-29 | Token expiry and logout | Expired tokens rejected | FR-004 |
| TC-BE-30 | Unlock timing: compare response time distributions for allowed-then-denied versus unknown delegation | No separable distribution at the chosen delay floor | D8 |

## 7. Android Tests

### 7.1 Instrumented and unit tests

| ID | Test | Expected result | Verifies |
|---|---|---|---|
| TC-AND-01 | Keystore key properties: algorithm `secp256r1`, purposes, authentication requirement, `isInsideSecureHardware`, private key not extractable | As specified; StrongBox or TEE reported | FR-002, SEC-008 |
| TC-AND-02 | Biometric gate with the fake: success, cancel, failure, none enrolled | Correct `AuthResult`; UI shows the right message | FR-015, IR-005 |
| TC-AND-03 | Room at rest: create vault with canary credentials, pull the database file, search bytes | No canary found | FR-011 |
| TC-AND-04 | Credential CRUD through the repository and ViewModel | Create, read, update, delete work; no duplicate ids | FR-012, FR-013 |
| TC-AND-05 | Search by label while unlocked | Matches found in memory only | FR-014 |
| TC-AND-06 | Auto-lock: advance clock past timeout; background the app for longer than the grace period | Vault locked; `SecretBytes` closed | FR-016 |
| TC-AND-07 | `FLAG_SECURE` on vault, credential, pairing-code, unlock, and fill-confirmation screens | Flag present (window flag assertion) | SEC-012 |
| TC-AND-08 | Manifest inspection: `allowBackup=false`, extraction rules exclude all, `usesCleartextTraffic=false`, exported components limited to the three allowed | Pass (automated manifest test) | SEC-012 |
| TC-AND-09 | `adb backup` and device-to-device transfer simulation | No app data in the backup | SEC-012 |
| TC-AND-10 | Destructive migration banned: grep and test that `fallbackToDestructiveMigration` is absent; migration test from version 1 to latest preserves data | Pass | NFR-011 |
| TC-AND-11 | Atomic file write: kill the process between temp write and rename; restart | Either the old state or the new state, never partial; no `imported_file` row without a file | NFR-011 |
| TC-AND-12 | Session wipe: after lock, TTL expiry, revocation notice, and low-memory trim, all key and credential buffers read as zeros | Pass | FR-043, FR-044, SEC-013 |
| TC-AND-13 | Logcat scan during owner and delegate scenarios with canaries | No canary, share, or key material | SEC-014 |
| TC-AND-14 | Lint: banned clipboard writes and secret logging in feature modules | Build fails on violation | SEC-014, FR-046 |
| TC-AND-15 | Compile-time check that `feature-unlock` and `feature-autofill` cannot reference `Credential.password` (architecture rule) | Rule passes; deliberate violation fails the build | FR-046 |
| TC-AND-16 | Export wizard end to end with fakes: selection, fingerprint confirmation, policy, signature, Authority call before file save | File saved only after the Authority call succeeds | FR-020, FR-021, FR-023, LLD 8.5 |
| TC-AND-17 | Import via system file picker and via share intent, including a file delivered as `application/octet-stream` | Recognised by magic bytes | FR-040, IR-003 |
| TC-AND-18 | Import rejection: tampered, truncated, wrong delegate account, unsupported version, foreign owner key | Specific error message each, nothing stored | FR-025, FR-026, SEC-019 |
| TC-AND-19 | Unlock flow with fakes: biometric, challenge, signature, share open, FK derivation, records decrypted, session set with correct expiry | Success; denial shows the generic message | FR-041 to FR-044 |
| TC-AND-20 | Fail closed offline: enable airplane mode, attempt unlock; attempt use after TTL expiry offline | Unlock refused with network message; no cached key used after TTL | NFR-010 |
| TC-AND-21 | Kill switch reachable in at most two taps from Home; biometric required before request is sent | Pass | NFR-021, FR-036 |
| TC-AND-22 | Error messages match the table in LLD 9.3 and contain no cryptographic detail | Pass (review plus snapshot test) | NFR-022 |
| TC-AND-23 | Accessibility: content descriptions on interactive elements, touch targets at least 48 dp | Pass (Compose accessibility checks) | IR-001 |
| TC-AND-24 | Dark mode and large font rendering of main screens | No clipping or contrast failure | NFR-023 |
| TC-AND-25 | Audit screen paging and filtering | Correct events for a delegation | FR-052 |
| TC-AND-26 | Device registration at sign-up and after reinstall (keys lost) | New keys registered; old delegations behave as in FR-073 | FR-002, FR-073 |
| TC-AND-27 | Pairing code screen: displayed once, not logged, screenshot blocked; code expires after 15 minutes | Pass | FR-070, SEC-012 |
| TC-AND-28 | Biometric enrolment invalidation (manual, E-DEV1): add a fingerprint, then attempt biometric vault unlock | Biometric unlock invalidated; master password required | FR-015 |
| TC-AND-29 | Master password irrecoverability warning shown at vault creation | Present | H-5 |
| TC-AND-30 | Process death while unlocked | All sessions gone on restart; vault locked | FR-016, FR-043 |

### 7.2 Performance tests (E-DEV1, mid-range reference device)

| ID | Measurement | Target | Verifies |
|---|---|---|---|
| TC-PERF-01 | Argon2id derivation time with calibrated parameters, median of 20 runs | Under 1.5 s | NFR-001 |
| TC-PERF-02 | Unlock including Authority round trip on a typical connection, median of 20 runs | Under 3 s | NFR-002 |
| TC-PERF-03 | Time from focusing a login field to suggestions appearing after unlock, median of 20 runs | Under 1 s | NFR-003 |
| TC-PERF-04 | Import and export of a 500-credential file | Under 2 s each | NFR-004 |

## 8. Autofill Tests

| ID | Test | Expected result | Verifies |
|---|---|---|---|
| TC-AF-01 | Demo app with correct package and certificate; session unlocked | Matching entry offered by label | FR-045 |
| TC-AF-02 | Same package name, different signing certificate | No entry offered | FR-047, AT-08 |
| TC-AF-03 | Record with an empty certificate list for a native app | No entry offered (secure default); owner warned at creation | AT-08 |
| TC-AF-04 | Web matching table: exact domain; subdomain of a different registrable domain; `bank.example.com.evil.test`; `examp1e.com`; internationalised homograph; `http` scheme; port variations; unknown browser package | Only exact registrable-domain match over `https` in an allow-listed browser fills | FR-047, AT-08 |
| TC-AF-05 | Locked state or expired session | Only the "Unlock Keystone" dataset is offered | FR-041, FR-044 |
| TC-AF-06 | Inspect every dataset presentation and intent extra | Password never present in any view, log, or extra | FR-046 |
| TC-AF-07 | Fill into a second app or domain in the same session | Nothing filled outside the matched target | FR-047 |
| TC-AF-08 | Fill with airplane mode on | Fill succeeds while session valid; audit entry queued; uploaded later | FR-051 |
| TC-AF-09 | Audit upload failure for more than 24 hours | Banner shown; fills unaffected | FR-051 |
| TC-AF-10 | Autofill in the supported browser against the demo bank site (outcome of the OI-5 spike) | Works, or the demo uses the native demo app | OI-5 |

## 9. Security Tests Derived from the Threat Model

Each attack in `docs/02-threat-model.md` section 9 has at least one test. "Manual" means executed by hand on E-DEV1 and E-DEV2 and recorded with screenshots or logs.

| ID | Attack | Test procedure | Pass criterion | Method |
|---|---|---|---|---|
| TC-SEC-01 (AT-01) | File leaked to the wrong person | Give a valid `.identity` file to `mallory@test.local`: (a) try to import; (b) with the file only, attempt to derive FK; (c) copy the file to a second device registered to the real delegate's account but a different device key | (a) rejected: not your delegation; (b) and (c) cannot decrypt | Automated + manual |
| TC-SEC-02 (AT-02) | Authority database dumped | TC-BE-21 | Nothing recoverable | Automated |
| TC-SEC-03 (AT-03) | Database, server key, and file all stolen | Give the tester the dump, the server data key, and the file. Attempt to produce plaintext without the delegate's device | Fails: `file_share` is wrapped to a Keystore key that cannot be exported | Automated (JVM, software key not given to attacker) |
| TC-SEC-04 (AT-04) | Replay of unlock | Capture a valid unlock request and replay immediately, after TTL, and from another device | All denied | Automated |
| TC-SEC-05 (AT-05) | Man in the middle | Release build behind an intercepting proxy with an untrusted CA; with a valid but wrong-host certificate; with a downgraded TLS version | Connection fails; no data sent | Manual |
| TC-SEC-06 (AT-06) | Delegate phone stolen while unlocked | Unlock, hand phone to tester, attempt to use credentials after the TTL, after the background grace period, and attempt to start a new unlock without biometric | Session closes; new unlock requires biometric | Manual |
| TC-SEC-07 (AT-07) | Delegate phone stolen while locked | Attempt to use the Keystore keys without authentication via a test harness | Operations fail with `UserAuthRequired` | Instrumented |
| TC-SEC-08 (AT-08) | Fake banking app triggers autofill | TC-AF-02 to TC-AF-04, plus an overlay or lookalike test app | Nothing filled | Manual + instrumented |
| TC-SEC-09 (AT-09) | Altered file | TC-FMT-03, TC-FMT-04, TC-AND-18; additionally swap a record from file A into file B (same keys impossible) and change a policy hint | All rejected | Automated |
| TC-SEC-10 (AT-10) | Brute-forcing the master password | Measure guesses per second against a stolen vault header on a desktop GPU-less machine; lower the header parameters below the floor | Cost matches the chosen parameters; lowered parameters rejected | Automated + measurement |
| TC-SEC-11 (AT-11) | Owner tricked into approving or revoking wrongly | Review confirmation screens against a checklist: who, what, which file, which device | Checklist complete | Manual review |
| TC-SEC-12 (AT-12) | Screen recording and screenshots during use | Start screen recording; open vault, pairing code, unlock, and confirmation screens | Content blacked out; recent-apps thumbnail blank | Manual |
| TC-SEC-13 (AT-13) | Request flooding | TC-BE-19; also 1,000 rapid unlock attempts from one device | Rate limited; legitimate user from another device unaffected | Automated |
| TC-SEC-14 (AT-14) | Clock manipulation | Set the delegate's phone clock back by a day, and forward by a year; attempt unlock after server-side expiry | Server clock decides; expired stays expired; valid stays valid | Manual |
| TC-SEC-15 (AT-15) | Malicious capable delegate (accepted risk) | On a rooted test device with a debugger or Frida, extract a password during fill. Record the method and result. Then verify the mitigations: after revoke, no new share can be obtained; exposure bounded by TTL | Extraction is **expected to succeed**. The test passes when the result is documented, the TTL bound is measured, and revocation prevents further access | Characterisation, manual |
| TC-SEC-16 | Untrusted dependency and secret hygiene | Run dependency audit and secret scanner | No known critical vulnerability in dependencies; no secrets in the repository | Automated |
| TC-SEC-17 | Cross-feature leakage | Run all scenarios with canaries and scan logcat, server logs, database, files, clipboard, notifications | No hit anywhere | Automated + manual |
| TC-SEC-18 | Documentation of honest limits (SEC-017) | Inspect the README, vision document, and in-app help for the limit statement | Present and consistent | Inspection |

## 10. System and Demonstration Scenarios

| ID | Scenario | Steps | Expected |
|---|---|---|---|
| E2E-01 | Happy path | Owner creates a vault with 3 credentials, exports a full file for the delegate; delegate imports, enters the pairing code, unlocks, autofills the demo bank login | Login succeeds; password never displayed; audit shows grant and fill |
| E2E-02 | Kill switch | Continue E2E-01. Owner revokes. Delegate waits for TTL, tries to unlock and to autofill | Unlock denied with the generic message; autofill stops working after TTL; audit shows revocation and denied attempt |
| E2E-03 | Timed access | Owner grants access that expires in 5 minutes (real clock on devices) | Works within the window; denied after |
| E2E-04 | Subset sharing | Owner exports 2 of 10 credentials | Delegate sees only those 2; file contains no trace of others (TC-FMT-08 on the actual file) |
| E2E-05 | Tampered file | Flip one byte of the file in transit and import | Rejected with "appears to have been changed" |
| E2E-06 | Delegate changes phone | Delegate registers a replacement device | Existing delegation suspended; owner re-exports; the old file is useless |
| E2E-07 | Offline | Delegate unlocks, goes offline, uses autofill within TTL; then after TTL | Works within TTL; refused after, with the network message |
| E2E-08 | Wrong person | Mallory receives the file | Import rejected |
| E2E-09 | Use limit | Policy with 2 unlock sessions | Third unlock denied; refreshes within a session do not count |
| E2E-10 | First-time delegate usability | A person who has not seen the app imports a file and completes one login with only on-screen prompts | Completed in under 5 minutes (NFR-020); observations recorded |

### Demo script (final presentation)

1. State the problem and the honest security claim (one slide).
2. Show the repository structure and the document set.
3. Run the JVM end-to-end test live (create, redeem, unlock, revoke, denied) to show the protocol independent of the UI.
4. Owner phone: create vault, export a file for the delegate, show the pairing code.
5. Delegate phone: import, enter the code, unlock, autofill the demo bank.
6. Owner phone: kill switch. Delegate phone: next unlock denied.
7. Show a flipped-byte file being rejected, and the audit log.
8. Show the threat model's accepted-risk statement and the TC-SEC-15 result.

## 11. Requirements Traceability Matrix

"I" = inspection, "A" = analysis, "D" = demonstration, "T" = test.

### 11.1 Functional requirements

| Requirement | Tests | Method |
|---|---|---|
| FR-001 | TC-BE-01 | T |
| FR-002 | TC-AND-01, TC-AND-26 | T, I |
| FR-003 | TC-BE-02 | T |
| FR-004 | TC-BE-03, TC-BE-17, TC-BE-29 | T |
| FR-005 | TC-AND-26 (device deregistration extension) | T |
| FR-010 | TC-CRY-15, TC-AND-04, TC-AND-29 | T |
| FR-011 | TC-AND-03 | T, I |
| FR-012 | TC-AND-04 | T |
| FR-013 | TC-AND-04 | T |
| FR-014 | TC-AND-05 | T |
| FR-015 | TC-AND-02, TC-AND-28 | D |
| FR-016 | TC-AND-06, TC-AND-30 | T |
| FR-017 | Unit test of generator if built | T |
| FR-020 | TC-FMT-01, TC-FMT-13, TC-AND-16 | T |
| FR-021 | TC-AND-16, E2E-04 | T |
| FR-022 | TC-FMT-08, E2E-04 | T, I |
| FR-023 | TC-CRY-09, TC-AND-16 | T |
| FR-024 | TC-FMT-06 | I, T |
| FR-025 | TC-FMT-03, TC-FMT-04, TC-FMT-06, TC-AND-18, E2E-05 | T |
| FR-026 | TC-FMT-07, TC-AND-18 | T |
| FR-027 | TC-FMT-01, TC-FMT-02 | I, T |
| FR-030 | TC-BE-04, TC-CRY-13, TC-SEC-01 | T |
| FR-031 | TC-BE-04, E2E-03 | T |
| FR-032 | TC-BE-08, TC-BE-14 | T |
| FR-033 | TC-BE-13, TC-BE-14 | T, I |
| FR-034 | TC-BE-10, E2E-02 | T |
| FR-035 | TC-BE-11 | T |
| FR-036 | TC-AND-21 | T |
| FR-037 | TC-BE-10, TC-BE-21 | T |
| FR-038 | TC-BE-09, E2E-09 | T |
| FR-039 | Stretch (see section 12) | T |
| FR-040 | TC-AND-17 | T |
| FR-041 | TC-AND-19, TC-SEC-06, TC-AF-05 | T |
| FR-042 | TC-BE-07, TC-AND-19 | T |
| FR-043 | TC-AND-12, TC-AND-30 | I, T |
| FR-044 | TC-AND-12, TC-AF-05, E2E-07 | T |
| FR-045 | TC-AF-01, TC-AF-10, E2E-01 | D |
| FR-046 | TC-AND-15, TC-AF-06 | I, T |
| FR-047 | TC-AF-02 to TC-AF-04, TC-AF-07 | T |
| FR-050 | TC-BE-15 | T |
| FR-051 | TC-AF-08, TC-AF-09 | T |
| FR-052 | TC-AND-25 | D |
| FR-053 | TC-BE-16 | T |
| FR-070 | TC-BE-05, TC-AND-27 | T |
| FR-071 | TC-BE-05, E2E-08 | T |
| FR-072 | TC-BE-05, TC-BE-06 | T |
| FR-073 | TC-BE-24, TC-AND-26, E2E-06 | T |
| FR-074 | Demonstration if built | D |

### 11.2 Security requirements

| Requirement | Tests | Method |
|---|---|---|
| SEC-001 | TC-CRY-03, TC-CRY-04 | I, T |
| SEC-002 | TC-CRY-02, TC-CRY-07, TC-CRY-15, TC-SEC-10 | I, T |
| SEC-003 | TC-CRY-06, TC-CRY-17 | T, A |
| SEC-004 | TC-CRY-05, TC-CRY-11 | T |
| SEC-005 | TC-BE-21, TC-BE-22 | I, T |
| SEC-006 | TC-CRY-09, TC-SEC-01, TC-SEC-03 | A, T |
| SEC-007 | TC-BE-21, TC-SEC-02 | A, T |
| SEC-008 | TC-AND-01, TC-SEC-07 | I |
| SEC-009 | TC-BE-03, TC-BE-08, TC-BE-18, TC-SEC-04 | T |
| SEC-010 | TC-AND-08, TC-SEC-05 | T, I |
| SEC-011 | TC-BE-07, TC-AND-12, TC-SEC-15 | T, A |
| SEC-012 | TC-AND-07, TC-AND-08, TC-AND-09, TC-SEC-12 | I, T |
| SEC-013 | TC-CRY-16, TC-AND-12 | I |
| SEC-014 | TC-BE-22, TC-AND-13, TC-AND-14, TC-SEC-17 | I, T |
| SEC-015 | TC-BE-19, TC-SEC-13 | T |
| SEC-016 | TC-CRY-01 to TC-CRY-03, TC-SEC-16 | I |
| SEC-017 | TC-SEC-15, TC-SEC-18 | I |
| SEC-018 | TC-BE-07, TC-CRY-13 | T |
| SEC-019 | TC-CRY-14, TC-FMT-04, TC-AND-18 | T |

### 11.3 Non-functional and interface requirements

| Requirement | Tests | Method |
|---|---|---|
| NFR-001 | TC-CRY-08, TC-PERF-01 | T |
| NFR-002 | TC-PERF-02 | T |
| NFR-003 | TC-PERF-03 | T |
| NFR-004 | TC-PERF-04 | T |
| NFR-010 | TC-AND-20, E2E-07 | T |
| NFR-011 | TC-AND-10, TC-AND-11 | T |
| NFR-012 | TC-BE-12, TC-BE-23 | T |
| NFR-020 | E2E-10 | D |
| NFR-021 | TC-AND-21 | I |
| NFR-022 | TC-AND-22 | I |
| NFR-023 | TC-AND-24 | I |
| NFR-030 | Architecture rule: `core/*` has no Android dependency | I |
| NFR-031 | Coverage gate: 90% for `core/crypto`, 70% overall | T |
| NFR-032 | Architecture rule on layering | I |
| NFR-033 | TC-FMT-02, TC-FMT-07 | I |
| NFR-034 | TC-BE-28 | I |
| NFR-040 | TC-BE-26, TC-BE-27 | I |
| NFR-041 | TC-BE-20 | T |
| IR-001 | TC-AND-23 | I |
| IR-002 | TC-BE-28 | I |
| IR-003 | TC-AND-17 | T |
| IR-004 | TC-AF-01 | D |
| IR-005 | TC-AND-02 | D |
| DR-001 to DR-004 | TC-BE-15, TC-BE-27, TC-FMT-08 | I, T |

### 11.4 Automated traceability check

Each test method carries an annotation `@Verifies("FR-025", "SEC-019")`. A Gradle task collects the annotations, compares them with the requirement IDs parsed from `docs/01-SRS.md`, and **fails the build** if a Must requirement has no test annotation (inspection-only requirements are listed in an explicit allowlist file). The task also writes `docs/traceability-report.md`, regenerated on each build.

## 12. Stretch Requirement Test Sketches

Only executed if the features are built.

| ID | Test | Verifies |
|---|---|---|
| TC-STR-01 | Per-credential revocation: revoke one credential in a delegation; its record becomes unavailable on the next refresh while others stay | FR-039 |
| TC-STR-02 | Per-unlock approval: delegate request stays pending until the owner approves with a biometric-signed challenge; denial and timeout both fail closed | FR-060 |
| TC-STR-03 | Push notification content: notification alone cannot approve; tapping opens the app to the request details | FR-061 |
| TC-STR-04 | Chrome extension fills the demo site using the same `.identity` format and golden vector | FR-062 |

## 13. Continuous Integration Gates

| Gate | Condition |
|---|---|
| Build | All modules compile |
| Unit and property | All pass |
| Backend integration | All pass against PostgreSQL container |
| Coverage | `core/crypto` at least 90% lines; overall at least 70% |
| Architecture | No forbidden dependency; delegate modules cannot access `password` |
| Lint and style | detekt, ktlint, Android lint with no new errors |
| Secrets and dependencies | gitleaks clean; no critical dependency vulnerabilities |
| Traceability | Annotation check passes (section 11.4) |
| Nightly | 1-hour parser fuzz; instrumented tests on emulator |

## 14. Schedule and Effort Alignment

| LLD step | Tests produced |
|---|---|
| 1 Crypto | TC-CRY-01 to TC-CRY-17 |
| 2 Format | TC-FMT-01 to TC-FMT-13 |
| 3 Protocol | Signing-string vectors; serialisation round trips |
| 4 Backend | TC-BE-01 to TC-BE-30, E2E-01 to E2E-04 (JVM versions) |
| 5 to 8 Owner app | TC-AND-01 to TC-AND-16, TC-AND-21 to TC-AND-23, TC-AND-27 to TC-AND-29 |
| 9 Delegate | TC-AND-17 to TC-AND-20, TC-AND-30, E2E-05 to E2E-09 |
| 10 Autofill | TC-AF-01 to TC-AF-10 |
| 11 Audit | TC-AND-25, TC-AF-08, TC-AF-09 |
| 12 Hardening | TC-SEC-01 to TC-SEC-18, TC-PERF-01 to TC-PERF-04, E2E-10, demo rehearsal |

Rule of thumb for the semester: reserve the final two weeks for TC-SEC, performance, and rehearsals, and write the tests of each step **in the same week as the step**, not afterwards.

## 15. Test Reporting and Records

| Artefact | Content | Location |
|---|---|---|
| Automated test report | JUnit XML and HTML, coverage report | CI artefacts |
| Traceability report | Requirement to test mapping, generated | `docs/traceability-report.md` |
| Security test log | Procedure, date, device, result, evidence for each TC-SEC | `docs/security-test-log.md` |
| Fuzz report | Duration, corpus size, crashes found | `docs/fuzz-report.md` |
| Demo rehearsal log | Date, result, issues | `docs/demo-log.md` |
| Defect list | GitHub issues with severity labels | Repository |

## 16. Risks to Testing

| ID | Risk | Mitigation |
|---|---|---|
| TR-1 | Autofill is hard to automate (OI-5) | Manual scripts with recorded results; a native demo app where browsers are unreliable |
| TR-2 | Keystore behaviour differs across OEMs (AR-3) | Two physical devices from different manufacturers; Keystore property test records the hardware level |
| TR-3 | Concurrency tests are flaky | Deterministic hooks around the row lock; repeat 100 times in CI nightly |
| TR-4 | Time spent on tests competes with features | Tests written with each step; traceability gate keeps gaps visible |
| TR-5 | Fuzzing finds crashes late | Fuzz target created with the parser in step 2, run nightly from then on |

## 17. Open Issues

| # | Issue | Resolve by |
|---|---|---|
| TP-1 | Concrete device models for E-DEV1 and E-DEV2. | Week 2 |
| TP-2 | Whether Robolectric is reliable enough for Compose tests that touch `FLAG_SECURE`; otherwise those run instrumented only. | Step 7 |
| TP-3 | Who performs the E2E-10 usability session, and with how many participants (at least 3 recommended). | Step 11 |
| TP-4 | Whether to add a short threat-model review checkpoint after the backend is built, to catch mismatches before the UI is written. | Step 4 exit |
