# Keystone

**Delegate the use of a digital identity without surrendering ownership of it.**

Keystone is an Android-first, privacy-focused credential delegation system. It is designed for situations where someone needs to sign in to another person's account—for example, a family member helping a parent—without being handed the underlying password.

The identity owner keeps the credentials in an encrypted vault and grants a delegate narrowly scoped, time-bound access. The delegate uses Android Autofill; credentials are not intentionally displayed to them. The owner can revoke a delegation through a server-backed **kill switch**.

> **Project status:** Design and specification stage. The repository documentation describes the proposed architecture and requirements; do not assume that every component is implemented or production-ready. Update this status as implementation milestones are completed.

## The problem

Conventional password sharing has three shortcomings:

- **Loss of control:** once a password has been shared, the owner cannot reliably take it back.
- **Loss of secrecy:** the delegate receives the password in plaintext and can copy or reuse it.
- **No accountability:** the owner has little visibility into when delegated access is used.

Keystone aims to separate the ability to *use* a credential from the ability to *read* it.

## How Keystone is designed to work

1. **Create a vault.** The owner stores credentials in a locally encrypted vault on an Android device.
2. **Choose what to share.** The owner exports all or selected credentials into a signed, encrypted `.identity` file.
3. **Grant a delegation.** The owner creates a policy-bound delegation for a specific delegate and device. A short-lived pairing code is used during import.
4. **Import and unlock.** The delegate imports the file. When access is needed, Keystone authenticates the device and obtains a short-lived key share from the Authority.
5. **Use, don't reveal.** The Android Autofill service offers matching entries and fills the selected login fields. The password is not shown as a normal UI value.
6. **Revoke access.** The owner can revoke one delegation or all delegations. The Authority stops releasing its share and destroys the stored share for that delegation.

## The split-key design

A `.identity` file is deliberately insufficient to decrypt its contents by itself.

The file key is derived from two independent shares:

- A **file share**, carried in the encrypted `.identity` file and wrapped for the delegate's registered device.
- An **Authority share**, held by the backend and released only after an authenticated, policy-compliant unlock request.

The Authority stores no credentials and does not receive the file's credential contents. It holds only the share and delegation metadata required by the protocol. Revocation prevents *future* releases of the Authority share.

This design makes revocation meaningful, but it cannot undo access that has already occurred. A delegate who obtains plaintext while using a credential may be able to extract or record it on a device they control.

## Security and privacy principles

- Use established cryptographic primitives and vetted libraries; do not invent cryptographic algorithms.
- Keep credentials and decrypted key material off the Authority.
- Bind sensitive operations to registered device keys and fresh, single-use challenges.
- Keep key material in memory only for the required session and clear it on lock or expiry, on a best-effort basis.
- Fail closed when the Authority is unavailable or a delegation is no longer valid.
- Minimise server-side data and keep secrets out of logs, backups, and analytics.
- Make the threat model and residual risks explicit.

### Honest security limits

Keystone is intended to prevent accidental disclosure and casual viewing or copying during normal use, and to make revocation effective for future access. It **does not** claim to prevent a technically capable, malicious delegate from extracting a credential at the moment of use on a device they control. Revocation also cannot erase information a delegate has already captured.

The prototype is not intended for real banking or government accounts, and it is not a production-certified password manager. See the [threat model](docs/02-threat-model.md) and [vision and scope](docs/00-vision-scope.md) for assumptions, exclusions, and risks.

## Planned technology stack

| Area | Planned technology |
|---|---|
| Android application | Kotlin, Android API 31+, Jetpack Compose, Material 3 |
| App architecture | MVVM, clean layering, unidirectional UI state |
| Dependency injection | Hilt |
| Local persistence | Room; encrypted credential records |
| Device security | Android Keystore, AndroidX Biometric |
| Cryptography | Argon2id, AES-GCM, HKDF, P-256 ECDH/ECDSA, vetted libraries |
| Shared JVM modules | Kotlin/JVM |
| Authority backend | Ktor (Kotlin) |
| Server database | PostgreSQL |
| Android networking | Retrofit, OkHttp, kotlinx.serialization |
| Background work | WorkManager |
| Development environment | Docker Compose |
| CI | GitHub Actions |
| API specification | OpenAPI |

The exact library choices and versions are to be pinned in the Gradle version catalog and confirmed during implementation spikes. See [HLD](docs/HLD.md), [LLD](docs/LLD.md), and [cryptographic design](docs/03-crypto-design.md).

## Repository layout

```text
keystone/
├── .github/
│   └── workflows/                 # CI workflows
├── android/
│   ├── app/                       # Application entry point and navigation
│   ├── core-database/             # Room entities, DAOs, migrations
│   ├── core-domain/               # Domain models, repositories, use cases
│   ├── core-network/              # Authority API client
│   ├── core-security/             # Keystore, biometrics, platform hardening
│   ├── feature-auth/              # Account and device registration
│   ├── feature-autofill/          # Android Autofill service
│   ├── feature-audit/             # Owner audit history
│   ├── feature-credentials/       # Credential CRUD and search
│   ├── feature-delegation/        # Export, pairing, delegation management
│   ├── feature-unlock/            # Delegate unlock flow
│   └── feature-vault/             # Vault creation and management
├── backend/
│   └── authority/                 # Ktor Authority service
├── core/
│   ├── crypto/                    # Pure Kotlin/JVM cryptographic abstractions
│   ├── identity-format/           # .identity parser and builder
│   └── protocol/                  # Shared DTOs and signing-string builders
├── demo-site/                     # Purpose-built test login target
├── docs/
│   ├── 00-vision-scope.md
│   ├── 01-SRS.md
│   ├── 02-threat-model.md
│   ├── 03-crypto-design.md
│   ├── 04-identity-format.md
│   ├── 05-test-plan.md
│   ├── HLD.md
│   └── LLD.md
├── gradle/
│   └── libs.versions.toml         # Centralised, pinned dependency versions
├── .gitignore
├── README.md
├── build.gradle.kts
├── compose.yaml                   # Local Authority + PostgreSQL + demo site
└── settings.gradle.kts
```

The `core/` modules are pure Kotlin/JVM and must not depend on Android. Android features depend on `android/core-domain`; the backend may depend on shared `core/` modules. The detailed dependency rules are documented in the [LLD](docs/LLD.md).

## Getting started

The implementation is not yet scaffolded in this repository. Once the Gradle modules and services have been added, the intended local development workflow is:

1. Install a compatible JDK, Android Studio/Android SDK, and Docker.
2. Clone the repository.
3. Start the local backend dependencies with Docker Compose.
4. Configure the Authority base URL and development TLS trust for the Android debug build.
5. Build and test the shared JVM modules, backend, and Android app.

Example commands (these become usable as the corresponding files and tasks are implemented):

```bash
git clone https://github.com/<your-username>/keystone.git
cd keystone

# Start local infrastructure (once compose.yaml exists)
docker compose up --build

# Build and test (once Gradle project files exist)
./gradlew build
./gradlew test
```

Do not use production credentials or real banking/government accounts with the prototype. Use only synthetic accounts on the purpose-built demo site.

## Testing strategy

The planned test strategy includes:

- Unit tests for cryptographic primitives, key handling, format parsing, state transitions, and matching rules.
- Property-based and fuzz tests for `.identity` parsing and round-trip behaviour.
- Backend integration tests against PostgreSQL, including replay, authorisation, expiry, rate-limit, and revoke/unlock race cases.
- Android instrumented tests for Keystore, biometrics, Room, lifecycle locking, backup exclusions, and Autofill.
- Security tests mapped to the threat model.
- End-to-end demonstration of vault creation, export, import, unlock, Autofill, revocation, and denied subsequent access.

The [test plan](docs/05-test-plan.md) contains the test cases and requirements traceability.

## Project documentation

| Document | Purpose |
|---|---|
| [Vision and Scope](docs/00-vision-scope.md) | Problem, product vision, scope, assumptions, and honest limits |
| [Software Requirements Specification](docs/01-SRS.md) | Functional and non-functional requirements |
| [Threat Model](docs/02-threat-model.md) | Assets, threats, mitigations, and accepted risks |
| [Cryptographic Design](docs/03-crypto-design.md) | Key hierarchy, primitives, and delegation protocol |
| [`.identity` Format](docs/04-identity-format.md) | Portable identity-file format and validation rules |
| [High-Level Design](docs/HLD.md) | System architecture, data model, API, and technology choices |
| [Low-Level Design](docs/LLD.md) | Modules, interfaces, algorithms, and implementation details |
| [Test Plan](docs/05-test-plan.md) | Verification strategy, test cases, and traceability |

## Roadmap

The implementation sequence follows the low-level design and prioritises a verifiable protocol before the full Android experience:

- [ ] Confirm cryptographic library choices and validate platform support.
- [ ] Implement shared crypto and `.identity` format modules with known-answer and property tests.
- [ ] Implement shared protocol DTOs and signing rules.
- [ ] Implement the Authority service and PostgreSQL persistence.
- [ ] Demonstrate the create → redeem → unlock → revoke protocol in JVM tests.
- [ ] Implement Android Keystore and biometric integration.
- [ ] Implement encrypted local vault and credential management.
- [ ] Implement `.identity` export/import and delegation management.
- [ ] Implement Android Autofill and the demo login target.
- [ ] Complete security, integration, and end-to-end tests.

Update this checklist as work is completed; do not mark a milestone complete until its acceptance criteria are met.

## Contributing

This is a course project and the design documents are currently drafts. Before contributing:

1. Read the vision and scope.
2. Review the SRS and threat model before changing security-sensitive behaviour.
3. Update the relevant design documents and tests when requirements or protocol behaviour change.
4. Never commit credentials, private keys, server data keys, pairing codes, real user data, or production secrets.
5. Do not introduce custom cryptographic primitives or log sensitive values.

For security-sensitive issues, avoid publishing exploit details or secrets in public issue reports. Contact the project maintainer privately.

## License

No licence has been selected yet. Until a licence is added, the default copyright rules apply and reuse is not automatically permitted.
