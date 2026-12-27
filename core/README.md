# core

Pure Kotlin/JVM libraries with no Android dependencies. They are shared by the Android app and the Authority backend so both sides always agree on byte layouts and signed strings.

| Module | Purpose | Spec |
|---|---|---|
| `crypto/` | Argon2id, AES-256-GCM, HKDF, ECIES, key splitting, record cipher, `SecretBytes` | `docs/03-crypto-design.md`, `LLD.md` section 3 |
| `identity-format/` | Strict parser and builder for `.identity` files | `docs/04-identity-format.md`, `LLD.md` section 5 |
| `protocol/` | API DTOs and canonical signing strings | `docs/api/openapi.yaml`, `LLD.md` section 6 |

Status: `crypto/` is implemented (LLD section 15, step 1). `identity-format/` is implemented (step 2). `protocol/` is implemented (step 3).

Rule: nothing in `core/` may import `android.*` or any application module. CI enforces this.
