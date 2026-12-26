# ADR-002: Android Autofill as the MVP delegate client; Chrome extension deferred

| Field | Value |
|---|---|
| Status | Accepted (subject to the week-2 autofill spike, OI-5) |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-045 to FR-047, FR-062, OI-5, AR-1; HLD section 10; LLD section 10 |

## Context

The delegate needs a way to use credentials without reading them (FR-045, FR-046). Two options were discussed: a Chrome Manifest V3 extension for a desktop computer, or the Android Autofill framework on a phone. The project is phone-first, native Kotlin, and has one developer and one semester.

## Decision

The MVP delegate client is the **Android Autofill service** inside the same app. A Chrome extension is a stretch goal (FR-062). The demonstration target is a purpose-built fake bank and email login, never real accounts.

## Alternatives Considered

- **Chrome MV3 extension first.** Rejected for the MVP: second language and toolchain, a second implementation of the crypto and format libraries (WebCrypto), and the extension must hold plaintext in page context, which is harder to protect than an OS autofill dataset.
- **Both in parallel.** Rejected: doubles the delegate-side work and testing.
- **Clipboard-based copy and paste.** Rejected: leaks to other apps and clipboard history; conflicts with FR-046.

## Consequences

- Positive: reuses `core-crypto` and `core-identity-format` directly; keeps one language; fits the phone-first goal; the OS mediates which app receives the fill.
- Negative: browser support for Autofill varies; web matching depends on the browser reporting the domain honestly (hence the browser allow-list in LLD 10.3).
- Fallback: if the spike shows that browser autofill is unreliable, the demo targets a native demo app instead, with no change to the architecture.
- The file format stays client-independent (FR-027), so a desktop client can be added later.
