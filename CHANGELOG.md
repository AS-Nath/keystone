# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/) once code is released.

## [Unreleased]

### Added

- Vision and scope document (`docs/00-vision-scope.md`).
- Software Requirements Specification v0.4 (`docs/01-SRS.md`).
- Threat model v0.2 (`docs/02-threat-model.md`).
- Cryptographic design v0.2 (`docs/03-crypto-design.md`).
- `.identity` file format specification v1.0 (`docs/04-identity-format.md`).
- High-level design v0.3 (`HLD.md`) and low-level design v0.2 (`LLD.md`).
- Test plan with requirements traceability (`docs/05-test-plan.md`).
- Authority API specification in OpenAPI 3.0 (`docs/api/openapi.yaml`).
- Architecture decision records ADR-001 to ADR-013 (`docs/adr/`).
- Repository scaffolding: licence, contribution guide, security policy, CI workflows, issue and pull request templates.
- Gradle build and the `core/crypto` library with known-answer tests and a 90% line coverage gate.
- The `core/identity-format` builder, parser and record payloads, with a golden test vector.
- Record passwords are stored outside the JSON so that they can be wiped (ADR-015).
- The `core/protocol` library: API types, signed messages and reference vectors (ADR-016).

### Notes

- Next: the Authority backend (LLD section 15).
