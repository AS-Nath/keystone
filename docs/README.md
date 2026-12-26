# Documentation index

Read in this order. Each document builds on the previous ones.

| # | Document | What it answers |
|---|---|---|
| 00 | [Vision and scope](00-vision-scope.md) | Why Keystone exists, who it is for, what is in and out of scope, and the honest security claim |
| 01 | [Software Requirements Specification](01-SRS.md) | What the system shall do: use cases and numbered functional, security, and non-functional requirements |
| 02 | [Threat model](02-threat-model.md) | What is protected, from whom, STRIDE analysis, and the attack and mitigation table |
| 03 | [Cryptographic design](03-crypto-design.md) | Key hierarchy, split-key revocation, protocols, parameters |
| 04 | [`.identity` file format](04-identity-format.md) | Byte-level layout, parsing rules, versioning |
| - | [High-level design](../HLD.md) | Components, deployment, data, interfaces, technology choices |
| - | [Low-level design](../LLD.md) | Types, algorithms, schemas, error handling, implementation order |
| 05 | [Test plan](05-test-plan.md) | How every requirement is verified, with the traceability matrix |
| - | [API specification](api/openapi.yaml) | The Authority's HTTP contract (OpenAPI 3.0) |
| - | [Architecture decision records](adr/README.md) | Why the key decisions were made |

Requirement IDs (`FR-`, `SEC-`, `NFR-`, `IR-`, `DR-`) are defined in the SRS and used everywhere else.
