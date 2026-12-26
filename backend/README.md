# backend

The Keystone **Authority**: a Ktor service with PostgreSQL. It holds delegation policy and one of the two key shares of each file. It never receives credentials, the vault key, the file share, or the full file key.

- API contract: `docs/api/openapi.yaml`
- Design: `HLD.md` section 5.2, `LLD.md` section 12
- Schema (PostgreSQL DDL): `LLD.md` section 12.2

Configuration comes from environment variables. The process refuses to start without them:

| Variable | Meaning |
|---|---|
| `KEYSTONE_DATA_KEY` | 32-byte key, Base64url, encrypts authority shares at rest |
| `KEYSTONE_PEPPER` | 32-byte value, Base64url, keys the pairing-code hash |

Never commit real values. Use a local `.env` (ignored by git) based on `.env.example` once it exists.

Status: not started (LLD section 15, step 4).
