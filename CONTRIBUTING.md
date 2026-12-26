# Contributing to Keystone

This is primarily a single-author coursework project, but the workflow below keeps the work traceable and reviewable, and it works for collaborators too.

## Principles

1. **Docs first, code second.** Behaviour is specified in `docs/` before it is implemented. A change that alters behaviour updates the relevant document **in the same pull request**.
2. **Everything traces to a requirement.** Requirement IDs (`FR-xxx`, `SEC-xxx`, `NFR-xxx`) from `docs/01-SRS.md` appear in commit messages, pull requests, and test annotations.
3. **Security properties are tested.** A change to cryptographic, authentication, or revocation code needs a negative test as well as a positive one.
4. **Secrets never leave memory.** No secrets in logs, prints, the clipboard, crash reports, or the repository.

## Workflow

- `main` is always releasable and protected: changes arrive by pull request with passing checks.
- Work on short-lived branches named `type/short-description`, for example `feat/identity-file-parser`, `fix/challenge-replay`, `docs/threat-model-update`.
- Keep pull requests small and focused. One logical change each.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```text
feat(core-crypto): add HKDF-SHA256 wrapper (SEC-016)
fix(authority): consume challenge before signature check (SEC-009)
docs(threat-model): resolve OI-4 lost delegate device
test(format): fuzz parser section lengths (FR-025)
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`.
Scopes follow module names: `core-crypto`, `identity-format`, `protocol`, `authority`, `android-app`, `feature-*`, `docs`.

## Pull request checklist

The pull request template asks for the following:

- requirement IDs addressed
- documents updated (SRS, HLD, LLD, ADR, OpenAPI, test plan)
- tests added or updated, with `@Verifies("...")` annotations
- no secrets or canary values logged (run the canary scan for flows you touched)
- a new ADR if a significant architectural decision was made or changed

## Architecture decision records

Significant decisions are recorded in `docs/adr/` using `0000-template.md`. An accepted ADR is not edited to change its decision: write a new ADR that supersedes it.

## Code style

- Kotlin official style, enforced by ktlint and detekt (configuration lands with the first Gradle commit).
- `core/*` modules must not import Android or application modules. CI checks this.
- Secrets are held in `SecretBytes`, never in `String`.
- Prefer sealed result types for expected failures over exceptions.
- Delegate-mode modules must not reference a credential's password. The architecture test enforces it.

## Running checks locally

Documentation:

```bash
npx markdownlint-cli2 "**/*.md" "#node_modules"
npx @redocly/cli lint docs/api/openapi.yaml
```

Code checks (available once the Gradle build exists):

```bash
./gradlew check
```

## Adding a requirement

1. Add the requirement to `docs/01-SRS.md` with a new ID. Never reuse an ID.
2. Update the traceability tables in `docs/05-test-plan.md`.
3. Update design documents as needed.
4. Implement, test, and annotate.
