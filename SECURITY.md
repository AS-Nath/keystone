# Security Policy

## Project status

Keystone is an academic software-engineering project. It is a **prototype for learning and demonstration**, not a product audited for protecting real accounts. Please do not use it to store or share credentials for real banking, email, or government accounts.

## Reporting a vulnerability

If you find a security problem in the design or code, please report it **privately** through GitHub's "Report a vulnerability" feature on the Security tab of this repository (private vulnerability reporting). Please do not open a public issue for a vulnerability.

Include, where you can:

- the affected document or component (for example `docs/03-crypto-design.md` or `core/crypto`)
- the steps to reproduce, or the reasoning behind a design flaw
- the impact you expect

You can expect an acknowledgement within 7 days. As this is a student project, fixes are made on a best-effort basis.

## Scope

In scope:

- flaws in the cryptographic design, the `.identity` format, or the delegation and revocation protocol
- code that leaks secrets (logs, backups, clipboard, network)
- authentication or authorisation bypass in the Authority API
- parser crashes or memory exhaustion triggered by crafted `.identity` files

Out of scope:

- attacks that need full control of the delegate's device while a credential is being filled. This limit is documented and accepted (`docs/02-threat-model.md`, section 8)
- denial of service against the demonstration server
- social engineering of project members

## Known and accepted limits

The honest security claim of the project is stated in `docs/00-vision-scope.md` section 8 and `docs/02-threat-model.md` section 8. In short, Keystone aims to prevent accidental disclosure and casual copying by a delegate and to make revocation effective for future access. It does not claim to stop a technically capable, malicious delegate from extracting a credential at the moment it is used.

## Secrets in this repository

No real secrets belong in this repository. Test keys and vectors under `docs/test-vectors/` are for testing only. A secret-scanning job runs in CI. If you spot a committed secret, report it using the process above.
