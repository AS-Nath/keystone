# Keystone: Vision and Scope

| Field | Value |
|---|---|
| Document ID | KS-DOC-00 |
| Version | 0.1 (draft) |
| Status | Draft for review |
| Author | Aditya Shankar Nath |
| Course | Software Engineering |

---

## 1. Problem Statement

Many people entrust their digital identity to a family member. A parent manages a child's accounts. An adult child eventually manages an ageing parent's email, banking, and government portals. Today this is done by sharing passwords directly: on paper, in chat, or in a shared cloud note.

This creates three problems:

1. **Loss of control.** Once a password is shared, the owner cannot take it back. They can only change it and hope the delegate has not copied it.
2. **Loss of secrecy.** The delegate sees the password in plaintext and can reuse it, leak it, or lose it.
3. **No accountability.** There is no record of who used which account and when.

Existing password managers share *vaults* (the delegate sees everything), or rely on cloud sync that places the user's trust in a third-party server. None offers the combination wanted here: **a delegate who can *use* credentials without being given them, under owner-controlled and revocable terms.**

## 2. Vision

> Keystone lets people delegate the *use* of their digital identities without surrendering *ownership* of those identities.

The owner stays in control from a phone. The delegate gets the ability to sign in, not the ability to read.

## 3. Product Concept

- The owner creates an encrypted **vault** on their Android phone.
- The owner exports a **`.identity` file**: an encrypted container holding all, or a chosen subset, of the vault's credentials.
- The owner shares the file with a **delegate**.
- The delegate imports it into Keystone, which fills passwords into login fields (masked, never displayed) after obtaining a short-lived key release from the **Authority** service.
- The owner can **revoke** access at any time (the kill switch), or set it to expire automatically.

The Authority service never stores credentials. It holds only one half of the key material and the delegation policy.

## 4. Stakeholders

| Stakeholder | Interest | Influence |
|---|---|---|
| Identity Owner | Keeps control; wants to delegate safely | High |
| Delegate (trusted family member or friend) | Needs to log in on the owner's behalf with minimal friction; may be technically inexperienced | High |
| Successor (pre-designated heir) | Assumes control if the owner is incapacitated | Medium |
| Course instructor / evaluators | Evidence of sound SE practice | High |
| Account providers (banks, email) | Their login pages are the integration target; no direct involvement | Low |

## 5. Business Objectives and Success Criteria

| ID | Objective | Measure of success |
|---|---|---|
| BO-1 | Enable delegated use of credentials without plaintext disclosure to the delegate in normal use | Demo: delegate signs in to a test site with no plaintext password visible in the UI |
| BO-2 | Make revocation meaningful | Demo: after kill switch, the delegate's next unlock attempt fails |
| BO-3 | Keep the server unable to read credentials | Test: full server database dump contains no data from which credentials can be recovered |
| BO-4 | Support limited sharing | Demo: a subset file containing 2 of 10 credentials cannot decrypt the other 8 |
| BO-5 | Deliver a documented, traceable engineering artefact | Every requirement has an ID, a design reference, and a test |

## 6. Scope

### 6.1 In scope (MVP)

- Android owner application (Kotlin, Jetpack Compose).
- Local encrypted vault: create, read, update, delete credentials.
- Export and import of `.identity` files, including subset export.
- Authority backend: user and device registration, delegations, key-share release, revocation, audit log.
- Time-limited delegations.
- Kill switch (revoke one delegate or all).
- Biometric-protected owner actions.
- Delegate client on Android using the Autofill framework.
- Audit history visible to the owner.
- A purpose-built demo login site (never real accounts).

### 6.2 Stretch goals

- Owner approval of individual unlock requests via biometric-signed challenge.
- FCM push notifications for approval requests.
- Chrome (Manifest V3) extension as a desktop delegate client.
- Per-credential selective revocation.

### 6.3 Out of scope

- Succession and inheritance workflows (documented as future work).
- iOS client.
- Support for real banking or government accounts in the prototype.
- Defence against a fully privileged, malicious delegate with unrestricted control of their own device (see Section 8).
- Passkey and OAuth delegation (noted as a better alternative where available).
- Production deployment, scaling, and compliance certification.

## 7. Key Design Principle: Split-Key Revocation

A fully offline encrypted file cannot be revoked, because anyone holding the file and its key can decrypt it forever. Keystone therefore makes the file **insufficient on its own**:

- The vault key is derived from **two parts**: one stored inside the `.identity` file (wrapped for the delegate), and one held by the **Authority**.
- To unlock, the delegate's client must obtain the Authority's part through an authenticated, short-lived request.
- Revocation means the Authority stops releasing its part.
- The Authority alone cannot decrypt anything, since it holds only half.

The residual limit: if a delegate obtained a key release *before* revocation and saved the decrypted material, revocation cannot undo that. Short key-release lifetimes and re-fetch intervals bound this window. The full analysis belongs in the threat model.

## 8. Assumptions, Constraints, and Honest Limits

**Assumptions**

- A1. The owner's phone is not compromised and has a screen lock configured.
- A2. The owner chooses a strong master password.
- A3. The delegate is *trusted but not technically privileged to be a threat*: they are a family member, not an attacker.
- A4. The Authority has network availability when a delegate unlocks.

**Constraints**

- C1. Android (API 31+) native, Kotlin.
- C2. Semester-length timeline; one primary developer.
- C3. Only standard, audited cryptographic primitives. No custom cryptography.

**Honest security claim**

Keystone claims to prevent *accidental disclosure and casual viewing or copying* by a delegate, and to make *revocation effective for future access*. It does **not** claim to stop a technically capable, malicious delegate from extracting a credential at the moment of use. Software running on a device the attacker controls cannot guarantee that. This distinction is stated in the SRS and threat model.

## 9. Risks (Initial)

| ID | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R1 | Scope too large for the semester | High | High | Strict MVP; stretch goals ordered |
| R2 | Cryptographic implementation errors | Medium | High | Vetted libraries, test vectors, tamper tests |
| R3 | Autofill framework quirks across Android versions | Medium | Medium | Target a narrow API range; demo on one device |
| R4 | Authority availability blocks delegates | Medium | Medium | Short cache window; clear offline error handling |
| R5 | Misleading security claims | Medium | High | Explicit threat model and honest-limits statement |

## 10. Glossary

| Term | Definition |
|---|---|
| Owner | The person whose credentials are stored and who controls delegation |
| Delegate | A person authorised by the owner to use selected credentials |
| Successor | A pre-designated person who may assume ownership under defined conditions (future work) |
| Vault | The owner's complete encrypted credential store |
| `.identity` file | An encrypted, portable container holding all or a subset of a vault |
| Authority | The backend service that holds key shares and delegation policy but never credentials |
| Key share | One of two parts from which the vault key is reconstructed |
| Delegation | An owner-granted, policy-bound permission for one delegate to use one `.identity` file |
| Kill switch | The owner action that revokes one or all delegations |
