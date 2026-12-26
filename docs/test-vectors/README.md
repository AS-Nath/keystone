# Test vectors

Reference data for the cryptographic and format tests. **Test use only.**

Planned contents (created with the first implementation milestone):

| File | Purpose |
|---|---|
| `reference.identity` | A golden `.identity` file built with fixed test keys (TC-FMT-02) |
| `reference.json` | The fixed keys, shares, nonces, expected hashes, and decrypted payloads for that file |
| `signing-strings.json` | Expected canonical signed messages for auth, unlock, and operation requests |

The `.gitignore` excludes `*.identity` everywhere except this folder. Never place a real file here.
