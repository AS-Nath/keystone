# Test vectors

Reference data for the cryptographic and format tests. **Test use only.**

Contents (`signing-strings.json` arrives with `core/protocol`):

| File | Purpose |
|---|---|
| `reference.identity` | A golden `.identity` file built with fixed test keys (TC-FMT-02) |
| `reference.json` | The test keys, authority share, file hash and expected record plaintexts (hex) for that file |
| `signing-strings.json` | Expected canonical signed messages for auth, unlock, and operation requests |

Regenerating the file changes the format contract, so do it only with a format version change.

The `.gitignore` excludes `*.identity` everywhere except this folder. Never place a real file here.
