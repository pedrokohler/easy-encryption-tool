## Easy Encryption Tool

Use the [live version](https://pedrokohler.github.io/easy-encryption-tool/) of this tool to generate an encrypted message and decrypt it later.

All encryption runs entirely in your browser (no servers, no network), so you can also save the built HTML file and use it fully offline.

### What’s New

- New messages use the **v2** format: AES-256-GCM with a key derived from your passphrase by PBKDF2-HMAC-SHA-512 (600,000 iterations, random 16-byte salt).
- The iteration count is stored in each message, so it can be raised later without breaking messages you already have.
- The message header (version, iterations, salt, IV) is authenticated together with the ciphertext, so any change to it is detected.
- Decrypting a message in an older format (v1 or the original AES-CBC format) shows a button to re-encrypt it in the current format.
- Password strength meter: see real-time feedback while typing your secret.

### Message Formats

| Format | Looks like | Encryption | Key from passphrase | Status |
| --- | --- | --- | --- | --- |
| v2 | `v2:<iterations>:<b64 salt>:<b64 iv>:<b64 ciphertext>` | AES-256-GCM | PBKDF2-HMAC-SHA-512, iterations in the message | Current |
| v1 | `v1:<b64 salt>:<b64 iv>:<b64 ciphertext>` | AES-256-GCM | PBKDF2-HMAC-SHA-256, 200,000 iterations | Decrypt only |
| Legacy | `<b64 IV>:<b64 ciphertext>` | AES-128-CBC, no tamper check | None: the secret is the key, exactly 16 bytes (UTF-8) | Decrypt only |

Re-encrypt older messages when you can: the legacy format in particular is only as strong as a 16-character secret, with no key stretching.

### Post-Quantum Status

In December 2026 NSA [advised](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) an immediate move to post-quantum cryptography. That move replaces public-key algorithms (RSA, Diffie-Hellman, elliptic curves) used for key exchange and signatures, which a large quantum computer could break.

This tool uses no public-key cryptography. The v2 format is built from AES with 256-bit keys and SHA-512 (inside PBKDF2), both on NSA's CNSA 2.0 list of algorithms approved for the post-quantum era. So messages in the v2 format need no post-quantum migration. As before, the strength of a message rests on the strength of your passphrase.

### Offline Use

- Build once, then open `dist/index.html` directly in your browser without any network. You can save or share that single file and it will work offline.

### Development (Vite)

- Install deps: `npm install`
- Start dev server: `npm run dev`
- Run the tests: `npm test`
- Typecheck: `npm run typecheck`

### Build a Single HTML File

- Build: `npm run build`
- Output: `dist/index.html` (JS and CSS inlined via `vite-plugin-singlefile`)

### Notes on Security

- AES-GCM provides authenticated encryption (confidentiality + integrity). PBKDF2 derives a strong key from your passphrase using a random salt and many iterations.
- Passphrases with higher entropy are stronger. Avoid short or common phrases.
- The tool never sends your data anywhere; everything happens locally in the browser.
