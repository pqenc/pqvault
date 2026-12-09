# PQVault

**English** | [中文](./README.zh-CN.md) | [日本語](./README.ja.md)

An offline-paired, single-file HTML toolkit for **post-quantum forward-secret text & file encryption** and **context-bound anti-deepfake call verification**.

Running `pnpm pair` stamps a matched pair of standalone HTML files (`dist/alice.html` and `dist/bob.html`) sharing a freshly generated 256-bit identity key $K$ with opposite built-in directions (`A` / `B`). Deliver the peer's HTML file once offline (USB / AirDrop), then communicate freely over untrusted internet channels.

## Security Architecture (`pqvault-v1`)

All cryptographic primitives use audited, zero-dependency pure JS `@noble/*` implementations (zero `crypto.subtle` dependency, so `file://` works reliably on Safari, iOS, Android, Chrome, Firefox, and Edge):

- **Long-Term Identity Key $K$ (256-bit PSK) — Authentication Only**:
  - Baked into each paired HTML with opposite role directions (`A` vs `B`) to eliminate reflection attacks.
  - Authenticates each session's ephemeral public key via directional `HMAC-SHA256` (`PQVAULT KEY`).
- **Ephemeral Post-Quantum Keys (`X-Wing`: `X25519 + ML-KEM-768`) — Forward Secrecy**:
  - Generated fresh in RAM on every page open (non-exportable, wiped on tab close or key rotation).
  - Every text message and file mixes both the ephemeral `X-Wing` shared secret and $K$ via `HKDF-SHA256` (`ss_xwing || K`, bound to KEM ciphertext, recipient key, direction, and payload kind), then encrypts with `AES-256-GCM` authenticating the full header as AAD.
  - Even if one of the paired HTML files (and $K$) leaks years later, past messages and `.enc` files **cannot be decrypted** because the ephemeral X-Wing private keys were destroyed when the browser tab closed.
- **Encrypted File Packaging with Hidden Filenames**:
  - Packs `[filenameLen || UTF-8 filename || raw file bytes]` inside `AES-256-GCM` and saves as an opaque random filename (`pqv-xxxxxxxx.enc`).
  - Decryption verifies authenticity and restores the exact original filename (sanitized against path traversal).
- **Context-Bound Call Verification (Anti-AI Deepfake & Anti-Relay)**:
  - **Session Code**: 6-digit `HMAC-SHA256(K, pkA || pkB)` binding both ephemeral public keys.
  - **Challenge / Matter Code**: Enter any agreed random digits or action summary (e.g. `"50000-8841"`) to generate directional 6-digit codes (`A → B` and `B → A`), defeating AI voice/video cloning, reflection, and zero-delay relay attacks.
- **Browser Hardening**: Strict CSP `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`, zero `localStorage` / `Cookie`, race-free debounced bidirectional text sync, built-in EN/ZH/JA UI, and automatic dark/light theme.

## Quick Start

Requirements: Node `>= 26`, pnpm `>= 12`.

```bash
pnpm install
pnpm test       # Run unit tests
pnpm typecheck  # TypeScript type checking

# Generate a paired offline bundle (default: dist/alice.html + dist/bob.html)
pnpm pair

# Custom names and output directory
pnpm pair -- --a Alice --b Bob --out ./my-pair
```

> **Important Security Notice**: The generated paired `.html` files contain your shared 256-bit identity key $K$. Deliver the peer's copy offline (USB / AirDrop) and store it locally — **never upload or sync the paired HTML files to cloud drives (iCloud, OneDrive, Google Drive, etc.)**.
