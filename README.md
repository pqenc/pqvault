# PQVault

**English** | [中文](./README.zh-CN.md) | [日本語](./README.ja.md)

An offline-paired, single-file HTML toolkit combining **1-RTT post-quantum forward-secret handshake**, **compact `PQV2:` AES-256-GCM messaging & hidden-filename file encryption**, and **dual-mode anti-deepfake call verification (live 30s directional TOTP + context-bound challenge codes)**.

Running `pnpm pair` stamps a matched pair of standalone HTML files (`dist/alice.html` and `dist/bob.html`) sharing a freshly generated 256-bit identity key $K$ with opposite built-in directions (`A` / `B`). Deliver the peer's HTML file once offline (USB / AirDrop), then communicate freely over untrusted internet channels.

## Security Architecture (`pqvault-v2`)

All cryptographic primitives use audited, zero-dependency pure JS `@noble/*` implementations (zero `crypto.subtle` dependency, so `file://` works reliably on Safari, iOS, Android, Chrome, Firefox, and Edge):

- **1-RTT Authenticated Post-Quantum Handshake (`X-Wing` + PSK $K$)**:
  - Either party sends their HMAC-authenticated `PQVAULT HELLO` (~1.6 KB); the peer pastes it to generate a transcript-bound `PQVAULT REPLY` (~1.5 KB) and establish directional 256-bit RAM-only session keys (`keyAtoB`, `keyBtoA`) via `HKDF-SHA256(ss_xwing || K, sha256(transcript))`.
  - Opposite embedded roles (`A` vs `B`) and transcript binding eliminate reflection, forgery, and cross-session replay.
- **Compact Forward-Secret Messaging (`PQV2:...`) & Hidden-Filename Files**:
  - Once the 1-RTT handshake completes, every text message is encrypted directly with the RAM-only directional session key using `AES-256-GCM` — short messages shrink to **~65 characters** instead of ~1,580 characters while preserving full **post-quantum forward secrecy** (closing the tab wipes the session keys; even if $K$ leaks years later, past traffic cannot be decrypted).
  - Files pack `[filenameLen || UTF-8 filename || raw file bytes]` inside `AES-256-GCM`, save as random opaque names (`pqv-xxxxxxxx.enc`), and restore the sanitized original filename on decryption.
- **Dual-Mode Anti-Deepfake Call Verification**:
  - **Live 30s Directional TOTP** (visible immediately on open): displays ticking `A → B` and `B → A` 6-digit codes for instant anti-AI voice/video call checks with built-in anti-reflection.
  - **Context-Bound Challenge Mode** (anti-relay): enter any agreed random digits or transaction summary (e.g. `"50000-8841"`) to bind both directional 6-digit codes to that exact matter, defeating zero-delay two-way relay attacks.
- **Browser Hardening**: Strict CSP `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`, zero `localStorage` / `Cookie`, race-free debounced sync, built-in EN/ZH/JA UI, and automatic dark/light theme.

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
