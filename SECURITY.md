# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| 0.1.x   | Security fixes |

## Security Architecture & Guarantees

VaultDesk is designed as a zero-daemon, local-first encrypted personal vault:

- **Authenticated Encryption at Rest**:
  - Key wrapping uses **Argon2id** (with hardened memory/time cost parameters) to derive a key-encryption key (KEK) from the user passphrase.
  - A random 256-bit Data Encryption Key (DEK) is wrapped in `vault.key.json` and split via **HKDF-SHA256** into domain-separated subkeys (`k_db`, `k_blob`, `k_id`, `k_audit`).
  - All stored documents and SQLite snapshots are sealed with **AES-256-GCM** using structured Additional Authenticated Data (AAD) and atomic `0600` file replacements.
- **Zero Plaintext Persistence**:
  - The SQLite + FTS5 database runs strictly in RAM (`:memory:` via `deserialize` / `serialize(name="main")`) and is never written unencrypted to disk.
  - Core dumps are disabled at CLI startup (`RLIMIT_CORE = 0`).
- **Tamper-Evident Audit Chain**:
  - Mutations append HMAC-SHA256 chained records to `audit.jsonl`, cross-pinned inside each sealed snapshot header.
- **Sandboxed Document Ingestion**:
  - Untrusted PDF extraction (`pdftotext`) runs inside an isolated `bwrap` + `prlimit` sandbox (`--unshare-all`, `--ro-bind`, `--die-with-parent`, new session, strict byte and timeout caps).
  - CSV/OFX/Markdown ingestion neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) on export and avoids XML external entity expansion.
- **Hardened Local Web UI**:
  - Binds strictly to `127.0.0.1` on an ephemeral port (by default).
  - Requires a single-use launch token (`/auth/launch?token=...`) exchanged for an `HttpOnly`, `SameSite=Strict` session cookie and per-session RAM-only `X-CSRF-Token`.
  - Enforces exact `Host` and `Origin` port validation, strict upload size caps, and a locked-down CSP (`default-src 'none'`, zero `innerHTML`, zero inline scripts/styles).
  - Supports instant session invalidation via `POST /api/session/lock`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately via GitHub Security Advisories on the repository (`Security` -> `Advisories` -> `Report a vulnerability`), including:

1. Affected component or file path.
2. Reproduction steps or a minimal proof-of-concept.
3. Expected vs. observed impact (confidentiality, integrity, sandbox escape, XSS/CSRF).

You can expect an initial acknowledgment within 72 hours and a coordinated fix before public disclosure.
