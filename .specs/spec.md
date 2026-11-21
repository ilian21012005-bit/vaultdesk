# VaultDesk — Specification

## Goal
Local-first, zero-daemon personal document vault and financial/deadline tracker for Linux (7.6 GiB RAM, 0 EUR budget, 0 MB idle RAM).

## Non-Goals
- No background daemon, cloud sync, multi-user auth, OCR, or browser extension.
- No plaintext database pages, SQLite WAL/SHM files, or unencrypted document copies on disk.

## Architecture & Module Boundaries
- `src/vaultdesk/domain/`: Pure domain types & logic (zero I/O): `Money` (exact int cents + ISO-4217 via `Decimal`), `Deadline`, `LedgerEntry`, deterministic deadline/amount extractor, FTS5 query sanitizer, CSV formula neutralizer.
- `src/vaultdesk/crypto/`: PyCA `cryptography >= 44` (`Argon2id` KDF wrapping random 256-bit DEK, `HKDF-SHA256` subkeys `k_db/k_blob/k_id/k_audit`, `AESGCM` authenticated encryption with structured AAD, secure header encoding).
- `src/vaultdesk/store/`: Sealed SQLite in-RAM store (`sqlite3.Connection.deserialize`/`serialize(name="main")`, `PRAGMA temp_store=MEMORY`, FTS5 `unicode61 remove_diacritics 2`), content-addressed encrypted blobs (`blobs/<hmac_id>.blob`), `fcntl.flock` locking, atomic `tmp+fsync+os.replace+dir_fsync` generational snapshots (`vault.<gen>.sealed`, keeping `N-1`), and HMAC-chained append-only `audit.jsonl` cross-checked against pinned `(audit_seq, audit_head_mac)`.
- `src/vaultdesk/ingest/`: Untrusted document parsers: PDF via `bwrap --unshare-all --clearenv --die-with-parent --new-session -- prlimit ... pdftotext -enc UTF-8 -nopgbrk -q - -` with streaming stdout byte cap and `os.killpg` on timeout; strict pure-Python CSV, OFX/SGML, and Markdown parsers; SHA-256 deduplication; filename neutralization (paths derived strictly from HMAC hashes).
- `src/vaultdesk/cli/`: Fast `argparse` CLI (`init`, `ingest`, `search`, `due`, `ledger`, `verify`, `export`, `serve`).
- `src/vaultdesk/web/`: On-demand Starlette + Uvicorn server bound strictly to `127.0.0.1:<port>`. Per-launch random `HttpOnly; SameSite=Strict` cookie exchanged via one-time token, in-RAM CSRF token (`X-CSRF-Token`), exact `Host` & `Origin` (including port) validation, strict CSP, zero raw `innerHTML`, dark responsive UI.

## Constraints
- Python 3.14, `uv`, `ruff`, `ty`, `pytest`, offline tests only.
- Startup < 1 s, active RAM < 50 MB, idle RAM = 0 MB.
- Single verification gate: `./scripts/check.sh`.
