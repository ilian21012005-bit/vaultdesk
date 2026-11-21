# VaultDesk — AGENTS.md

Local-first, zero-daemon encrypted document vault & financial/deadline tracker (Python 3.14, SQLite 3.51 FTS5, `bwrap`, `pdftotext`).

## Commands
- Full verification gate: `./scripts/check.sh` (`ruff check`, `ty check`, `uv run pytest`)
- Run CLI: `uv run vaultdesk --help`
- Browser E2E QA: `./scripts/e2e_browser_qa.sh`

## Architecture
- `src/vaultdesk/domain/`: Pure domain logic (int-cent `Money`, FTS5 query sanitizer, CSV formula neutralizer, deadline extractor). Zero I/O.
- `src/vaultdesk/crypto/`: `Argon2id` DEK wrapping, `HKDF-SHA256` subkeys (`k_db`, `k_blob`, `k_id`, `k_audit`), `AESGCM` with structured AAD.
- `src/vaultdesk/store/`: In-RAM SQLite FTS5 (`deserialize`/`serialize(name="main")`), encrypted blobs, `flock`, atomic generational commits, HMAC-chained `audit.jsonl`.
- `src/vaultdesk/ingest/`: Sandboxed PDF extraction (`bwrap` + `prlimit` + `pdftotext`, incremental byte cap, `os.killpg`), CSV/OFX/Markdown parsers, SHA-256 dedup.
- `src/vaultdesk/cli/`: `argparse` CLI.
- `src/vaultdesk/web/`: On-demand `127.0.0.1` Starlette UI (per-launch random cookie, exact `Host`/`Origin` port check, in-RAM `X-CSRF-Token`, strict CSP, zero `innerHTML`).

## Invariants
- Never use `float` for money; always `Decimal` -> `int` cents.
- Never write plaintext DB pages or document bytes to disk.
- Always assert `not conn.in_transaction` before `conn.serialize(name="main")`.
- Never use `preexec_fn` with `subprocess`; isolate untrusted binaries with `bwrap` + `prlimit` + `start_new_session=True`.
