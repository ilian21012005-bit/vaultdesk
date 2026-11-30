# Contributing to VaultDesk

Thank you for your interest in contributing to VaultDesk!

## Development Setup

### Prerequisites

- Python 3.14+
- [`uv`](https://docs.astral.sh/uv/)
- `ruff` and `ty`
- System binaries for PDF sandboxing tests: `bubblewrap` (`bwrap`) and `poppler-utils` (`pdftotext`)

### Local Environment

```bash
git clone https://github.com/ilian21012005-bit/vaultdesk.git
cd vaultdesk
uv sync --extra dev
```

## Verification Gates

Before opening a pull request, run the full verification suite:

```bash
./scripts/check.sh
```

This runs:

1. `ruff check src tests`
2. `ty check src tests`
3. `uv run pytest -v`

For web UI changes, also run the live browser E2E verification (requires `agent-browser`):

```bash
./scripts/e2e_browser_qa.sh
```

## Architecture & Invariants

- `src/vaultdesk/domain/`: Pure domain logic (integer-cent `Money`, FTS5 sanitizer, CSV formula neutralizer, deadline extraction, RFC 5545 `.ics` formatting). Zero I/O.
- `src/vaultdesk/crypto/`: Argon2id wrapping, HKDF-SHA256 subkeys, AES-256-GCM sealing.
- `src/vaultdesk/store/`: In-memory SQLite FTS5, encrypted blob store, `flock`, atomic generational commits, HMAC-chained audit log.
- `src/vaultdesk/ingest/`: Sandboxed PDF extraction (`bwrap` + `prlimit`), CSV/OFX/Markdown parsers, SHA-256 deduplication.
- `src/vaultdesk/cli/`: `argparse` CLI.
- `src/vaultdesk/web/`: Hardened `127.0.0.1` Starlette UI and REST API.

### Non-Negotiable Rules

1. **Exact Money**: Never use `float` for monetary values; use `Decimal` -> `int` cents via `Money`.
2. **Zero Plaintext on Disk**: Never persist unencrypted SQLite pages or document bytes to disk.
3. **Strict CSP & XSS Immunity**: No `innerHTML`, `outerHTML`, `insertAdjacentHTML`, inline `style=`, or inline event handlers.
4. **Safe Subprocesses**: Never use `shell=True` or `preexec_fn`; isolate untrusted binaries with `bwrap` + `prlimit` + `start_new_session=True`.
5. **No Secrets or PII**: Never commit keys, passphrases, real personal statements, or local paths.
