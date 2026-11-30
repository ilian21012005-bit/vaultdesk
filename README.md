# VaultDesk

**Local-first, zero-daemon encrypted personal document vault, financial ledger, and deadline tracker.**

VaultDesk stores your invoices, bank statements (CSV/OFX), PDFs, and Markdown notes inside an authenticated encrypted vault (`AES-256-GCM` + `Argon2id`), indexes them in an **in-memory SQLite FTS5** engine, extracts payment/renewal deadlines automatically, and launches an on-demand hardened `127.0.0.1` web workspace only while you use it.

---

## Security Model

VaultDesk is engineered around strict defense-in-depth with zero background daemons and zero plaintext persistence:

- **Authenticated Encryption at Rest**:
  - Passphrase KDF via **Argon2id** wraps a random 256-bit Data Encryption Key (DEK) in `vault.key.json`.
  - Domain-separated subkeys (`k_db`, `k_blob`, `k_id`, `k_audit`) derived via **HKDF-SHA256**.
  - Every document blob and SQLite snapshot is sealed with **AES-256-GCM** using structured AAD and atomic generational commits (`vault.NNNNNNNN.sealed`).
- **RAM-Only SQLite + FTS5**:
  - The SQLite database (`documents`, `documents_fts`, `deadlines`, `ledger_entries`) lives strictly in RAM via `deserialize()` / `serialize(name="main")`. Unencrypted SQLite pages never touch disk.
- **Tamper-Evident Audit Log**:
  - Every mutation appends an **HMAC-SHA256** chained entry to `audit.jsonl`, cross-pinned in the sealed snapshot header.
- **Sandboxed PDF Extraction**:
  - `pdftotext` executes inside an isolated `bwrap` + `prlimit` sandbox (`--unshare-all`, read-only bind, `--die-with-parent`, isolated process group, strict output byte and time limits).
- **Exact Financial Arithmetic**:
  - Zero `float` usage anywhere. All amounts parse via `Decimal` into exact integer minor units (`Money` cents per ISO-4217 currency).
- **Hardened Local Web UI**:
  - Strictly bound to `127.0.0.1` (default ephemeral port `0`), authenticated via a one-time launch URL, `HttpOnly`/`SameSite=Strict` session cookie, RAM-only `X-CSRF-Token`, exact `Host`/`Origin` port validation, strict CSP (`default-src 'none'`), zero `innerHTML`, and instant one-click session locking (`POST /api/session/lock`).

---

## Quick Start

### Prerequisites

- Python **3.14+**
- [`uv`](https://docs.astral.sh/uv/)
- Linux packages for sandboxed PDF ingestion: `bubblewrap` (`bwrap`) and `poppler-utils` (`pdftotext`)

### Install & Run

```bash
git clone https://github.com/ilian21012005-bit/vaultdesk.git
cd vaultdesk
uv sync
```

Initialize a vault and launch the web workspace:

```bash
# 1. Initialize your encrypted vault (default: ~/.local/share/vaultdesk)
uv run vaultdesk init

# 2. Ingest documents (PDF, Markdown, TXT, CSV, OFX)
uv run vaultdesk ingest ~/Documents/invoice-2026.pdf --tag invoice --tag utilities
uv run vaultdesk ingest ~/Documents/statement-oct.csv --tag bank

# 3. Search across all vaulted documents (BM25 + FTS5)
uv run vaultdesk search "invoice utilities"

# 4. Check upcoming/overdue deadlines
uv run vaultdesk due

# 5. Launch the local Web UI (prints a one-time authenticated URL)
uv run vaultdesk serve --open
```

---

## CLI & Web UI Features

### CLI Commands

- `vaultdesk init` — Initialize an encrypted vault with Argon2id key wrapping.
- `vaultdesk ingest <file> [--tag TAG] [--currency EUR]` — Deduplicate (SHA-256), extract text/deadlines/invoice totals/transactions, and seal into the vault.
- `vaultdesk search <query> [--tag TAG]` — Full-text BM25 search with hostile FTS5 query sanitization.
- `vaultdesk due [--all] [--notify]` — List deadlines with urgency classification (`overdue`, `due_soon`, `upcoming`) and optional `notify-send` alerts.
- `vaultdesk ledger [--currency CCY]` / `vaultdesk ledger add ...` — Track multi-currency entries in exact cents.
- `vaultdesk export --format csv [--output FILE]` — Export ledger CSV with spreadsheet formula neutralization.
- `vaultdesk verify` — Verify SQLite integrity, sealed snapshot HMAC/AAD, every encrypted blob SHA-256, and the entire audit chain.
- `vaultdesk rotate-passphrase` — Atomically re-wrap the vault key manifest under a new passphrase.
- `vaultdesk serve [--port 0] [--open]` — Start the on-demand `127.0.0.1` web server.

### Web UI Capabilities

- **WCAG 2.2 AA Accessible Interface**: Dark & Light themes persisted in `localStorage`, skip-link, `:focus-visible` rings, `tabular-nums`, and `prefers-reduced-motion` support.
- **Drag & Drop Ingestion**: Drop PDF, Markdown, TXT, CSV, or OFX files with size preview and instant FTS5 indexing.
- **Safe Document Preview**: Inspect extracted text, SHA-256 fingerprint, linked deadlines, raw encrypted download, and native `<dialog role="alertdialog">` deletion confirmation.
- **Deadlines & `.ics` Calendar Export**: Filter active/completed deadlines and export active deadlines as an RFC 5545 `.ics` calendar (`GET /api/export/deadlines.ics`).
- **Finances & Category Breakdown**: Multi-currency totals, per-category income/expense breakdown (`GET /api/ledger/summary`) with pure CSS `<progress>` bars, manual entry form, and formula-safe CSV export (`GET /api/export/ledger.csv`).
- **Shared-Laptop Session Lock**: One-click **Verrouiller** button (`POST /api/session/lock`) immediately invalidates the session cookie and CSRF token.

---

## Security Guarantees & Testing

Run the full quality and security test suite:

```bash
./scripts/check.sh
```

Run the live headless browser end-to-end QA (XSS immunity, FTS5 search, upload, deadlines, ledger, desktop & mobile viewports):

```bash
./scripts/e2e_browser_qa.sh
```

See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability disclosure policy, and [CONTRIBUTING.md](CONTRIBUTING.md) for developer guidelines.

## License

[MIT](LICENSE)
