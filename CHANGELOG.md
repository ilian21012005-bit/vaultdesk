# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-25

### Security
- **Argon2id DoS Upper Bounds (`crypto/engine.py`)**: Enforced strict upper bounds on `KdfParams` (`memory_cost <= 1 GiB`, `iterations <= 64`, `lanes <= 64`) to block memory/CPU exhaustion attacks via tampered `vault.key.json` manifests.
- **CSV Formula Injection Hardening (`domain/security.py`)**: Extended `neutralize_csv_cell()` to neutralize leading newline/vertical-tab/form-feed formula bypasses (`\n=`, ` \n=`, `\v+`, `\f@`).
- **Backup Archive Gzip-Bomb & Blob Magic Verification (`store/backup.py`)**: Enforced archive member count cap (`MAX_ARCHIVE_MEMBERS = 10_000`) and uncompressed byte cap (`MAX_ARCHIVE_UNCOMPRESSED_BYTES = 1 GiB`) during `verify_encrypted_backup()`, plus stream-verified `VD01` sealed magic and minimum length on every `blobs/*.blob` member.
- **Symlink & Atomic-Write Hardening (`store/vault.py`, `store/audit.py`, `cli/main.py`)**: Added explicit symlink rejection and `O_NOFOLLOW` flags on `vault_dir`, `vault.key.json`, `audit.jsonl`, `vault.lock`, `blobs/`, and sealed snapshots; switched `VaultStore` atomic writes to randomized `O_CREAT | O_EXCL | O_NOFOLLOW` temp files; cleared in-memory `VaultKeys` references on `VaultStore.close()`; cleaned up newly written orphan blobs when document insertion fails.
- **Enhanced Vault Verification & Store Validation (`store/vault.py`)**: `VaultStore.verify()` now also checks `vault.key.json` integrity, SQLite FTS5 `integrity-check`, and `documents`/`documents_fts` row-count parity; enforced strict ISO-4217 currency validation in `add_document()`, `add_ledger_entry()`, and `add_ledger_entries_batch()`.
- **Web API Defense-in-Depth (`web/security.py`, `web/server.py`)**: Added `Cross-Origin-Resource-Policy: same-origin` and `Permissions-Policy` headers, enforced `Sec-Fetch-Site` on state-changing requests, and mapped corrupted-blob `VaultIntegrityError` during document downloads to `409 Conflict`.

### Added
- **Cross-Platform Guards & CLI Polish**: Added `vaultdesk --version`, guarded POSIX-only primitives (`fcntl`, `resource`, `os.killpg`, `os.fchmod`) for clean Windows import/execution/typechecking alongside full Linux `bwrap`/`fcntl` isolation.

### Fixed
- **CI `gitleaks` Job & Actions Deprecations (`.github/workflows/ci.yml`)**: Replaced `gitleaks/gitleaks-action@v2` (which failed with `fatal: ambiguous argument '<root>^..HEAD'` on root-commit pushes and HTTP 403 `Resource not accessible by integration` on pull requests without `pull-requests: read`) with a SHA-256-verified official `gitleaks v8.30.1` CLI scan of full git history and working tree; pinned `actions/checkout@v7.0.1` and `astral-sh/setup-uv@v10.4.2`.

## [0.2.0] - 2026-11-30

### Added
- **Encrypted Portable Vault Backup & Verification** (`src/vaultdesk/store/backup.py`):
  - `create_encrypted_backup()` writes deterministic `0600` `.tar.gz` archives containing ciphertext snapshots, `vault.key.json`, encrypted blobs, `audit.jsonl`, and `backup-manifest.json` (`format_version: 1`, SHA-256 + byte size per file), without writing plaintext or temporary `.wal`/`.shm` artifacts.
  - `verify_encrypted_backup()` verifies every tar member without extracting to disk, rejecting symlinks, hardlinks, FIFOs/devices, absolute paths, `..` traversal, duplicate entries, missing/malformed manifests, unmanifested files, and SHA-256/size mismatches.
  - CLI commands `vaultdesk backup --output PATH [--json]` and `vaultdesk verify-backup PATH [--json]`.
  - Authenticated Web API endpoint `GET /api/export/backup.tar.gz` and topbar **Sauvegarde chiffrée** download link.
- **Inline Document Metadata Editing**:
  - `VaultStore.update_document_metadata()` atomically updates document title (`<= 200` chars) and deduplicated tags (`<= 20` tags, each `<= 40` chars), re-indexes SQLite FTS5, appends to the HMAC-chained audit log, and seals a new snapshot generation.
  - Authenticated + CSRF-protected `PATCH /api/documents/{doc_id}` endpoint and inline edit form in the Web UI document preview drawer.
- **Keyboard Shortcuts & Accessible Help Dialog**:
  - `/` focuses the FTS5 document search bar, `?` opens the native `<dialog id="shortcuts-dialog">` help modal when focus is outside form controls, and `Escape` closes the active modal or document preview drawer.
- **OSS & CI Polish**:
  - Added `[project.urls]` to `pyproject.toml`, `CHANGELOG.md`, `.github/dependabot.yml`, issue templates, pull request template, and updated `README.md` with badges and Mermaid architecture diagram.

## [0.1.0] - 2026-11-29

### Added
- Initial release of VaultDesk: Argon2id + HKDF-SHA256 + AES-256-GCM encrypted document vault, in-memory SQLite FTS5 search, HMAC-chained audit log, `bwrap` + `prlimit` sandboxed PDF extraction, exact integer-cent multi-currency ledger, deadline extraction + `.ics` calendar export, formula-safe CSV export, CLI, and hardened `127.0.0.1` Starlette Web UI.
