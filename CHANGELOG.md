# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
