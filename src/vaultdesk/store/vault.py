"""Sealed in-memory SQLite FTS5 store, encrypted blobs, flock, and generational commits."""

from __future__ import annotations

import contextlib
import csv
import errno
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import stat
import struct
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from types import TracebackType

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from vaultdesk.crypto import (
    CryptoError,
    KdfParams,
    KeyManifest,
    VaultKeys,
    create_key_manifest,
    hmac_blob_id,
    open_bytes,
    rewrap_key_manifest,
    seal_bytes,
    unlock_key_manifest,
)
from vaultdesk.domain import (
    DeadlineUrgency,
    IcsDeadlineInput,
    Money,
    classify_deadline,
    neutralize_csv_cell,
    render_deadlines_ics,
    sanitize_display_filename,
    sanitize_fts5_query,
)
from vaultdesk.store.audit import (
    GENESIS_MAC,
    AuditEntry,
    VaultError,
    VaultIntegrityError,
    append_audit_entry,
    hash_audit_payload,
    utc_now_iso,
    verify_audit_log,
)

SNAPSHOT_VERSION = 1
MAX_ABS_AMOUNT_CENTS = 10**15
MAX_DOCUMENT_TITLE_CHARS = 200
MAX_DOCUMENT_TAGS = 20
MAX_TAG_CHARS = 40
_LOCK_FILENAME = "vault.lock"
_KEY_MANIFEST_FILENAME = "vault.key.json"
_AUDIT_FILENAME = "audit.jsonl"
_BLOBS_DIRNAME = "blobs"
_MAX_KEY_MANIFEST_BYTES = 1 * 1024 * 1024
_READ_CHUNK_BYTES = 65536

_SNAPSHOT_RE = re.compile(r"^vault\.(\d{8})\.sealed$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEADER_FIELDS = frozenset({"version", "generation", "audit_seq", "audit_head_mac", "db_sha256"})

_SCHEMA_SQL = """
CREATE TABLE documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT UNIQUE NOT NULL,
    blob_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    extracted_text TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    amount_cents INTEGER,
    currency TEXT,
    created_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE documents_fts USING fts5(
    doc_id UNINDEXED,
    filename,
    tags,
    extracted_text,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE deadlines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id INTEGER REFERENCES documents(id) ON DELETE CASCADE,
    due_date TEXT NOT NULL,
    label TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    source_excerpt TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE ledger_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT UNIQUE NOT NULL,
    doc_id INTEGER REFERENCES documents(id) ON DELETE SET NULL,
    entry_date TEXT NOT NULL,
    payee TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    currency TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'uncategorized',
    memo TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX idx_deadlines_doc_id ON deadlines(doc_id);
CREATE INDEX idx_deadlines_status_due ON deadlines(status, due_date);
CREATE INDEX idx_ledger_currency_date ON ledger_entries(currency, entry_date);
"""


class VaultLockError(VaultError):
    """Raised when the exclusive vault file lock cannot be acquired."""


class DuplicateDocumentError(VaultError):
    """Raised when attempting to ingest a document whose SHA-256 already exists in the vault."""


class DocumentNotFoundError(VaultError):
    """Raised when a requested document ID does not exist in the vault."""


@dataclass(frozen=True, slots=True)
class DocumentRecord:
    """Stored document metadata and extracted text."""

    id: int
    sha256: str
    blob_id: str
    filename: str
    mime_type: str
    size_bytes: int
    extracted_text: str
    tags: tuple[str, ...]
    amount_cents: int | None
    currency: str | None
    created_at: str


@dataclass(frozen=True, slots=True)
class SearchHit:
    """FTS5 ranked search result."""

    document: DocumentRecord
    score: float
    snippet: str


@dataclass(frozen=True, slots=True)
class DeadlineRecord:
    """Stored deadline enriched with deterministic urgency classification."""

    id: int
    doc_id: int | None
    due_date: str
    label: str
    kind: str
    status: str
    source_excerpt: str
    created_at: str
    urgency: DeadlineUrgency


@dataclass(frozen=True, slots=True)
class LedgerRecord:
    """Stored financial ledger entry with integer-cent amount."""

    id: int
    idempotency_key: str
    doc_id: int | None
    entry_date: str
    payee: str
    amount_cents: int
    currency: str
    category: str
    memo: str
    created_at: str


@dataclass(frozen=True, slots=True)
class LedgerCategorySummary:
    """Exact integer-cent income/expense totals grouped by (currency, category)."""

    currency: str
    category: str
    income_cents: int
    expenses_cents: int
    net_cents: int
    entry_count: int


@dataclass(frozen=True, slots=True)
class VerificationReport:
    """Structured result from full vault integrity verification."""

    ok: bool
    generation: int
    sqlite_quick_check: str
    documents_checked: int
    blobs_checked: int
    audit_entries_checked: int
    pinned_audit_seq: int
    uncommitted_tail: tuple[AuditEntry, ...]


@dataclass(frozen=True, slots=True)
class _SnapshotHeader:
    version: int
    generation: int
    audit_seq: int
    audit_head_mac: str
    db_sha256: str


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("Short write to file")
        written += count


def _read_regular_nofollow(path: Path, *, max_bytes: int | None = None) -> bytes:
    if path.is_symlink():
        raise VaultIntegrityError(f"Refusing to follow symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultIntegrityError(f"Expected regular file: {path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise VaultIntegrityError(f"File exceeds maximum allowed size ({max_bytes} B): {path}")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, _READ_CHUNK_BYTES):
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise VaultIntegrityError(
                    f"File exceeds maximum allowed size ({max_bytes} B): {path}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _fsync_dir(dir_path: Path) -> None:
    if sys.platform == "win32":
        return
    fd = os.open(dir_path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise VaultIntegrityError(f"Refusing to overwrite symlink: {path}")
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(tmp_path, flags, mode)
    try:
        if os.name == "posix":
            os.chmod(tmp_path, mode)
        _write_all(fd, data)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    if path.is_symlink():
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise VaultIntegrityError(f"Refusing to overwrite symlink: {path}")
    os.replace(tmp_path, path)
    _fsync_dir(path.parent)


def _acquire_lock(lock_path: Path) -> int:
    if lock_path.is_symlink():
        raise VaultLockError(f"Vault lock path must not be a symlink: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        if os.name == "posix":
            os.chmod(lock_path, 0o600)
        if sys.platform == "win32":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES, errno.EDEADLK):
            raise VaultLockError(f"Vault is already locked: {lock_path}") from exc
        raise VaultLockError(f"Failed to acquire vault lock: {exc}") from exc
    return fd


def _release_lock(fd: int) -> None:
    try:
        if sys.platform == "win32":
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _blob_aad(blob_id: str, sha256_hex: str) -> bytes:
    return f"vaultdesk:blob:v1:{blob_id}:{sha256_hex}".encode("ascii")


def _snapshot_path(vault_dir: Path, generation: int) -> Path:
    return vault_dir / f"vault.{generation:08d}.sealed"


def _list_snapshot_generations(vault_dir: Path) -> list[tuple[int, Path]]:
    found: list[tuple[int, Path]] = []
    for entry in vault_dir.iterdir():
        if not entry.is_file():
            continue
        match = _SNAPSHOT_RE.match(entry.name)
        if match is not None:
            found.append((int(match.group(1)), entry))
    found.sort(key=lambda item: item[0])
    return found


def _pack_snapshot(
    k_db: bytes,
    db_bytes: bytes,
    *,
    generation: int,
    audit_seq: int,
    audit_head_mac: str,
) -> bytes:
    db_sha256 = hashlib.sha256(db_bytes).hexdigest()
    header_payload = {
        "version": SNAPSHOT_VERSION,
        "generation": generation,
        "audit_seq": audit_seq,
        "audit_head_mac": audit_head_mac,
        "db_sha256": db_sha256,
    }
    header_json_bytes = json.dumps(
        header_payload,
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    ).encode("ascii")
    sealed_db = seal_bytes(k_db, db_bytes, aad=header_json_bytes)
    return struct.pack(">I", len(header_json_bytes)) + header_json_bytes + sealed_db


def _unpack_snapshot(
    k_db: bytes,
    raw: bytes,
    *,
    expected_generation: int,
) -> tuple[_SnapshotHeader, bytes]:
    if len(raw) < 4:
        raise VaultIntegrityError("Sealed snapshot is truncated")
    (header_len,) = struct.unpack(">I", raw[:4])
    if header_len == 0 or 4 + header_len >= len(raw):
        raise VaultIntegrityError("Sealed snapshot has invalid header length")

    header_json_bytes = raw[4 : 4 + header_len]
    sealed_db = raw[4 + header_len :]

    try:
        parsed = json.loads(header_json_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultIntegrityError("Sealed snapshot header is malformed JSON") from exc

    if not isinstance(parsed, Mapping) or set(parsed.keys()) != _HEADER_FIELDS:
        raise VaultIntegrityError("Sealed snapshot header schema mismatch")

    version = parsed["version"]
    generation = parsed["generation"]
    audit_seq = parsed["audit_seq"]
    audit_head_mac = parsed["audit_head_mac"]
    db_sha256 = parsed["db_sha256"]

    if not _is_strict_int(version) or version != SNAPSHOT_VERSION:
        raise VaultIntegrityError("Unsupported sealed snapshot version")
    if not _is_strict_int(generation) or generation != expected_generation:
        raise VaultIntegrityError(
            f"Snapshot generation mismatch: expected {expected_generation}, got {generation!r}"
        )
    if not _is_strict_int(audit_seq) or audit_seq < 0:
        raise VaultIntegrityError("Invalid audit_seq in snapshot header")
    if not isinstance(audit_head_mac, str) or not isinstance(db_sha256, str):
        raise VaultIntegrityError("Snapshot header hash fields must be strings")

    try:
        db_bytes = open_bytes(k_db, sealed_db, aad=header_json_bytes)
    except CryptoError as exc:
        raise VaultIntegrityError("Sealed snapshot authentication failed") from exc

    actual_sha256 = hashlib.sha256(db_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha256, db_sha256):
        raise VaultIntegrityError("Decrypted database SHA-256 mismatch")

    assert isinstance(version, int)
    assert isinstance(generation, int)
    assert isinstance(audit_seq, int)
    header = _SnapshotHeader(
        version=version,
        generation=generation,
        audit_seq=audit_seq,
        audit_head_mac=audit_head_mac,
        db_sha256=db_sha256,
    )
    return header, db_bytes


def _configure_memory_conn(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.row_factory = sqlite3.Row


def _validate_iso_date(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an ISO YYYY-MM-DD string")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO date for {label}: {value!r}") from exc
    return parsed.isoformat()


def _validate_amount_cents(value: object) -> int:
    if not _is_strict_int(value):
        raise TypeError("amount_cents must be an int (never float)")
    assert isinstance(value, int)
    if abs(value) > MAX_ABS_AMOUNT_CENTS:
        raise ValueError(f"amount_cents out of bounds: |{value}| exceeds {MAX_ABS_AMOUNT_CENTS}")
    return value


def _ledger_idempotency_key(
    iso_date: str,
    amount_cents: int,
    norm_currency: str,
    payee: str,
    external_ref: str,
) -> str:
    key_material = (
        f"{iso_date}|{amount_cents}|{norm_currency}|{payee.strip().lower()}|{external_ref.strip()}"
    )
    return hashlib.sha256(key_material.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class _PreparedLedgerEntry:
    idempotency_key: str
    doc_id: int | None
    entry_date: str
    payee: str
    amount_cents: int
    currency: str
    category: str
    memo: str


def _prepare_ledger_item(item: Mapping[str, object]) -> _PreparedLedgerEntry:
    if not isinstance(item, Mapping):
        raise TypeError("Each ledger entry must be a mapping")
    for req_key in ("entry_date", "payee", "amount_cents", "currency"):
        if req_key not in item:
            raise ValueError(f"Missing required ledger entry key: {req_key}")

    iso_date = _validate_iso_date(item["entry_date"], "entry_date")
    payee = item["payee"]
    if not isinstance(payee, str):
        raise TypeError("payee must be a string")
    amount_cents = _validate_amount_cents(item["amount_cents"])
    raw_currency = item["currency"]
    if not isinstance(raw_currency, str):
        raise TypeError("currency must be a string")
    norm_currency = Money(cents=0, currency=raw_currency.strip().upper()).currency

    category = item.get("category", "uncategorized")
    memo = item.get("memo", "")
    external_ref = item.get("external_ref", "")
    doc_id = item.get("doc_id", None)
    if not isinstance(category, str):
        raise TypeError("category must be a string")
    if not isinstance(memo, str):
        raise TypeError("memo must be a string")
    if not isinstance(external_ref, str):
        raise TypeError("external_ref must be a string")
    if doc_id is not None and not _is_strict_int(doc_id):
        raise TypeError("doc_id must be an int or None")
    assert doc_id is None or isinstance(doc_id, int)

    idem_key = _ledger_idempotency_key(iso_date, amount_cents, norm_currency, payee, external_ref)
    return _PreparedLedgerEntry(
        idempotency_key=idem_key,
        doc_id=doc_id,
        entry_date=iso_date,
        payee=payee,
        amount_cents=amount_cents,
        currency=norm_currency,
        category=category,
        memo=memo,
    )


def _has_disallowed_control_char(text: str) -> bool:
    return any(
        ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) in {"Cc", "Cf"} for ch in text
    )


def _normalize_tags(tags: Sequence[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    normalized: list[str] = []
    for raw_tag in tags:
        if not isinstance(raw_tag, str):
            raise ValueError("Tags must be strings")
        cleaned = " ".join(raw_tag.split()).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            normalized.append(cleaned)
    return tuple(normalized)


def _validate_document_title(title: object) -> str:
    if not isinstance(title, str):
        raise TypeError("title must be a string")
    stripped = " ".join(title.split()).strip()
    if not stripped:
        raise ValueError("title must be a non-empty string")
    if len(stripped) > MAX_DOCUMENT_TITLE_CHARS:
        raise ValueError(f"title must be at most {MAX_DOCUMENT_TITLE_CHARS} characters")
    if _has_disallowed_control_char(stripped):
        raise ValueError("title contains invalid control or formatting characters")
    if "/" in stripped or "\\" in stripped or ".." in stripped:
        raise ValueError("title must not contain path separators or '..'")
    cleaned = stripped.strip(" .")
    if not cleaned:
        raise ValueError("title must be a non-empty string")
    return cleaned


def _validate_and_normalize_tags(tags: Sequence[str]) -> tuple[str, ...]:
    if isinstance(tags, (str, bytes)) or not isinstance(tags, Sequence):
        raise TypeError("tags must be a sequence of strings")
    norm_tags = _normalize_tags(tags)
    if len(norm_tags) > MAX_DOCUMENT_TAGS:
        raise ValueError(f"At most {MAX_DOCUMENT_TAGS} tags are allowed")
    for tag in norm_tags:
        if len(tag) > MAX_TAG_CHARS:
            raise ValueError(f"Tag exceeds {MAX_TAG_CHARS} characters: {tag!r}")
        if _has_disallowed_control_char(tag):
            raise ValueError("Tag contains invalid control or formatting characters")
    return norm_tags


def _row_to_document(row: sqlite3.Row) -> DocumentRecord:
    raw_tags = json.loads(row["tags_json"])
    tags = tuple(str(t) for t in raw_tags) if isinstance(raw_tags, list) else ()
    return DocumentRecord(
        id=int(row["id"]),
        sha256=str(row["sha256"]),
        blob_id=str(row["blob_id"]),
        filename=str(row["filename"]),
        mime_type=str(row["mime_type"]),
        size_bytes=int(row["size_bytes"]),
        extracted_text=str(row["extracted_text"]),
        tags=tags,
        amount_cents=int(row["amount_cents"]) if row["amount_cents"] is not None else None,
        currency=str(row["currency"]) if row["currency"] is not None else None,
        created_at=str(row["created_at"]),
    )


def _row_to_ledger(row: sqlite3.Row) -> LedgerRecord:
    return LedgerRecord(
        id=int(row["id"]),
        idempotency_key=str(row["idempotency_key"]),
        doc_id=int(row["doc_id"]) if row["doc_id"] is not None else None,
        entry_date=str(row["entry_date"]),
        payee=str(row["payee"]),
        amount_cents=int(row["amount_cents"]),
        currency=str(row["currency"]),
        category=str(row["category"]),
        memo=str(row["memo"]),
        created_at=str(row["created_at"]),
    )


class VaultStore:
    """Encrypted local-first SQLite FTS5 vault with generational commits and HMAC audit log."""

    def __init__(
        self,
        *,
        vault_dir: Path,
        keys: VaultKeys,
        conn: sqlite3.Connection,
        lock_fd: int,
        generation: int,
        audit_seq: int,
        audit_head_mac: str,
        pinned_audit_seq: int,
        pinned_audit_head_mac: str,
        check_same_thread: bool = True,
    ) -> None:
        self._vault_dir = vault_dir
        self._blobs_dir = vault_dir / _BLOBS_DIRNAME
        self._audit_path = vault_dir / _AUDIT_FILENAME
        self._key_manifest_path = vault_dir / _KEY_MANIFEST_FILENAME
        self._keys: VaultKeys | None = keys
        self._conn = conn
        self._lock_fd: int | None = lock_fd
        self._generation = generation
        self._audit_seq = audit_seq
        self._audit_head_mac = audit_head_mac
        self._pinned_audit_seq = pinned_audit_seq
        self._pinned_audit_head_mac = pinned_audit_head_mac
        self._check_same_thread = check_same_thread
        self._closed = False

    def _require_keys(self) -> VaultKeys:
        self._ensure_open()
        if self._keys is None:
            raise VaultError("VaultStore is closed")
        return self._keys

    @property
    def vault_dir(self) -> Path:
        return self._vault_dir

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def is_closed(self) -> bool:
        return self._closed

    def __enter__(self) -> VaultStore:
        self._ensure_open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise VaultError("VaultStore is closed")

    def close(self) -> None:
        """Close the in-memory SQLite connection, drop key references, and release file lock."""
        if self._closed:
            return
        self._closed = True
        self._keys = None
        try:
            self._conn.close()
        finally:
            if self._lock_fd is not None:
                fd = self._lock_fd
                self._lock_fd = None
                _release_lock(fd)

    @classmethod
    def init_vault(
        cls,
        vault_dir: Path,
        passphrase: str,
        kdf_params: KdfParams | None = None,
        *,
        check_same_thread: bool = True,
    ) -> VaultStore:
        """Initialize a new encrypted vault directory and return an open VaultStore."""
        target_dir = Path(vault_dir)
        if target_dir.is_symlink():
            raise VaultError(f"Vault directory must not be a symlink: {target_dir}")
        target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(target_dir, 0o700)
        blobs_dir = target_dir / _BLOBS_DIRNAME
        if blobs_dir.is_symlink():
            raise VaultError(f"Blobs directory must not be a symlink: {blobs_dir}")
        blobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(blobs_dir, 0o700)

        lock_fd = _acquire_lock(target_dir / _LOCK_FILENAME)
        conn: sqlite3.Connection | None = None
        try:
            key_path = target_dir / _KEY_MANIFEST_FILENAME
            if key_path.exists() or _list_snapshot_generations(target_dir):
                raise VaultError(f"Vault already initialized at {target_dir}")

            manifest, keys = create_key_manifest(passphrase, kdf_params=kdf_params)
            _atomic_write_bytes(key_path, manifest.to_json().encode("utf-8"), mode=0o600)

            conn = sqlite3.connect(":memory:", check_same_thread=check_same_thread)
            _configure_memory_conn(conn)
            conn.executescript(_SCHEMA_SQL)
            assert not conn.in_transaction

            store = cls(
                vault_dir=target_dir,
                keys=keys,
                conn=conn,
                lock_fd=lock_fd,
                generation=0,
                audit_seq=0,
                audit_head_mac=GENESIS_MAC,
                pinned_audit_seq=0,
                pinned_audit_head_mac=GENESIS_MAC,
                check_same_thread=check_same_thread,
            )
            store._commit_snapshot(action="vault_init", payload={"version": SNAPSHOT_VERSION})
            return store
        except BaseException:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()
            _release_lock(lock_fd)
            raise

    @classmethod
    def open_vault(
        cls,
        vault_dir: Path,
        passphrase: str,
        *,
        check_same_thread: bool = True,
    ) -> VaultStore:
        """Open an existing encrypted vault, verify snapshot and audit chain, and return store."""
        target_dir = Path(vault_dir)
        key_path = target_dir / _KEY_MANIFEST_FILENAME
        if target_dir.is_symlink() or key_path.is_symlink():
            raise VaultError(f"Refusing to open symlinked vault path: {target_dir}")
        if not target_dir.is_dir() or not key_path.is_file():
            raise VaultError(f"Vault not found at {target_dir}")

        lock_fd = _acquire_lock(target_dir / _LOCK_FILENAME)
        conn: sqlite3.Connection | None = None
        try:
            try:
                key_raw = _read_regular_nofollow(key_path, max_bytes=_MAX_KEY_MANIFEST_BYTES)
                manifest = KeyManifest.from_json(key_raw.decode("utf-8"))
                keys = unlock_key_manifest(manifest, passphrase)
            except (OSError, UnicodeDecodeError, CryptoError, VaultIntegrityError) as exc:
                raise VaultError("Invalid passphrase or corrupted key manifest") from exc

            snapshots = _list_snapshot_generations(target_dir)
            if not snapshots:
                raise VaultIntegrityError("No sealed vault snapshot found")

            latest_gen, latest_path = snapshots[-1]
            try:
                raw_snapshot = _read_regular_nofollow(latest_path)
            except OSError as exc:
                raise VaultIntegrityError(f"Unable to read sealed snapshot: {exc}") from exc

            header, db_bytes = _unpack_snapshot(
                keys.k_db,
                raw_snapshot,
                expected_generation=latest_gen,
            )

            conn = sqlite3.connect(":memory:", check_same_thread=check_same_thread)
            try:
                conn.deserialize(db_bytes, name="main")
            except sqlite3.DatabaseError as exc:
                raise VaultIntegrityError(f"Failed to deserialize SQLite database: {exc}") from exc
            _configure_memory_conn(conn)

            audit_res = verify_audit_log(
                target_dir / _AUDIT_FILENAME,
                keys.k_audit,
                pinned_seq=header.audit_seq,
                pinned_head_mac=header.audit_head_mac,
            )

            return cls(
                vault_dir=target_dir,
                keys=keys,
                conn=conn,
                lock_fd=lock_fd,
                generation=header.generation,
                audit_seq=audit_res.last_seq,
                audit_head_mac=audit_res.last_mac,
                pinned_audit_seq=header.audit_seq,
                pinned_audit_head_mac=header.audit_head_mac,
                check_same_thread=check_same_thread,
            )
        except BaseException:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()
            _release_lock(lock_fd)
            raise

    @classmethod
    def open(
        cls,
        vault_dir: Path,
        passphrase: str,
        *,
        check_same_thread: bool = True,
    ) -> VaultStore:
        """Alias for open_vault()."""
        return cls.open_vault(vault_dir, passphrase, check_same_thread=check_same_thread)

    def _blob_path(self, blob_id: str) -> Path:
        if not _HEX64_RE.fullmatch(blob_id):
            raise VaultIntegrityError(f"Invalid blob identifier: {blob_id!r}")
        return self._blobs_dir / f"{blob_id}.blob"

    def _write_encrypted_blob(self, blob_id: str, sha256_hex: str, raw_bytes: bytes) -> None:
        keys = self._require_keys()
        if self._blobs_dir.is_symlink():
            raise VaultIntegrityError(f"Blobs directory must not be a symlink: {self._blobs_dir}")
        sealed = seal_bytes(
            keys.k_blob,
            raw_bytes,
            aad=_blob_aad(blob_id, sha256_hex),
        )
        _atomic_write_bytes(self._blob_path(blob_id), sealed, mode=0o600)

    def _read_and_verify_blob(self, blob_id: str, expected_sha256: str) -> bytes:
        keys = self._require_keys()
        blob_path = self._blob_path(blob_id)
        if blob_path.is_symlink():
            raise VaultIntegrityError(f"Encrypted blob must not be a symlink: {blob_id}")
        if not blob_path.is_file():
            raise VaultIntegrityError(f"Missing encrypted blob: {blob_id}")
        try:
            sealed = _read_regular_nofollow(blob_path)
        except OSError as exc:
            raise VaultIntegrityError(f"Unable to read encrypted blob {blob_id}: {exc}") from exc

        try:
            plaintext = open_bytes(
                keys.k_blob,
                sealed,
                aad=_blob_aad(blob_id, expected_sha256),
            )
        except CryptoError as exc:
            raise VaultIntegrityError(f"Encrypted blob authentication failed: {blob_id}") from exc

        actual_sha256 = hashlib.sha256(plaintext).hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise VaultIntegrityError(f"Blob SHA-256 mismatch for {blob_id}")
        return plaintext

    def _reload_from_last_snapshot(self) -> None:
        """Reload the in-memory SQLite DB from the last valid sealed snapshot on disk."""
        keys = self._require_keys()
        snap_path = _snapshot_path(self._vault_dir, self._generation)
        raw_snapshot = snap_path.read_bytes()
        _, db_bytes = _unpack_snapshot(
            keys.k_db,
            raw_snapshot,
            expected_generation=self._generation,
        )
        new_conn = sqlite3.connect(":memory:", check_same_thread=self._check_same_thread)
        try:
            new_conn.deserialize(db_bytes, name="main")
            _configure_memory_conn(new_conn)
        except BaseException:
            with contextlib.suppress(Exception):
                new_conn.close()
            raise
        old_conn = self._conn
        self._conn = new_conn
        with contextlib.suppress(Exception):
            old_conn.close()

    def _commit_snapshot(self, *, action: str, payload: Mapping[str, object]) -> None:
        """Execute steps 2-5 of the crash-safe atomic generational commit protocol."""
        keys = self._require_keys()
        prev_gen = self._generation
        try:
            next_seq = self._audit_seq + 1
            entry = append_audit_entry(
                self._audit_path,
                keys.k_audit,
                seq=next_seq,
                action=action,
                payload_hash=hash_audit_payload(payload),
                prev_mac=self._audit_head_mac,
            )
            self._audit_seq = entry.seq
            self._audit_head_mac = entry.mac

            assert not self._conn.in_transaction
            db_bytes = self._conn.serialize(name="main")

            next_gen = prev_gen + 1
            packed = _pack_snapshot(
                keys.k_db,
                db_bytes,
                generation=next_gen,
                audit_seq=entry.seq,
                audit_head_mac=entry.mac,
            )
            _atomic_write_bytes(_snapshot_path(self._vault_dir, next_gen), packed, mode=0o600)
        except BaseException:
            if self._generation > 0:
                with contextlib.suppress(Exception):
                    self._reload_from_last_snapshot()
            raise

        self._generation = next_gen
        self._pinned_audit_seq = entry.seq
        self._pinned_audit_head_mac = entry.mac

        # Keep next_gen and previous prev_gen for rollback; remove anything older than prev_gen.
        for gen, path in _list_snapshot_generations(self._vault_dir):
            if gen < prev_gen:
                with contextlib.suppress(OSError):
                    path.unlink(missing_ok=True)

    def add_document(
        self,
        raw_bytes: bytes,
        filename: str,
        mime_type: str,
        extracted_text: str,
        tags: Sequence[str] = (),
        amount_cents: int | None = None,
        currency: str | None = None,
        deadlines: Sequence[tuple[str, str, str, str]] = (),
    ) -> DocumentRecord:
        """Encrypt and store a document, index it in FTS5, record deadlines, and seal snapshot."""
        keys = self._require_keys()
        if not isinstance(raw_bytes, bytes):
            raise TypeError("raw_bytes must be bytes")
        if amount_cents is not None:
            _validate_amount_cents(amount_cents)
        norm_currency: str | None = None
        if currency is not None:
            norm_currency = Money(cents=0, currency=currency.strip().upper()).currency

        validated_deadlines: list[tuple[str, str, str, str]] = []
        for due_date, label, kind, source_excerpt in deadlines:
            iso_due = _validate_iso_date(due_date, "due_date")
            validated_deadlines.append((iso_due, str(label), str(kind), str(source_excerpt)))

        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        existing = self._conn.execute(
            "SELECT id FROM documents WHERE sha256 = ?",
            (sha256_hex,),
        ).fetchone()
        if existing is not None:
            raise DuplicateDocumentError(f"Document already exists with sha256 {sha256_hex}")

        safe_filename = sanitize_display_filename(filename)
        norm_tags = _validate_and_normalize_tags(tags)
        tags_json = json.dumps(list(norm_tags), ensure_ascii=False)
        tags_fts = " ".join(norm_tags)
        blob_id = hmac_blob_id(keys.k_id, sha256_hex)
        created_at = utc_now_iso()

        # Step 1: persist encrypted blob atomically before DB commit & snapshot seal.
        blob_path = self._blob_path(blob_id)
        blob_existed = blob_path.exists()
        self._write_encrypted_blob(blob_id, sha256_hex, raw_bytes)

        try:
            with self._conn:
                cursor = self._conn.execute(
                    """
                    INSERT INTO documents (
                        sha256, blob_id, filename, mime_type, size_bytes,
                        extracted_text, tags_json, amount_cents, currency, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sha256_hex,
                        blob_id,
                        safe_filename,
                        mime_type,
                        len(raw_bytes),
                        extracted_text,
                        tags_json,
                        amount_cents,
                        norm_currency,
                        created_at,
                    ),
                )
                doc_id = cursor.lastrowid
                assert doc_id is not None

                self._conn.execute(
                    """
                    INSERT INTO documents_fts (doc_id, filename, tags, extracted_text)
                    VALUES (?, ?, ?, ?)
                    """,
                    (doc_id, safe_filename, tags_fts, extracted_text),
                )

                for due_date, label, kind, source_excerpt in validated_deadlines:
                    self._conn.execute(
                        """
                        INSERT INTO deadlines (
                            doc_id, due_date, label, kind, status, source_excerpt, created_at
                        ) VALUES (?, ?, ?, ?, 'open', ?, ?)
                        """,
                        (doc_id, due_date, label, kind, source_excerpt, created_at),
                    )

            self._commit_snapshot(
                action="add_document",
                payload={
                    "doc_id": doc_id,
                    "sha256": sha256_hex,
                    "blob_id": blob_id,
                    "size_bytes": len(raw_bytes),
                    "deadline_count": len(validated_deadlines),
                },
            )
        except BaseException:
            if not blob_existed:
                with contextlib.suppress(OSError):
                    blob_path.unlink(missing_ok=True)
            raise

        record = self.get_document(doc_id)
        assert record is not None
        return record

    def get_document(self, doc_id: int) -> DocumentRecord | None:
        """Fetch a single document record by ID."""
        self._ensure_open()
        row = self._conn.execute(
            """
            SELECT id, sha256, blob_id, filename, mime_type, size_bytes,
                   extracted_text, tags_json, amount_cents, currency, created_at
            FROM documents
            WHERE id = ?
            """,
            (doc_id,),
        ).fetchone()
        return _row_to_document(row) if row is not None else None

    def read_document_bytes(self, doc_id: int) -> bytes:
        """Decrypt and return the original raw bytes for a document, verifying SHA-256."""
        self._ensure_open()
        doc = self.get_document(doc_id)
        if doc is None:
            raise VaultError(f"Document {doc_id} not found")
        return self._read_and_verify_blob(doc.blob_id, doc.sha256)

    def list_documents(self, tag: str | None = None, limit: int = 100) -> list[DocumentRecord]:
        """List stored documents, optionally filtered by an exact tag."""
        self._ensure_open()
        if tag is not None and tag.strip():
            rows = self._conn.execute(
                """
                SELECT id, sha256, blob_id, filename, mime_type, size_bytes,
                       extracted_text, tags_json, amount_cents, currency, created_at
                FROM documents
                WHERE EXISTS (
                    SELECT 1 FROM json_each(documents.tags_json) WHERE json_each.value = ?
                )
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (tag.strip(), limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT id, sha256, blob_id, filename, mime_type, size_bytes,
                       extracted_text, tags_json, amount_cents, currency, created_at
                FROM documents
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [_row_to_document(row) for row in rows]

    def search_documents(
        self,
        query: str,
        tag: str | None = None,
        limit: int = 50,
    ) -> list[SearchHit]:
        """Search documents with FTS5 using sanitized query tokens and BM25 ranking."""
        self._ensure_open()
        sanitized = sanitize_fts5_query(query)
        if not sanitized:
            return []

        try:
            if tag is not None and tag.strip():
                rows = self._conn.execute(
                    """
                    SELECT
                        d.id, d.sha256, d.blob_id, d.filename, d.mime_type, d.size_bytes,
                        d.extracted_text, d.tags_json, d.amount_cents, d.currency, d.created_at,
                        bm25(documents_fts) AS rank_score,
                        snippet(documents_fts, 3, '[', ']', '...', 16) AS match_snippet
                    FROM documents_fts
                    JOIN documents d ON d.id = documents_fts.doc_id
                    WHERE documents_fts MATCH ?
                      AND EXISTS (SELECT 1 FROM json_each(d.tags_json) WHERE json_each.value = ?)
                    ORDER BY rank_score ASC, d.id DESC
                    LIMIT ?
                    """,
                    (sanitized, tag.strip(), limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT
                        d.id, d.sha256, d.blob_id, d.filename, d.mime_type, d.size_bytes,
                        d.extracted_text, d.tags_json, d.amount_cents, d.currency, d.created_at,
                        bm25(documents_fts) AS rank_score,
                        snippet(documents_fts, 3, '[', ']', '...', 16) AS match_snippet
                    FROM documents_fts
                    JOIN documents d ON d.id = documents_fts.doc_id
                    WHERE documents_fts MATCH ?
                    ORDER BY rank_score ASC, d.id DESC
                    LIMIT ?
                    """,
                    (sanitized, limit),
                ).fetchall()
        except sqlite3.OperationalError:
            return []

        return [
            SearchHit(
                document=_row_to_document(row),
                score=float(row["rank_score"]),
                snippet=str(row["match_snippet"] or ""),
            )
            for row in rows
        ]

    def delete_document(self, doc_id: int) -> bool:
        """Delete a document and its FTS5 entry, seal snapshot, then remove unreferenced blob."""
        self._ensure_open()
        doc = self.get_document(doc_id)
        if doc is None:
            return False

        with self._conn:
            self._conn.execute("DELETE FROM documents_fts WHERE doc_id = ?", (doc_id,))
            self._conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))

        still_referenced = self._conn.execute(
            "SELECT 1 FROM documents WHERE blob_id = ? LIMIT 1",
            (doc.blob_id,),
        ).fetchone()

        self._commit_snapshot(
            action="delete_document",
            payload={"doc_id": doc_id, "sha256": doc.sha256, "blob_id": doc.blob_id},
        )

        if still_referenced is None:
            with contextlib.suppress(OSError):
                self._blob_path(doc.blob_id).unlink(missing_ok=True)
        return True

    def update_document_metadata(
        self,
        doc_id: int,
        *,
        title: str | None = None,
        tags: Sequence[str] | None = None,
    ) -> DocumentRecord:
        """Update document title/tags, sync FTS5 index, seal snapshot, and append audit log."""
        self._ensure_open()
        if not _is_strict_int(doc_id):
            raise TypeError("doc_id must be an integer")
        if title is None and tags is None:
            raise ValueError("At least one of title or tags must be provided")

        doc = self.get_document(doc_id)
        if doc is None:
            raise DocumentNotFoundError(f"Document {doc_id} not found")

        new_filename = _validate_document_title(title) if title is not None else doc.filename
        new_tags = _validate_and_normalize_tags(tags) if tags is not None else doc.tags
        tags_json = json.dumps(list(new_tags), ensure_ascii=False)
        tags_fts = " ".join(new_tags)

        with self._conn:
            self._conn.execute(
                "UPDATE documents SET filename = ?, tags_json = ? WHERE id = ?",
                (new_filename, tags_json, doc_id),
            )
            self._conn.execute("DELETE FROM documents_fts WHERE doc_id = ?", (doc_id,))
            self._conn.execute(
                """
                INSERT INTO documents_fts (doc_id, filename, tags, extracted_text)
                VALUES (?, ?, ?, ?)
                """,
                (doc_id, new_filename, tags_fts, doc.extracted_text),
            )

        self._commit_snapshot(
            action="update_document_metadata",
            payload={
                "doc_id": doc_id,
                "filename": new_filename,
                "tags": list(new_tags),
            },
        )
        updated = self.get_document(doc_id)
        assert updated is not None
        return updated

    def add_ledger_entry(
        self,
        entry_date: str,
        payee: str,
        amount_cents: int,
        currency: str,
        category: str = "uncategorized",
        memo: str = "",
        doc_id: int | None = None,
        external_ref: str = "",
    ) -> tuple[LedgerRecord, bool]:
        """Idempotently record a financial ledger entry in integer cents."""
        self._ensure_open()
        validated_cents = _validate_amount_cents(amount_cents)
        iso_date = _validate_iso_date(entry_date, "entry_date")
        if not isinstance(currency, str):
            raise TypeError("currency must be a string")
        norm_currency = Money(cents=0, currency=currency.strip().upper()).currency

        idempotency_key = _ledger_idempotency_key(
            iso_date,
            validated_cents,
            norm_currency,
            payee,
            external_ref,
        )

        existing = self._conn.execute(
            """
            SELECT id, idempotency_key, doc_id, entry_date, payee,
                   amount_cents, currency, category, memo, created_at
            FROM ledger_entries
            WHERE idempotency_key = ?
            """,
            (idempotency_key,),
        ).fetchone()
        if existing is not None:
            return _row_to_ledger(existing), False

        created_at = utc_now_iso()
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO ledger_entries (
                    idempotency_key, doc_id, entry_date, payee,
                    amount_cents, currency, category, memo, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    idempotency_key,
                    doc_id,
                    iso_date,
                    payee,
                    validated_cents,
                    norm_currency,
                    category,
                    memo,
                    created_at,
                ),
            )
            entry_id = cursor.lastrowid
            assert entry_id is not None

        self._commit_snapshot(
            action="add_ledger_entry",
            payload={
                "entry_id": entry_id,
                "idempotency_key": idempotency_key,
                "amount_cents": validated_cents,
                "currency": norm_currency,
            },
        )

        row = self._conn.execute(
            """
            SELECT id, idempotency_key, doc_id, entry_date, payee,
                   amount_cents, currency, category, memo, created_at
            FROM ledger_entries
            WHERE id = ?
            """,
            (entry_id,),
        ).fetchone()
        assert row is not None
        return _row_to_ledger(row), True

    def add_ledger_entries_batch(
        self,
        entries: Sequence[Mapping[str, object]],
    ) -> tuple[int, int]:
        """Idempotently insert a batch of ledger entries in one transaction and one snapshot."""
        self._ensure_open()
        prepared = [_prepare_ledger_item(item) for item in entries]
        if not prepared:
            return 0, 0

        added_count = 0
        skipped_count = 0
        created_at = utc_now_iso()
        with self._conn:
            for item in prepared:
                cursor = self._conn.execute(
                    """
                    INSERT INTO ledger_entries (
                        idempotency_key, doc_id, entry_date, payee,
                        amount_cents, currency, category, memo, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(idempotency_key) DO NOTHING
                    """,
                    (
                        item.idempotency_key,
                        item.doc_id,
                        item.entry_date,
                        item.payee,
                        item.amount_cents,
                        item.currency,
                        item.category,
                        item.memo,
                        created_at,
                    ),
                )
                if cursor.rowcount == 1:
                    added_count += 1
                else:
                    skipped_count += 1

        if added_count > 0:
            self._commit_snapshot(
                action="add_ledger_entries_batch",
                payload={"added_count": added_count, "skipped_count": skipped_count},
            )
        return added_count, skipped_count

    def list_ledger(self, currency: str | None = None, limit: int = 200) -> list[LedgerRecord]:
        """List ledger entries ordered by entry date descending."""
        self._ensure_open()
        if currency is not None and currency.strip():
            rows = self._conn.execute(
                """
                SELECT id, idempotency_key, doc_id, entry_date, payee,
                       amount_cents, currency, category, memo, created_at
                FROM ledger_entries
                WHERE currency = ?
                ORDER BY entry_date DESC, id DESC
                LIMIT ?
                """,
                (currency.strip().upper(), limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT id, idempotency_key, doc_id, entry_date, payee,
                       amount_cents, currency, category, memo, created_at
                FROM ledger_entries
                ORDER BY entry_date DESC, id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [_row_to_ledger(row) for row in rows]

    def ledger_summary(self) -> dict[str, int]:
        """Return exact integer-cent totals grouped by currency using arbitrary-precision sums."""
        self._ensure_open()
        rows = self._conn.execute(
            """
            SELECT currency, amount_cents
            FROM ledger_entries
            ORDER BY currency ASC
            """
        ).fetchall()
        totals: dict[str, int] = {}
        for row in rows:
            cur = str(row["currency"])
            totals[cur] = totals.get(cur, 0) + int(row["amount_cents"])
        return totals

    def ledger_category_summary(
        self, *, currency: str | None = None
    ) -> list[LedgerCategorySummary]:
        """Return exact cent-accurate income/expense totals grouped by (currency, category)."""
        self._ensure_open()
        if currency is not None and currency.strip():
            rows = self._conn.execute(
                """
                SELECT currency, category, amount_cents
                FROM ledger_entries
                WHERE currency = ?
                """,
                (currency.strip().upper(),),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT currency, category, amount_cents
                FROM ledger_entries
                """
            ).fetchall()

        buckets: dict[tuple[str, str], list[int]] = {}
        for row in rows:
            cur = str(row["currency"])
            cat = str(row["category"]).strip() or "uncategorized"
            amt = int(row["amount_cents"])
            bucket = buckets.setdefault((cur, cat), [0, 0, 0])
            if amt >= 0:
                bucket[0] += amt
            else:
                bucket[1] += -amt
            bucket[2] += 1

        summaries = [
            LedgerCategorySummary(
                currency=cur,
                category=cat,
                income_cents=income,
                expenses_cents=expenses,
                net_cents=income - expenses,
                entry_count=count,
            )
            for (cur, cat), (income, expenses, count) in buckets.items()
        ]
        summaries.sort(key=lambda s: (s.currency, -s.expenses_cents, -s.income_cents, s.category))
        return summaries

    def overview_stats(self, *, today: date | None = None) -> dict[str, object]:
        """Return lightweight dashboard counts and totals without scanning extracted_text."""
        self._ensure_open()
        ref_today = today if today is not None else datetime.now(UTC).date()
        doc_count_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM documents").fetchone()
        document_count = int(doc_count_row["cnt"]) if doc_count_row is not None else 0

        deadline_rows = self._conn.execute(
            "SELECT due_date FROM deadlines WHERE status != 'done'"
        ).fetchall()
        open_deadlines = len(deadline_rows)
        overdue_deadlines = 0
        due_soon_deadlines = 0
        for row in deadline_rows:
            urgency = classify_deadline(date.fromisoformat(str(row["due_date"])), ref_today)
            if urgency == "overdue":
                overdue_deadlines += 1
            elif urgency == "due_soon":
                due_soon_deadlines += 1

        tag_rows = self._conn.execute(
            """
            SELECT DISTINCT json_each.value AS tag
            FROM documents, json_each(documents.tags_json)
            ORDER BY tag ASC
            """
        ).fetchall()
        tags = [str(row["tag"]) for row in tag_rows if str(row["tag"])]

        return {
            "document_count": document_count,
            "open_deadlines": open_deadlines,
            "overdue_deadlines": overdue_deadlines,
            "due_soon_deadlines": due_soon_deadlines,
            "ledger_totals": self.ledger_summary(),
            "tags": tags,
            "generation": self._generation,
        }

    def list_deadlines(
        self,
        include_done: bool = False,
        today: date | None = None,
    ) -> list[DeadlineRecord]:
        """List deadlines with deterministic urgency classification."""
        self._ensure_open()
        ref_today = today if today is not None else datetime.now(UTC).date()
        if include_done:
            rows = self._conn.execute(
                """
                SELECT id, doc_id, due_date, label, kind, status, source_excerpt, created_at
                FROM deadlines
                ORDER BY due_date ASC, id ASC
                """
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT id, doc_id, due_date, label, kind, status, source_excerpt, created_at
                FROM deadlines
                WHERE status != 'done'
                ORDER BY due_date ASC, id ASC
                """
            ).fetchall()

        results: list[DeadlineRecord] = []
        for row in rows:
            due_str = str(row["due_date"])
            urgency = classify_deadline(date.fromisoformat(due_str), ref_today)
            results.append(
                DeadlineRecord(
                    id=int(row["id"]),
                    doc_id=int(row["doc_id"]) if row["doc_id"] is not None else None,
                    due_date=due_str,
                    label=str(row["label"]),
                    kind=str(row["kind"]),
                    status=str(row["status"]),
                    source_excerpt=str(row["source_excerpt"]),
                    created_at=str(row["created_at"]),
                    urgency=urgency,
                )
            )
        return results

    def mark_deadline_done(self, deadline_id: int) -> bool:
        """Mark a deadline as done and persist a new sealed snapshot."""
        self._ensure_open()
        existing = self._conn.execute(
            "SELECT id FROM deadlines WHERE id = ?",
            (deadline_id,),
        ).fetchone()
        if existing is None:
            return False

        with self._conn:
            self._conn.execute(
                "UPDATE deadlines SET status = 'done' WHERE id = ?",
                (deadline_id,),
            )

        self._commit_snapshot(
            action="mark_deadline_done",
            payload={"deadline_id": deadline_id},
        )
        return True

    def verify(self) -> VerificationReport:
        """Run full cryptographic, SQLite, FTS5, key manifest, blob, snapshot, and audit checks."""
        keys = self._require_keys()

        if self._key_manifest_path.is_symlink() or not self._key_manifest_path.is_file():
            raise VaultIntegrityError("Key manifest vault.key.json is missing or a symlink")
        try:
            key_raw = _read_regular_nofollow(
                self._key_manifest_path, max_bytes=_MAX_KEY_MANIFEST_BYTES
            )
            KeyManifest.from_json(key_raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, CryptoError, VaultIntegrityError) as exc:
            raise VaultIntegrityError(f"Key manifest vault.key.json is corrupted: {exc}") from exc

        quick_rows = self._conn.execute("PRAGMA quick_check;").fetchall()
        quick_values = [str(row[0]) for row in quick_rows]
        if quick_values != ["ok"]:
            raise VaultIntegrityError(f"SQLite quick_check failed: {quick_values!r}")

        try:
            self._conn.execute("INSERT INTO documents_fts(documents_fts) VALUES('integrity-check')")
            self._conn.commit()
        except sqlite3.DatabaseError as exc:
            raise VaultIntegrityError(f"SQLite FTS5 integrity-check failed: {exc}") from exc

        snap_path = _snapshot_path(self._vault_dir, self._generation)
        if snap_path.is_symlink() or not snap_path.is_file():
            raise VaultIntegrityError(f"Active sealed snapshot missing: {snap_path.name}")
        try:
            raw_snapshot = _read_regular_nofollow(snap_path)
        except OSError as exc:
            raise VaultIntegrityError(f"Unable to read sealed snapshot: {exc}") from exc
        header, _ = _unpack_snapshot(
            keys.k_db,
            raw_snapshot,
            expected_generation=self._generation,
        )

        doc_rows = self._conn.execute(
            "SELECT id, sha256, blob_id FROM documents ORDER BY id ASC"
        ).fetchall()
        fts_count_row = self._conn.execute("SELECT COUNT(*) AS cnt FROM documents_fts").fetchone()
        fts_count = int(fts_count_row["cnt"]) if fts_count_row is not None else 0
        if fts_count != len(doc_rows):
            raise VaultIntegrityError(
                f"FTS5 index count mismatch: {fts_count} indexed vs {len(doc_rows)} documents"
            )

        blobs_checked = 0
        for row in doc_rows:
            self._read_and_verify_blob(str(row["blob_id"]), str(row["sha256"]))
            blobs_checked += 1

        audit_res = verify_audit_log(
            self._audit_path,
            keys.k_audit,
            pinned_seq=header.audit_seq,
            pinned_head_mac=header.audit_head_mac,
        )

        return VerificationReport(
            ok=True,
            generation=self._generation,
            sqlite_quick_check="ok",
            documents_checked=len(doc_rows),
            blobs_checked=blobs_checked,
            audit_entries_checked=len(audit_res.entries),
            pinned_audit_seq=audit_res.pinned_seq,
            uncommitted_tail=audit_res.uncommitted_tail,
        )

    def export_deadlines_ics(self, *, include_done: bool = False) -> str:
        """Export deadlines as an RFC 5545 VCALENDAR string with CRLF line endings."""
        self._ensure_open()
        deadlines = self.list_deadlines(include_done=include_done)
        items = [
            IcsDeadlineInput(
                deadline_id=d.id,
                due_date=d.due_date,
                label=d.label,
                kind=d.kind,
                urgency=d.urgency,
                source_excerpt=d.source_excerpt,
                created_at=d.created_at,
            )
            for d in deadlines
        ]
        return render_deadlines_ics(items)

    def export_ledger_csv(self) -> str:
        """Export ledger entries to CSV with formula neutralization on every text cell."""
        self._ensure_open()
        entries = self.list_ledger(limit=1_000_000)
        buf = io.StringIO(newline="")
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            [
                "id",
                "entry_date",
                "payee",
                "amount_cents",
                "currency",
                "category",
                "memo",
                "doc_id",
                "created_at",
            ]
        )
        for rec in entries:
            writer.writerow(
                [
                    rec.id,
                    neutralize_csv_cell(rec.entry_date),
                    neutralize_csv_cell(rec.payee),
                    rec.amount_cents,
                    neutralize_csv_cell(rec.currency),
                    neutralize_csv_cell(rec.category),
                    neutralize_csv_cell(rec.memo),
                    "" if rec.doc_id is None else rec.doc_id,
                    neutralize_csv_cell(rec.created_at),
                ]
            )
        return buf.getvalue()

    def rotate_passphrase(
        self,
        old_passphrase: str,
        new_passphrase: str,
        kdf_params: KdfParams | None = None,
    ) -> None:
        """Re-wrap vault.key.json under a new passphrase atomically, audit, and seal."""
        self._ensure_open()
        try:
            key_raw = _read_regular_nofollow(
                self._key_manifest_path, max_bytes=_MAX_KEY_MANIFEST_BYTES
            )
            current_manifest = KeyManifest.from_json(key_raw.decode("utf-8"))
            new_manifest = rewrap_key_manifest(
                current_manifest,
                old_passphrase=old_passphrase,
                new_passphrase=new_passphrase,
                kdf_params=kdf_params,
            )
        except (OSError, UnicodeDecodeError, CryptoError, VaultIntegrityError) as exc:
            raise VaultError("Failed to rotate passphrase: invalid current passphrase") from exc

        _atomic_write_bytes(
            self._key_manifest_path,
            new_manifest.to_json().encode("utf-8"),
            mode=0o600,
        )
        self._commit_snapshot(
            action="rotate_passphrase",
            payload={
                "kdf": new_manifest.kdf,
                "kdf_params": new_manifest.kdf_params.to_dict(),
            },
        )
