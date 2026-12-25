"""SQLite FTS5 schema DDL, store constants, pure validators, and snapshot framing."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import struct
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from vaultdesk.crypto import CryptoError, open_bytes, seal_bytes
from vaultdesk.domain import Money
from vaultdesk.store.audit import VaultIntegrityError

SNAPSHOT_VERSION = 1
MAX_ABS_AMOUNT_CENTS = 10**15
MAX_DOCUMENT_TITLE_CHARS = 200
MAX_DOCUMENT_TAGS = 20
MAX_TAG_CHARS = 40
LOCK_FILENAME = "vault.lock"
KEY_MANIFEST_FILENAME = "vault.key.json"
AUDIT_FILENAME = "audit.jsonl"
BLOBS_DIRNAME = "blobs"
MAX_KEY_MANIFEST_BYTES = 1 * 1024 * 1024
READ_CHUNK_BYTES = 65536

SNAPSHOT_RE = re.compile(r"^vault\.(\d{8})\.sealed$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEADER_FIELDS = frozenset({"version", "generation", "audit_seq", "audit_head_mac", "db_sha256"})

SCHEMA_SQL = """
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


@dataclass(frozen=True, slots=True)
class SnapshotHeader:
    """Validated metadata header framing an encrypted SQLite snapshot."""

    version: int
    generation: int
    audit_seq: int
    audit_head_mac: str
    db_sha256: str


def is_strict_int(value: object) -> bool:
    """Return True when value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def configure_memory_conn(conn: sqlite3.Connection) -> None:
    """Configure an in-memory SQLite connection for RAM-only temp storage and FK enforcement."""
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.row_factory = sqlite3.Row


def blob_aad(blob_id: str, sha256_hex: str) -> bytes:
    """Build domain-separated AAD bytes for an encrypted document blob."""
    return f"vaultdesk:blob:v1:{blob_id}:{sha256_hex}".encode("ascii")


def snapshot_path(vault_dir: Path, generation: int) -> Path:
    """Return the path for a specific sealed snapshot generation."""
    return vault_dir / f"vault.{generation:08d}.sealed"


def list_snapshot_generations(vault_dir: Path) -> list[tuple[int, Path]]:
    """Return all sealed snapshot generations sorted ascending by generation number."""
    found: list[tuple[int, Path]] = []
    for entry in vault_dir.iterdir():
        if not entry.is_file():
            continue
        match = SNAPSHOT_RE.match(entry.name)
        if match is not None:
            found.append((int(match.group(1)), entry))
    found.sort(key=lambda item: item[0])
    return found


def pack_snapshot(
    k_db: bytes,
    db_bytes: bytes,
    *,
    generation: int,
    audit_seq: int,
    audit_head_mac: str,
) -> bytes:
    """Serialize and AES-GCM-seal an in-memory SQLite database snapshot with its JSON header."""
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


def unpack_snapshot(
    k_db: bytes,
    raw: bytes,
    *,
    expected_generation: int,
) -> tuple[SnapshotHeader, bytes]:
    """Verify, authenticate, and decrypt a sealed SQLite snapshot."""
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

    if not isinstance(parsed, Mapping) or set(parsed.keys()) != HEADER_FIELDS:
        raise VaultIntegrityError("Sealed snapshot header schema mismatch")

    version = parsed["version"]
    generation = parsed["generation"]
    audit_seq = parsed["audit_seq"]
    audit_head_mac = parsed["audit_head_mac"]
    db_sha256 = parsed["db_sha256"]

    if not is_strict_int(version) or version != SNAPSHOT_VERSION:
        raise VaultIntegrityError("Unsupported sealed snapshot version")
    if not is_strict_int(generation) or generation != expected_generation:
        raise VaultIntegrityError(
            f"Snapshot generation mismatch: expected {expected_generation}, got {generation!r}"
        )
    if not is_strict_int(audit_seq) or audit_seq < 0:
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
    header = SnapshotHeader(
        version=version,
        generation=generation,
        audit_seq=audit_seq,
        audit_head_mac=audit_head_mac,
        db_sha256=db_sha256,
    )
    return header, db_bytes


def validate_iso_date(value: object, label: str) -> str:
    """Validate and normalize an ISO YYYY-MM-DD date string."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an ISO YYYY-MM-DD string")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO date for {label}: {value!r}") from exc
    return parsed.isoformat()


def validate_amount_cents(value: object) -> int:
    """Validate an integer-cent monetary amount (never float or bool)."""
    if not is_strict_int(value):
        raise TypeError("amount_cents must be an int (never float)")
    assert isinstance(value, int)
    if abs(value) > MAX_ABS_AMOUNT_CENTS:
        raise ValueError(f"amount_cents out of bounds: |{value}| exceeds {MAX_ABS_AMOUNT_CENTS}")
    return value


def normalize_currency(currency: object) -> str:
    """Validate and uppercase an ISO-4217 currency code via Money."""
    if not isinstance(currency, str):
        raise TypeError("currency must be a string")
    return Money(cents=0, currency=currency.strip().upper()).currency


def ledger_idempotency_key(
    iso_date: str,
    amount_cents: int,
    norm_currency: str,
    payee: str,
    external_ref: str,
) -> str:
    """Compute the deterministic SHA-256 idempotency key for a ledger entry."""
    key_material = (
        f"{iso_date}|{amount_cents}|{norm_currency}|{payee.strip().lower()}|{external_ref.strip()}"
    )
    return hashlib.sha256(key_material.encode("utf-8")).hexdigest()


def has_disallowed_control_char(text: str) -> bool:
    """Return True if text contains ASCII control characters or Unicode Cc/Cf characters."""
    return any(
        ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) in {"Cc", "Cf"} for ch in text
    )


def normalize_tags(tags: Sequence[str]) -> tuple[str, ...]:
    """Whitespace-normalize and deduplicate a sequence of tags while preserving order."""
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


def validate_document_title(title: object) -> str:
    """Validate a user-provided document display title against path/control-char hazards."""
    if not isinstance(title, str):
        raise TypeError("title must be a string")
    stripped = " ".join(title.split()).strip()
    if not stripped:
        raise ValueError("title must be a non-empty string")
    if len(stripped) > MAX_DOCUMENT_TITLE_CHARS:
        raise ValueError(f"title must be at most {MAX_DOCUMENT_TITLE_CHARS} characters")
    if has_disallowed_control_char(stripped):
        raise ValueError("title contains invalid control or formatting characters")
    if "/" in stripped or "\\" in stripped or ".." in stripped:
        raise ValueError("title must not contain path separators or '..'")
    cleaned = stripped.strip(" .")
    if not cleaned:
        raise ValueError("title must be a non-empty string")
    return cleaned


def validate_and_normalize_tags(tags: Sequence[str]) -> tuple[str, ...]:
    """Validate, normalize, deduplicate, and bound document tags."""
    if isinstance(tags, (str, bytes)) or not isinstance(tags, Sequence):
        raise TypeError("tags must be a sequence of strings")
    norm_tags = normalize_tags(tags)
    if len(norm_tags) > MAX_DOCUMENT_TAGS:
        raise ValueError(f"At most {MAX_DOCUMENT_TAGS} tags are allowed")
    for tag in norm_tags:
        if len(tag) > MAX_TAG_CHARS:
            raise ValueError(f"Tag exceeds {MAX_TAG_CHARS} characters: {tag!r}")
        if has_disallowed_control_char(tag):
            raise ValueError("Tag contains invalid control or formatting characters")
    return norm_tags
