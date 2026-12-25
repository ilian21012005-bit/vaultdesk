"""Store exceptions, immutable record dataclasses, and SQLite row mappers."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass

from vaultdesk.domain import DeadlineUrgency
from vaultdesk.store.audit import AuditEntry, VaultError
from vaultdesk.store.schema import (
    is_strict_int,
    ledger_idempotency_key,
    normalize_currency,
    validate_amount_cents,
    validate_iso_date,
)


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
class PreparedLedgerEntry:
    """Validated ledger entry ready for idempotent SQLite insertion."""

    idempotency_key: str
    doc_id: int | None
    entry_date: str
    payee: str
    amount_cents: int
    currency: str
    category: str
    memo: str


def prepare_ledger_item(item: Mapping[str, object]) -> PreparedLedgerEntry:
    """Validate a raw mapping into a PreparedLedgerEntry with an idempotency key."""
    if not isinstance(item, Mapping):
        raise TypeError("Each ledger entry must be a mapping")
    for req_key in ("entry_date", "payee", "amount_cents", "currency"):
        if req_key not in item:
            raise ValueError(f"Missing required ledger entry key: {req_key}")

    iso_date = validate_iso_date(item["entry_date"], "entry_date")
    payee = item["payee"]
    if not isinstance(payee, str):
        raise TypeError("payee must be a string")
    amount_cents = validate_amount_cents(item["amount_cents"])
    norm_currency = normalize_currency(item["currency"])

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
    if doc_id is not None and not is_strict_int(doc_id):
        raise TypeError("doc_id must be an int or None")
    assert doc_id is None or isinstance(doc_id, int)

    idem_key = ledger_idempotency_key(iso_date, amount_cents, norm_currency, payee, external_ref)
    return PreparedLedgerEntry(
        idempotency_key=idem_key,
        doc_id=doc_id,
        entry_date=iso_date,
        payee=payee,
        amount_cents=amount_cents,
        currency=norm_currency,
        category=category,
        memo=memo,
    )


def row_to_document(row: sqlite3.Row) -> DocumentRecord:
    """Map a SQLite documents row to an immutable DocumentRecord."""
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


def row_to_ledger(row: sqlite3.Row) -> LedgerRecord:
    """Map a SQLite ledger_entries row to an immutable LedgerRecord."""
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


def row_to_deadline(row: sqlite3.Row, urgency: DeadlineUrgency) -> DeadlineRecord:
    """Map a SQLite deadlines row plus computed urgency to an immutable DeadlineRecord."""
    return DeadlineRecord(
        id=int(row["id"]),
        doc_id=int(row["doc_id"]) if row["doc_id"] is not None else None,
        due_date=str(row["due_date"]),
        label=str(row["label"]),
        kind=str(row["kind"]),
        status=str(row["status"]),
        source_excerpt=str(row["source_excerpt"]),
        created_at=str(row["created_at"]),
        urgency=urgency,
    )
