"""Sealed in-memory SQLite FTS5 store, encrypted blobs, flock, and generational commits."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from types import TracebackType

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
from vaultdesk.domain import sanitize_display_filename
from vaultdesk.store.audit import (
    GENESIS_MAC,
    VaultError,
    VaultIntegrityError,
    append_audit_entry,
    hash_audit_payload,
    utc_now_iso,
    verify_audit_log,
)
from vaultdesk.store.document_ops import (
    delete_document_rows,
    fetch_document,
    find_document_id_by_sha256,
    insert_document_rows,
    query_documents,
    search_documents_fts,
    update_document_rows,
)
from vaultdesk.store.io_utils import (
    acquire_lock,
    atomic_write_bytes,
    fsync_dir,
    read_regular_nofollow,
    release_lock,
    write_all,
)
from vaultdesk.store.ledger_ops import (
    build_deadlines_ics,
    build_ledger_csv,
    compute_ledger_category_summary,
    compute_ledger_summary,
    insert_ledger_entries_batch,
    insert_ledger_entry,
    query_deadlines,
    query_ledger,
    query_overview_stats,
)
from vaultdesk.store.records import (
    DeadlineRecord,
    DocumentNotFoundError,
    DocumentRecord,
    DuplicateDocumentError,
    LedgerCategorySummary,
    LedgerRecord,
    PreparedLedgerEntry,
    SearchHit,
    VaultLockError,
    VerificationReport,
    prepare_ledger_item,
    row_to_document,
    row_to_ledger,
)
from vaultdesk.store.schema import (
    AUDIT_FILENAME,
    BLOBS_DIRNAME,
    HEADER_FIELDS,
    HEX64_RE,
    KEY_MANIFEST_FILENAME,
    LOCK_FILENAME,
    MAX_ABS_AMOUNT_CENTS,
    MAX_DOCUMENT_TAGS,
    MAX_DOCUMENT_TITLE_CHARS,
    MAX_KEY_MANIFEST_BYTES,
    MAX_TAG_CHARS,
    READ_CHUNK_BYTES,
    SCHEMA_SQL,
    SNAPSHOT_RE,
    SNAPSHOT_VERSION,
    SnapshotHeader,
    blob_aad,
    configure_memory_conn,
    is_strict_int,
    ledger_idempotency_key,
    list_snapshot_generations,
    normalize_currency,
    normalize_tags,
    pack_snapshot,
    snapshot_path,
    unpack_snapshot,
    validate_amount_cents,
    validate_and_normalize_tags,
    validate_document_title,
    validate_iso_date,
)

# Backwards-compatible internal aliases preserved for callers importing from vaultdesk.store.vault.
_LOCK_FILENAME = LOCK_FILENAME
_KEY_MANIFEST_FILENAME = KEY_MANIFEST_FILENAME
_AUDIT_FILENAME = AUDIT_FILENAME
_BLOBS_DIRNAME = BLOBS_DIRNAME
_MAX_KEY_MANIFEST_BYTES = MAX_KEY_MANIFEST_BYTES
_READ_CHUNK_BYTES = READ_CHUNK_BYTES
_SNAPSHOT_RE = SNAPSHOT_RE
_HEX64_RE = HEX64_RE
_HEADER_FIELDS = HEADER_FIELDS
_SCHEMA_SQL = SCHEMA_SQL
_SnapshotHeader = SnapshotHeader
_PreparedLedgerEntry = PreparedLedgerEntry
_is_strict_int = is_strict_int
_blob_aad = blob_aad
_snapshot_path = snapshot_path
_list_snapshot_generations = list_snapshot_generations
_pack_snapshot = pack_snapshot
_unpack_snapshot = unpack_snapshot
_configure_memory_conn = configure_memory_conn
_validate_iso_date = validate_iso_date
_validate_amount_cents = validate_amount_cents
_ledger_idempotency_key = ledger_idempotency_key
_prepare_ledger_item = prepare_ledger_item
_normalize_tags = normalize_tags
_validate_document_title = validate_document_title
_validate_and_normalize_tags = validate_and_normalize_tags
_row_to_document = row_to_document
_row_to_ledger = row_to_ledger
_write_all = write_all
_read_regular_nofollow = read_regular_nofollow
_fsync_dir = fsync_dir
_atomic_write_bytes = atomic_write_bytes
_acquire_lock = acquire_lock
_release_lock = release_lock

__all__ = [
    "MAX_ABS_AMOUNT_CENTS",
    "MAX_DOCUMENT_TAGS",
    "MAX_DOCUMENT_TITLE_CHARS",
    "MAX_TAG_CHARS",
    "SNAPSHOT_VERSION",
    "DeadlineRecord",
    "DocumentNotFoundError",
    "DocumentRecord",
    "DuplicateDocumentError",
    "LedgerCategorySummary",
    "LedgerRecord",
    "SearchHit",
    "VaultLockError",
    "VaultStore",
    "VerificationReport",
]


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
        self._blobs_dir = vault_dir / BLOBS_DIRNAME
        self._audit_path = vault_dir / AUDIT_FILENAME
        self._key_manifest_path = vault_dir / KEY_MANIFEST_FILENAME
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
        blobs_dir = target_dir / BLOBS_DIRNAME
        if blobs_dir.is_symlink():
            raise VaultError(f"Blobs directory must not be a symlink: {blobs_dir}")
        blobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(blobs_dir, 0o700)

        lock_fd = _acquire_lock(target_dir / LOCK_FILENAME)
        conn: sqlite3.Connection | None = None
        try:
            key_path = target_dir / KEY_MANIFEST_FILENAME
            if key_path.exists() or list_snapshot_generations(target_dir):
                raise VaultError(f"Vault already initialized at {target_dir}")

            manifest, keys = create_key_manifest(passphrase, kdf_params=kdf_params)
            _atomic_write_bytes(key_path, manifest.to_json().encode("utf-8"), mode=0o600)

            conn = sqlite3.connect(":memory:", check_same_thread=check_same_thread)
            configure_memory_conn(conn)
            conn.executescript(SCHEMA_SQL)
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
        key_path = target_dir / KEY_MANIFEST_FILENAME
        if target_dir.is_symlink() or key_path.is_symlink():
            raise VaultError(f"Refusing to open symlinked vault path: {target_dir}")
        if not target_dir.is_dir() or not key_path.is_file():
            raise VaultError(f"Vault not found at {target_dir}")

        lock_fd = _acquire_lock(target_dir / LOCK_FILENAME)
        conn: sqlite3.Connection | None = None
        try:
            try:
                key_raw = _read_regular_nofollow(key_path, max_bytes=MAX_KEY_MANIFEST_BYTES)
                manifest = KeyManifest.from_json(key_raw.decode("utf-8"))
                keys = unlock_key_manifest(manifest, passphrase)
            except (OSError, UnicodeDecodeError, CryptoError, VaultIntegrityError) as exc:
                raise VaultError("Invalid passphrase or corrupted key manifest") from exc

            snapshots = list_snapshot_generations(target_dir)
            if not snapshots:
                raise VaultIntegrityError("No sealed vault snapshot found")

            latest_gen, latest_path = snapshots[-1]
            try:
                raw_snapshot = _read_regular_nofollow(latest_path)
            except OSError as exc:
                raise VaultIntegrityError(f"Unable to read sealed snapshot: {exc}") from exc

            header, db_bytes = unpack_snapshot(
                keys.k_db,
                raw_snapshot,
                expected_generation=latest_gen,
            )

            conn = sqlite3.connect(":memory:", check_same_thread=check_same_thread)
            try:
                conn.deserialize(db_bytes, name="main")
            except sqlite3.DatabaseError as exc:
                raise VaultIntegrityError(f"Failed to deserialize SQLite database: {exc}") from exc
            configure_memory_conn(conn)

            audit_res = verify_audit_log(
                target_dir / AUDIT_FILENAME,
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
        if not HEX64_RE.fullmatch(blob_id):
            raise VaultIntegrityError(f"Invalid blob identifier: {blob_id!r}")
        return self._blobs_dir / f"{blob_id}.blob"

    def _write_encrypted_blob(self, blob_id: str, sha256_hex: str, raw_bytes: bytes) -> None:
        keys = self._require_keys()
        if self._blobs_dir.is_symlink():
            raise VaultIntegrityError(f"Blobs directory must not be a symlink: {self._blobs_dir}")
        sealed = seal_bytes(keys.k_blob, raw_bytes, aad=blob_aad(blob_id, sha256_hex))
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
            plaintext = open_bytes(keys.k_blob, sealed, aad=blob_aad(blob_id, expected_sha256))
        except CryptoError as exc:
            raise VaultIntegrityError(f"Encrypted blob authentication failed: {blob_id}") from exc

        actual_sha256 = hashlib.sha256(plaintext).hexdigest()
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise VaultIntegrityError(f"Blob SHA-256 mismatch for {blob_id}")
        return plaintext

    def _reload_from_last_snapshot(self) -> None:
        """Reload the in-memory SQLite DB from the last valid sealed snapshot on disk."""
        keys = self._require_keys()
        raw_snapshot = snapshot_path(self._vault_dir, self._generation).read_bytes()
        _, db_bytes = unpack_snapshot(
            keys.k_db,
            raw_snapshot,
            expected_generation=self._generation,
        )
        new_conn = sqlite3.connect(":memory:", check_same_thread=self._check_same_thread)
        try:
            new_conn.deserialize(db_bytes, name="main")
            configure_memory_conn(new_conn)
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
            packed = pack_snapshot(
                keys.k_db,
                db_bytes,
                generation=next_gen,
                audit_seq=entry.seq,
                audit_head_mac=entry.mac,
            )
            _atomic_write_bytes(snapshot_path(self._vault_dir, next_gen), packed, mode=0o600)
        except BaseException:
            if self._generation > 0:
                with contextlib.suppress(Exception):
                    self._reload_from_last_snapshot()
            raise

        self._generation = next_gen
        self._pinned_audit_seq = entry.seq
        self._pinned_audit_head_mac = entry.mac

        # Keep next_gen and previous prev_gen for rollback; remove anything older than prev_gen.
        for gen, path in list_snapshot_generations(self._vault_dir):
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
            validate_amount_cents(amount_cents)
        norm_currency = normalize_currency(currency) if currency is not None else None

        validated_deadlines = [
            (validate_iso_date(due_date, "due_date"), str(label), str(kind), str(source_excerpt))
            for due_date, label, kind, source_excerpt in deadlines
        ]

        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        if find_document_id_by_sha256(self._conn, sha256_hex) is not None:
            raise DuplicateDocumentError(f"Document already exists with sha256 {sha256_hex}")

        safe_filename = sanitize_display_filename(filename)
        norm_tags = validate_and_normalize_tags(tags)
        blob_id = hmac_blob_id(keys.k_id, sha256_hex)
        created_at = utc_now_iso()

        # Step 1: persist encrypted blob atomically before DB commit & snapshot seal.
        blob_path = self._blob_path(blob_id)
        blob_existed = blob_path.exists()
        self._write_encrypted_blob(blob_id, sha256_hex, raw_bytes)

        try:
            doc_id = insert_document_rows(
                self._conn,
                sha256_hex=sha256_hex,
                blob_id=blob_id,
                safe_filename=safe_filename,
                mime_type=mime_type,
                size_bytes=len(raw_bytes),
                extracted_text=extracted_text,
                norm_tags=norm_tags,
                amount_cents=amount_cents,
                norm_currency=norm_currency,
                validated_deadlines=validated_deadlines,
                created_at=created_at,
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
        return fetch_document(self._conn, doc_id)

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
        return query_documents(self._conn, tag=tag, limit=limit)

    def search_documents(
        self,
        query: str,
        tag: str | None = None,
        limit: int = 50,
    ) -> list[SearchHit]:
        """Search documents with FTS5 using sanitized query tokens and BM25 ranking."""
        self._ensure_open()
        return search_documents_fts(self._conn, query, tag=tag, limit=limit)

    def delete_document(self, doc_id: int) -> bool:
        """Delete a document and its FTS5 entry, seal snapshot, then remove unreferenced blob."""
        self._ensure_open()
        doc = self.get_document(doc_id)
        if doc is None:
            return False

        still_referenced = delete_document_rows(self._conn, doc_id, doc.blob_id)

        self._commit_snapshot(
            action="delete_document",
            payload={"doc_id": doc_id, "sha256": doc.sha256, "blob_id": doc.blob_id},
        )

        if not still_referenced:
            with contextlib.suppress(OSError):
                self._blob_path(doc.blob_id).unlink(missing_ok=True)
        return True

    def update_document_metadata(
        self,
        doc_id: int,
        *,
        title: str | None = None,
        tags: Sequence[str] | None = None,
        amount_cents: int | None = None,
        currency: str | None = None,
    ) -> DocumentRecord:
        """Update document metadata, sync FTS5 index, seal snapshot, and append audit log."""
        self._ensure_open()
        if not is_strict_int(doc_id):
            raise TypeError("doc_id must be an integer")
        if title is None and tags is None and amount_cents is None and currency is None:
            raise ValueError("At least one of title, tags, amount_cents, or currency must be given")

        doc = self.get_document(doc_id)
        if doc is None:
            raise DocumentNotFoundError(f"Document {doc_id} not found")

        new_filename = validate_document_title(title) if title is not None else doc.filename
        new_tags = validate_and_normalize_tags(tags) if tags is not None else doc.tags
        new_amount_cents = (
            validate_amount_cents(amount_cents) if amount_cents is not None else doc.amount_cents
        )
        new_currency = normalize_currency(currency) if currency is not None else doc.currency

        update_document_rows(
            self._conn,
            doc_id=doc_id,
            new_filename=new_filename,
            new_tags=new_tags,
            new_amount_cents=new_amount_cents,
            new_currency=new_currency,
            extracted_text=doc.extracted_text,
        )

        audit_payload: dict[str, object] = {
            "doc_id": doc_id,
            "filename": new_filename,
            "tags": list(new_tags),
        }
        if amount_cents is not None or currency is not None:
            audit_payload["amount_cents"] = new_amount_cents
            audit_payload["currency"] = new_currency

        self._commit_snapshot(action="update_document_metadata", payload=audit_payload)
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
        record, created = insert_ledger_entry(
            self._conn,
            entry_date,
            payee,
            amount_cents,
            currency,
            category=category,
            memo=memo,
            doc_id=doc_id,
            external_ref=external_ref,
        )
        if created:
            self._commit_snapshot(
                action="add_ledger_entry",
                payload={
                    "entry_id": record.id,
                    "idempotency_key": record.idempotency_key,
                    "amount_cents": record.amount_cents,
                    "currency": record.currency,
                },
            )
        return record, created

    def add_ledger_entries_batch(
        self,
        entries: Sequence[Mapping[str, object]],
    ) -> tuple[int, int]:
        """Idempotently insert a batch of ledger entries in one transaction and one snapshot."""
        self._ensure_open()
        added_count, skipped_count = insert_ledger_entries_batch(self._conn, entries)
        if added_count > 0:
            self._commit_snapshot(
                action="add_ledger_entries_batch",
                payload={"added_count": added_count, "skipped_count": skipped_count},
            )
        return added_count, skipped_count

    def list_ledger(self, currency: str | None = None, limit: int = 200) -> list[LedgerRecord]:
        """List ledger entries ordered by entry date descending."""
        self._ensure_open()
        return query_ledger(self._conn, currency=currency, limit=limit)

    def ledger_summary(self) -> dict[str, int]:
        """Return exact integer-cent totals grouped by currency using arbitrary-precision sums."""
        self._ensure_open()
        return compute_ledger_summary(self._conn)

    def ledger_category_summary(
        self, *, currency: str | None = None
    ) -> list[LedgerCategorySummary]:
        """Return exact cent-accurate income/expense totals grouped by (currency, category)."""
        self._ensure_open()
        return compute_ledger_category_summary(self._conn, currency=currency)

    def overview_stats(self, *, today: date | None = None) -> dict[str, object]:
        """Return lightweight dashboard counts and totals without scanning extracted_text."""
        self._ensure_open()
        return query_overview_stats(self._conn, generation=self._generation, today=today)

    def list_deadlines(
        self,
        include_done: bool = False,
        today: date | None = None,
    ) -> list[DeadlineRecord]:
        """List deadlines with deterministic urgency classification."""
        self._ensure_open()
        return query_deadlines(self._conn, include_done=include_done, today=today)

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
                self._key_manifest_path, max_bytes=MAX_KEY_MANIFEST_BYTES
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

        snap_path = snapshot_path(self._vault_dir, self._generation)
        if snap_path.is_symlink() or not snap_path.is_file():
            raise VaultIntegrityError(f"Active sealed snapshot missing: {snap_path.name}")
        try:
            raw_snapshot = _read_regular_nofollow(snap_path)
        except OSError as exc:
            raise VaultIntegrityError(f"Unable to read sealed snapshot: {exc}") from exc
        header, _ = unpack_snapshot(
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
        return build_deadlines_ics(self._conn, include_done=include_done)

    def export_ledger_csv(self) -> str:
        """Export ledger entries to CSV with formula neutralization on every text cell."""
        self._ensure_open()
        return build_ledger_csv(self._conn)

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
                self._key_manifest_path, max_bytes=MAX_KEY_MANIFEST_BYTES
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
