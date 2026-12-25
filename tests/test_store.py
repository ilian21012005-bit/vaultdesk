"""Offline unit and integration tests for vaultdesk.store."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sqlite3
import stat
import struct
import tarfile
import threading
from datetime import date
from pathlib import Path
from typing import cast

import pytest

import vaultdesk.store.vault as vault_mod
from vaultdesk.cli.main import main as cli_main
from vaultdesk.crypto import SEAL_MAGIC, KdfParams, KeyManifest, unlock_key_manifest
from vaultdesk.store import (
    BACKUP_MANIFEST_FILENAME,
    MAX_ABS_AMOUNT_CENTS,
    DocumentNotFoundError,
    DuplicateDocumentError,
    VaultError,
    VaultIntegrityError,
    VaultLockError,
    VaultStore,
    append_audit_entry,
    create_encrypted_backup,
    hash_audit_payload,
    restore_encrypted_backup,
    verify_encrypted_backup,
)

_FAST_KDF = KdfParams.fast_for_tests()
_PASS = "correct-horse-battery-staple-2026"


def _init_fast(vault_dir: Path, passphrase: str = _PASS) -> VaultStore:
    return VaultStore.init_vault(vault_dir, passphrase, kdf_params=_FAST_KDF)


def _all_files_bytes(root: Path) -> dict[Path, bytes]:
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_init_open_close_and_wrong_passphrase(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    store = _init_fast(vault_dir)
    assert store.generation == 1
    assert not store.is_closed
    store.close()
    assert store.is_closed

    # Operations on closed store fail cleanly.
    with pytest.raises(VaultError, match="closed"):
        store.list_documents()

    # Re-initializing an existing vault is rejected.
    with pytest.raises(VaultError, match="already initialized"):
        _init_fast(vault_dir)

    # Wrong passphrase is rejected.
    with pytest.raises(VaultError, match="Invalid passphrase"):
        VaultStore.open_vault(vault_dir, "wrong-passphrase")

    # Context manager open works and releases lock on exit.
    with VaultStore.open(vault_dir, _PASS) as reopened:
        assert reopened.generation == 1
        report = reopened.verify()
        assert report.ok is True
        assert report.sqlite_quick_check == "ok"
        assert report.documents_checked == 0
        assert report.audit_entries_checked == 1
        assert report.uncommitted_tail == ()
    assert reopened.is_closed


def test_flock_prevents_concurrent_open(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir), pytest.raises(VaultLockError):
        VaultStore.open_vault(vault_dir, _PASS)

    # Lock released after context exit.
    with VaultStore.open_vault(vault_dir, _PASS) as store:
        assert store.generation == 1


def test_zero_plaintext_on_disk(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    secret_raw = b"SUPER_SECRET_RAW_PAYLOAD_994812"
    secret_text = "CONFIDENTIAL_EXTRACTED_TEXT_773190"
    secret_filename = "secret_contract_8821.pdf"
    secret_payee = "TOP_SECRET_VENDOR_4412"
    secret_memo = "PRIVATE_MEMO_5590"

    with _init_fast(vault_dir) as store:
        doc = store.add_document(
            raw_bytes=secret_raw,
            filename=f"../../etc/{secret_filename}",
            mime_type="application/pdf",
            extracted_text=secret_text,
            tags=("SECRET_TAG_1102", "finance"),
            amount_cents=12345,
            currency="eur",
            deadlines=(("2026-12-15", "SECRET_DEADLINE_6610", "payment", "pay before 2026-12-15"),),
        )
        assert doc.filename == secret_filename
        assert doc.currency == "EUR"
        assert store.read_document_bytes(doc.id) == secret_raw

        store.add_ledger_entry(
            entry_date="2026-11-20",
            payee=secret_payee,
            amount_cents=-12345,
            currency="EUR",
            category="utilities",
            memo=secret_memo,
            doc_id=doc.id,
        )

    needles = [
        secret_raw,
        secret_text.encode("utf-8"),
        secret_filename.encode("utf-8"),
        b"SECRET_TAG_1102",
        b"SECRET_DEADLINE_6610",
        secret_payee.encode("utf-8"),
        secret_memo.encode("utf-8"),
        b"SQLite format 3",
    ]
    files_data = _all_files_bytes(vault_dir)
    assert files_data
    for path, content in files_data.items():
        for needle in needles:
            assert needle not in content, f"Plaintext leak {needle!r} found in {path}"


def test_fts5_search_diacritics_tags_hostile_queries_and_delete(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        d1 = store.add_document(
            raw_bytes=b"pdf-content-1",
            filename="facture_electricite.pdf",
            mime_type="application/pdf",
            extracted_text="Facture d'électricité EDF avec échéance importante au 15 décembre.",
            tags=("énergie", "factures"),
            deadlines=(("2026-12-15", "échéance EDF", "payment", "échéance au 15 décembre"),),
        )
        d2 = store.add_document(
            raw_bytes=b"pdf-content-2",
            filename="bail_logement.pdf",
            mime_type="application/pdf",
            extracted_text="Contrat de location appartement Lyon avec préavis de trois mois.",
            tags=("logement",),
        )

        # Diacritic-insensitive search (unicode61 remove_diacritics 2).
        hits = store.search_documents("electricite echeance")
        assert len(hits) == 1
        assert hits[0].document.id == d1.id
        assert hits[0].snippet

        # Tag filtering in list and search.
        assert [d.id for d in store.list_documents(tag="logement")] == [d2.id]
        assert store.search_documents("electricite", tag="logement") == []
        assert len(store.search_documents("electricite", tag="énergie")) == 1

        # Hostile FTS5 operator queries must not crash or inject syntax.
        for hostile in (
            'NEAR(facture, "location")',
            "facture*",
            "filename:bail_logement",
            'unbalanced "quote here',
            "AND OR NOT",
            "*** !!! ???",
            "",
        ):
            res = store.search_documents(hostile)
            assert isinstance(res, list)

        # Delete removes doc, FTS5 entry, deadlines, and unreferenced blob.
        blob_path = vault_dir / "blobs" / f"{d1.blob_id}.blob"
        assert blob_path.is_file()
        assert store.delete_document(d1.id) is True
        assert store.delete_document(d1.id) is False
        assert store.get_document(d1.id) is None
        assert store.search_documents("electricite") == []
        assert store.list_deadlines(include_done=True) == []
        assert not blob_path.exists()


def test_sha256_deduplication(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        payload = b"identical-document-bytes"
        first = store.add_document(
            raw_bytes=payload,
            filename="first.txt",
            mime_type="text/plain",
            extracted_text="hello world",
        )
        gen_before = store.generation

        with pytest.raises(DuplicateDocumentError):
            store.add_document(
                raw_bytes=payload,
                filename="duplicate.txt",
                mime_type="text/plain",
                extracted_text="different text",
            )

        assert store.generation == gen_before
        docs = store.list_documents()
        assert len(docs) == 1
        assert docs[0].id == first.id


def test_ledger_integer_cents_idempotency_and_summary(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        with pytest.raises(TypeError):
            store.add_ledger_entry(
                entry_date="2026-11-01",
                payee="Bad Float",
                amount_cents=cast(int, 12.34),
                currency="EUR",
            )

        rec1, created1 = store.add_ledger_entry(
            entry_date="2026-11-01",
            payee="EDF Energie",
            amount_cents=-8950,
            currency="eur",
            category="utilities",
            external_ref="INV-001",
        )
        assert created1 is True
        assert rec1.amount_cents == -8950
        assert rec1.currency == "EUR"

        # Same idempotency key (case/whitespace-normalized payee & ref) -> idempotent!
        gen_before = store.generation
        rec1_dup, created1_dup = store.add_ledger_entry(
            entry_date="2026-11-01",
            payee="  edf energie ",
            amount_cents=-8950,
            currency="EUR",
            category="other",
            external_ref=" INV-001 ",
        )
        assert created1_dup is False
        assert rec1_dup.id == rec1.id
        assert store.generation == gen_before

        _, created2 = store.add_ledger_entry(
            entry_date="2026-11-05",
            payee="Client ACME",
            amount_cents=250000,
            currency="EUR",
            category="income",
        )
        _, created3 = store.add_ledger_entry(
            entry_date="2026-11-10",
            payee="Cloud Host",
            amount_cents=-4999,
            currency="USD",
            category="infra",
        )
        assert created2 is True
        assert created3 is True

        summary = store.ledger_summary()
        assert summary == {"EUR": 241050, "USD": -4999}
        assert all(type(v) is int for v in summary.values())

        eur_entries = store.list_ledger(currency="eur")
        assert len(eur_entries) == 2
        assert len(store.list_ledger()) == 3


def test_deadlines_urgency_and_mark_done(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    ref_today = date(2026, 11, 21)

    with _init_fast(vault_dir) as store:
        store.add_document(
            raw_bytes=b"deadlines-doc",
            filename="notices.txt",
            mime_type="text/plain",
            extracted_text="deadlines",
            deadlines=(
                ("2026-11-10", "overdue bill", "payment", "overdue"),
                ("2026-11-30", "soon renewal", "renewal", "soon"),
                ("2027-02-01", "future notice", "notice", "upcoming"),
            ),
        )

        open_deadlines = store.list_deadlines(include_done=False, today=ref_today)
        assert [(d.label, d.urgency, d.status) for d in open_deadlines] == [
            ("overdue bill", "overdue", "open"),
            ("soon renewal", "due_soon", "open"),
            ("future notice", "upcoming", "open"),
        ]

        overdue_id = open_deadlines[0].id
        assert store.mark_deadline_done(overdue_id) is True
        assert store.mark_deadline_done(999999) is False

        remaining = store.list_deadlines(include_done=False, today=ref_today)
        assert len(remaining) == 2
        assert all(d.id != overdue_id for d in remaining)

        all_deadlines = store.list_deadlines(include_done=True, today=ref_today)
        assert len(all_deadlines) == 3
        done_item = next(d for d in all_deadlines if d.id == overdue_id)
        assert done_item.status == "done"


def test_generational_snapshot_rotation(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        assert store.generation == 1
        assert sorted(p.name for p in vault_dir.glob("vault.*.sealed")) == [
            "vault.00000001.sealed",
        ]

        store.add_document(b"doc1", "a.txt", "text/plain", "alpha")
        assert store.generation == 2
        assert sorted(p.name for p in vault_dir.glob("vault.*.sealed")) == [
            "vault.00000001.sealed",
            "vault.00000002.sealed",
        ]

        store.add_document(b"doc2", "b.txt", "text/plain", "beta")
        assert store.generation == 3
        assert sorted(p.name for p in vault_dir.glob("vault.*.sealed")) == [
            "vault.00000002.sealed",
            "vault.00000003.sealed",
        ]

        store.add_document(b"doc3", "c.txt", "text/plain", "gamma")
        assert store.generation == 4
        assert sorted(p.name for p in vault_dir.glob("vault.*.sealed")) == [
            "vault.00000003.sealed",
            "vault.00000004.sealed",
        ]


def test_integrity_detects_tampered_and_missing_blob(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        doc = store.add_document(b"original-bytes", "doc.bin", "application/octet-stream", "text")
        blob_path = vault_dir / "blobs" / f"{doc.blob_id}.blob"
        original_blob = blob_path.read_bytes()

        # Tamper last byte of encrypted blob.
        tampered = bytearray(original_blob)
        tampered[-1] ^= 0xFF
        blob_path.write_bytes(bytes(tampered))

        with pytest.raises(VaultIntegrityError):
            store.read_document_bytes(doc.id)
        with pytest.raises(VaultIntegrityError):
            store.verify()

        # Missing blob.
        blob_path.unlink()
        with pytest.raises(VaultIntegrityError):
            store.read_document_bytes(doc.id)
        with pytest.raises(VaultIntegrityError):
            store.verify()


def test_integrity_detects_tampered_sealed_db(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"hello", "hello.txt", "text/plain", "hello")
        gen = store.generation

    snap_path = vault_dir / f"vault.{gen:08d}.sealed"
    raw = bytearray(snap_path.read_bytes())
    raw[-1] ^= 0x01
    snap_path.write_bytes(bytes(raw))

    with pytest.raises(VaultIntegrityError):
        VaultStore.open_vault(vault_dir, _PASS)


def test_integrity_detects_tampered_or_truncated_audit_log(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"doc-a", "a.txt", "text/plain", "alpha")
        store.add_document(b"doc-b", "b.txt", "text/plain", "beta")

    audit_path = vault_dir / "audit.jsonl"
    original_lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(original_lines) == 3

    # Tamper action field in line 2.
    tampered_lines = list(original_lines)
    entry = json.loads(tampered_lines[1])
    entry["action"] = "evil_action"
    tampered_lines[1] = json.dumps(entry, separators=(",", ":"), sort_keys=True)
    audit_path.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")

    with pytest.raises(VaultIntegrityError):
        VaultStore.open_vault(vault_dir, _PASS)

    # Truncate audit log below pinned_audit_seq.
    audit_path.write_text(original_lines[0] + "\n", encoding="utf-8")
    with pytest.raises(VaultIntegrityError):
        VaultStore.open_vault(vault_dir, _PASS)


def test_uncommitted_audit_tail_after_simulated_crash(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"doc-1", "one.txt", "text/plain", "one")

    # Simulate a crash right after audit append + fsync, before snapshot seal.
    manifest = KeyManifest.from_json((vault_dir / "vault.key.json").read_text(encoding="utf-8"))
    keys = unlock_key_manifest(manifest, _PASS)
    audit_path = vault_dir / "audit.jsonl"
    existing_lines = audit_path.read_text(encoding="utf-8").splitlines()
    last_entry = json.loads(existing_lines[-1])
    tail_entry = append_audit_entry(
        audit_path,
        keys.k_audit,
        seq=last_entry["seq"] + 1,
        action="add_document",
        payload_hash=hash_audit_payload({"simulated": "crash_before_seal"}),
        prev_mac=last_entry["mac"],
    )

    # Opening must succeed and verify() must report the valid uncommitted tail.
    with VaultStore.open_vault(vault_dir, _PASS) as reopened:
        report = reopened.verify()
        assert report.ok is True
        assert report.pinned_audit_seq == last_entry["seq"]
        assert len(report.uncommitted_tail) == 1
        assert report.uncommitted_tail[0] == tail_entry

        # A subsequent write continues the chain cleanly at seq + 1 and seals a new head.
        reopened.add_document(b"doc-2", "two.txt", "text/plain", "two")
        report_after = reopened.verify()
        assert report_after.ok is True
        assert report_after.uncommitted_tail == ()
        assert report_after.audit_entries_checked == tail_entry.seq + 1


def test_export_ledger_csv_neutralizes_formulas(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_ledger_entry(
            entry_date="2026-11-15",
            payee="=SUM(A1:A10)",
            amount_cents=-1500,
            currency="EUR",
            category="+cmd|' /C calc'!A0",
            memo="-1+1",
        )
        store.add_ledger_entry(
            entry_date="2026-11-16",
            payee="@evil_macro",
            amount_cents=2000,
            currency="EUR",
            category='  =HYPERLINK("http://evil")',
            memo="safe memo",
        )

        csv_text = store.export_ledger_csv()

    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 2

    by_date = {row["entry_date"]: row for row in rows}
    r1 = by_date["2026-11-15"]
    assert r1["payee"] == "'=SUM(A1:A10)"
    assert r1["category"] == "'+cmd|' /C calc'!A0"
    assert r1["memo"] == "'-1+1"
    assert r1["amount_cents"] == "-1500"

    r2 = by_date["2026-11-16"]
    assert r2["payee"] == "'@evil_macro"
    assert r2["category"] == '\'  =HYPERLINK("http://evil")'
    assert r2["memo"] == "safe memo"


def test_passphrase_rotation(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    new_pass = "brand-new-passphrase-2026!"

    with _init_fast(vault_dir) as store:
        doc = store.add_document(b"keep-me", "keep.txt", "text/plain", "kept content")
        with pytest.raises(VaultError, match="rotate passphrase"):
            store.rotate_passphrase("wrong-old-pass", new_pass, kdf_params=_FAST_KDF)

        store.rotate_passphrase(_PASS, new_pass, kdf_params=_FAST_KDF)
        assert store.verify().ok is True

    # Old passphrase no longer unlocks the vault.
    with pytest.raises(VaultError, match="Invalid passphrase"):
        VaultStore.open_vault(vault_dir, _PASS)

    # New passphrase unlocks the vault and preserves all data.
    with VaultStore.open_vault(vault_dir, new_pass) as reopened:
        assert reopened.verify().ok is True
        assert reopened.read_document_bytes(doc.id) == b"keep-me"
        hits = reopened.search_documents("kept")
        assert len(hits) == 1
        assert hits[0].document.id == doc.id


def test_check_same_thread_false_allows_worker_thread(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with VaultStore.init_vault(
        vault_dir,
        _PASS,
        kdf_params=_FAST_KDF,
        check_same_thread=False,
    ) as store:
        store.add_document(b"thread-doc", "t.txt", "text/plain", "hello thread")

    with VaultStore.open_vault(vault_dir, _PASS, check_same_thread=False) as store:
        results: list[int] = []
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                results.append(len(store.list_documents()))
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        t.join(timeout=5.0)
        assert not errors
        assert results == [1]

    # Default check_same_thread=True still enforces thread affinity.
    with VaultStore.open(vault_dir, _PASS) as strict_store:
        thread_err: list[BaseException] = []

        def bad_worker() -> None:
            try:
                strict_store.list_documents()
            except BaseException as exc:
                thread_err.append(exc)

        t2 = threading.Thread(target=bad_worker)
        t2.start()
        t2.join(timeout=5.0)
        assert len(thread_err) == 1
        assert isinstance(thread_err[0], sqlite3.ProgrammingError)


def test_permissions_hardening_0700_and_0600(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    # Pre-create with overly permissive mode to verify explicit chmod hardening.
    vault_dir.mkdir(mode=0o755)
    os.chmod(vault_dir, 0o755)  # noqa: S103

    with _init_fast(vault_dir) as store:
        doc = store.add_document(b"secret", "s.txt", "text/plain", "secret text")
        assert stat.S_IMODE(vault_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((vault_dir / "blobs").stat().st_mode) == 0o700
        assert stat.S_IMODE((vault_dir / "vault.lock").stat().st_mode) == 0o600
        assert stat.S_IMODE((vault_dir / "vault.key.json").stat().st_mode) == 0o600
        snap = vault_dir / f"vault.{store.generation:08d}.sealed"
        assert stat.S_IMODE(snap.stat().st_mode) == 0o600
        blob = vault_dir / "blobs" / f"{doc.blob_id}.blob"
        assert stat.S_IMODE(blob.stat().st_mode) == 0o600


def test_amount_cents_bounds_and_python_overflow_free_summary(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        with pytest.raises(ValueError, match="out of bounds"):
            store.add_document(
                b"doc",
                "big.txt",
                "text/plain",
                "big",
                amount_cents=MAX_ABS_AMOUNT_CENTS + 1,
                currency="EUR",
            )
        with pytest.raises(ValueError, match="out of bounds"):
            store.add_ledger_entry(
                entry_date="2026-11-01",
                payee="Too Big",
                amount_cents=MAX_ABS_AMOUNT_CENTS + 1,
                currency="EUR",
            )
        with pytest.raises(ValueError, match="out of bounds"):
            store.add_ledger_entry(
                entry_date="2026-11-01",
                payee="Too Negative",
                amount_cents=-(MAX_ABS_AMOUNT_CENTS + 1),
                currency="EUR",
            )

        # Sum 10 entries of MAX_ABS_AMOUNT_CENTS (10^16 total, still huge and exact in Python).
        # Verify Python summation handles arbitrarily large sums cleanly.
        large = MAX_ABS_AMOUNT_CENTS
        batch = [
            {
                "entry_date": f"2026-11-{i + 1:02d}",
                "payee": f"Mega {i}",
                "amount_cents": large,
                "currency": "EUR",
                "external_ref": f"REF-{i}",
            }
            for i in range(10)
        ]
        added, skipped = store.add_ledger_entries_batch(batch)
        assert (added, skipped) == (10, 0)
        assert store.ledger_summary() == {"EUR": 10 * large}


def test_add_ledger_entries_batch_idempotency_single_gen_and_prevalidation(
    tmp_path: Path,
) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        gen0 = store.generation

        # Pre-validation rejects entire batch before mutating DB if any entry is invalid.
        with pytest.raises(ValueError, match="out of bounds"):
            store.add_ledger_entries_batch(
                [
                    {
                        "entry_date": "2026-11-01",
                        "payee": "Valid One",
                        "amount_cents": 1000,
                        "currency": "EUR",
                    },
                    {
                        "entry_date": "2026-11-02",
                        "payee": "Invalid Two",
                        "amount_cents": MAX_ABS_AMOUNT_CENTS + 5,
                        "currency": "EUR",
                    },
                ]
            )
        assert store.list_ledger() == []
        assert store.generation == gen0

        # Batch with 3 unique entries + 1 intra-batch duplicate seals only ONCE.
        entries = [
            {
                "entry_date": "2026-11-01",
                "payee": "Alpha",
                "amount_cents": -1500,
                "currency": "eur",
                "external_ref": "R1",
            },
            {
                "entry_date": "2026-11-02",
                "payee": "Beta",
                "amount_cents": 25000,
                "currency": "EUR",
                "external_ref": "R2",
            },
            {
                "entry_date": "2026-11-01",
                "payee": "  alpha ",
                "amount_cents": -1500,
                "currency": "EUR",
                "external_ref": " R1 ",
            },
            {
                "entry_date": "2026-11-03",
                "payee": "Gamma",
                "amount_cents": -500,
                "currency": "USD",
                "external_ref": "R3",
            },
        ]
        added, skipped = store.add_ledger_entries_batch(entries)
        assert (added, skipped) == (3, 1)
        assert store.generation == gen0 + 1

        # Re-submitting identical batch skips all and does NOT increment generation.
        added2, skipped2 = store.add_ledger_entries_batch(entries)
        assert (added2, skipped2) == (0, 4)
        assert store.generation == gen0 + 1


def test_overview_stats_counts_and_totals(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    ref_today = date(2026, 11, 21)
    with _init_fast(vault_dir) as store:
        d1 = store.add_document(
            b"doc-one",
            "one.txt",
            "text/plain",
            "extracted body one",
            tags=("tax", "2026"),
            deadlines=(
                ("2026-11-10", "overdue item", "payment", "overdue"),
                ("2026-11-25", "due soon item", "renewal", "soon"),
                ("2027-01-15", "upcoming item", "notice", "later"),
            ),
        )
        store.add_document(
            b"doc-two",
            "two.txt",
            "text/plain",
            "extracted body two",
            tags=("2026", "bank"),
        )
        store.add_ledger_entries_batch(
            [
                {
                    "entry_date": "2026-11-01",
                    "payee": "Vendor",
                    "amount_cents": -5000,
                    "currency": "EUR",
                    "doc_id": d1.id,
                },
                {
                    "entry_date": "2026-11-02",
                    "payee": "Client",
                    "amount_cents": 20000,
                    "currency": "EUR",
                },
            ]
        )

        stats = store.overview_stats(today=ref_today)
        assert stats == {
            "document_count": 2,
            "open_deadlines": 3,
            "overdue_deadlines": 1,
            "due_soon_deadlines": 1,
            "ledger_totals": {"EUR": 15000},
            "tags": ["2026", "bank", "tax"],
            "generation": store.generation,
        }


def test_commit_snapshot_failure_rolls_back_in_memory_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"committed-doc", "ok.txt", "text/plain", "committed")
        gen_before = store.generation

        real_atomic_write = vault_mod._atomic_write_bytes

        def failing_snapshot_write(path: Path, data: bytes, mode: int = 0o600) -> None:
            if path.name.endswith(".sealed"):
                raise OSError("Simulated ENOSPC during snapshot write")
            real_atomic_write(path, data, mode=mode)

        monkeypatch.setattr(vault_mod, "_atomic_write_bytes", failing_snapshot_write)

        with pytest.raises(OSError, match="Simulated ENOSPC"):
            store.add_document(b"uncommitted-doc", "fail.txt", "text/plain", "should rollback")

        # In-memory DB must have rolled back to match last valid sealed snapshot on disk!
        assert store.generation == gen_before
        docs = store.list_documents()
        assert len(docs) == 1
        assert docs[0].filename == "ok.txt"
        assert store.search_documents("rollback") == []

        # Restoring disk writes allows subsequent commits and full verify() to succeed.
        monkeypatch.setattr(vault_mod, "_atomic_write_bytes", real_atomic_write)
        store.add_document(b"recovered-doc", "recovered.txt", "text/plain", "recovered")
        assert store.generation == gen_before + 1
        assert len(store.list_documents()) == 2
        assert store.verify().ok is True


def test_update_document_metadata_syncs_fts5_and_validates(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        doc = store.add_document(
            raw_bytes=b"invoice-bytes",
            filename="old_invoice.pdf",
            mime_type="application/pdf",
            extracted_text="Facture eau potable 2026",
            tags=("draft", "eau"),
        )
        gen_before = store.generation

        updated = store.update_document_metadata(
            doc.id,
            title="Facture Veolia Novembre 2026.pdf",
            tags=("eau", "  factures   2026  ", "eau", "urgent"),
        )
        assert updated.id == doc.id
        assert updated.filename == "Facture Veolia Novembre 2026.pdf"
        assert updated.tags == ("eau", "factures 2026", "urgent")
        assert store.generation == gen_before + 1

        # Old filename/tag no longer matches; new title/tag matches in FTS5.
        assert store.search_documents("old_invoice") == []
        assert store.search_documents("draft") == []
        hits_title = store.search_documents("Veolia")
        assert [h.document.id for h in hits_title] == [doc.id]
        hits_tag = store.search_documents("urgent")
        assert [h.document.id for h in hits_tag] == [doc.id]

        # Validation failures do not mutate store.
        with pytest.raises(DocumentNotFoundError):
            store.update_document_metadata(99999, title="Valid.pdf")
        for bad_title in ("", "   ", "a" * 201, "../escape.pdf", "bad/slash.pdf"):
            with pytest.raises(ValueError):
                store.update_document_metadata(doc.id, title=bad_title)
        with pytest.raises(ValueError, match="At most 20 tags"):
            store.update_document_metadata(doc.id, tags=[f"tag{i}" for i in range(21)])
        with pytest.raises(ValueError, match="40 characters"):
            store.update_document_metadata(doc.id, tags=["x" * 41])
        with pytest.raises(ValueError, match="At least one"):
            store.update_document_metadata(doc.id)

        assert store.verify().ok is True


def _repack_tar_gz(src_archive: Path, dst_archive: Path, mutator) -> None:
    with tarfile.open(src_archive, "r:gz") as src_tf:
        members: list[tuple[tarfile.TarInfo, bytes]] = []
        for member in src_tf.getmembers():
            extracted = src_tf.extractfile(member)
            data = extracted.read() if extracted is not None else b""
            members.append((member, data))
    mutated = mutator(members)
    with tarfile.open(dst_archive, "w:gz") as dst_tf:
        for info, data in mutated:
            if info.isreg():
                info.size = len(data)
                dst_tf.addfile(info, io.BytesIO(data))
            else:
                dst_tf.addfile(info)


def test_encrypted_backup_zero_plaintext_and_verification(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    secret_raw = b"BACKUP_SECRET_DOC_BYTES_918273"
    secret_text = "BACKUP_SECRET_TEXT_445566"
    secret_name = "confidentiel_backup_2026.pdf"
    secret_payee = "SECRET_BACKUP_PAYEE_7788"

    with _init_fast(vault_dir) as store:
        store.add_document(
            raw_bytes=secret_raw,
            filename=secret_name,
            mime_type="application/pdf",
            extracted_text=secret_text,
            tags=("backup-tag",),
        )
        store.add_ledger_entry("2026-11-01", secret_payee, -5000, "EUR", category="tests")

    # Add decoy temp/wal/shm files to ensure backup strictly ignores them.
    (vault_dir / "vault.db.wal").write_bytes(b"WAL_JUNK")
    (vault_dir / "vault.db.shm").write_bytes(b"SHM_JUNK")
    (vault_dir / "blobs" / "temp.tmp").write_bytes(b"TEMP_JUNK")

    backup_path = tmp_path / "backups" / "vault.tar.gz"
    summary = create_encrypted_backup(vault_dir, backup_path)
    assert summary["output"] == str(backup_path)
    assert summary["file_count"] >= 4
    assert summary["bytes"] == backup_path.stat().st_size
    assert len(summary["sha256"]) == 64
    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600

    verify_res = verify_encrypted_backup(backup_path)
    assert verify_res["ok"] is True
    assert verify_res["file_count"] == summary["file_count"]
    assert verify_res["archive_sha256"] == summary["sha256"]

    # Zero-plaintext check inside every decompressed member of the backup archive.
    needles = [
        secret_raw,
        secret_text.encode("utf-8"),
        secret_name.encode("utf-8"),
        secret_payee.encode("utf-8"),
        b"SQLite format 3",
        b"WAL_JUNK",
        b"SHM_JUNK",
        b"TEMP_JUNK",
    ]
    with tarfile.open(backup_path, "r:gz") as tf:
        names = tf.getnames()
        assert BACKUP_MANIFEST_FILENAME in names
        assert "vault.key.json" in names
        assert "vault.lock" not in names
        assert all(not n.endswith((".wal", ".shm", ".tmp")) for n in names)
        for member in tf.getmembers():
            stream = tf.extractfile(member)
            assert stream is not None
            raw_member = stream.read()
            for needle in needles:
                assert needle not in raw_member

    # Symlink vault_dir or output symlink rejected.
    symlink_vault = tmp_path / "vault-link"
    symlink_vault.symlink_to(vault_dir)
    with pytest.raises(VaultError, match="symlink"):
        create_encrypted_backup(symlink_vault, tmp_path / "out.tar.gz")

    symlink_out = tmp_path / "out-link.tar.gz"
    symlink_out.symlink_to(tmp_path / "target.tar.gz")
    with pytest.raises(VaultError, match="symlink"):
        create_encrypted_backup(vault_dir, symlink_out)


def test_verify_encrypted_backup_rejects_hostile_and_tampered_archives(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"hello-world", "note.txt", "text/plain", "hello world")

    good = tmp_path / "good.tar.gz"
    create_encrypted_backup(vault_dir, good)

    # 1. Path traversal (..)
    bad_traversal = tmp_path / "traversal.tar.gz"

    def _add_traversal(members: list[tuple[tarfile.TarInfo, bytes]]):
        evil = tarfile.TarInfo(name="../evil.txt")
        data = b"pwned"
        evil.size = len(data)
        return [*members, (evil, data)]

    _repack_tar_gz(good, bad_traversal, _add_traversal)
    with pytest.raises(VaultIntegrityError, match="traversal"):
        verify_encrypted_backup(bad_traversal)

    # 2. Absolute path
    bad_abs = tmp_path / "abs.tar.gz"

    def _add_abs(members: list[tuple[tarfile.TarInfo, bytes]]):
        evil = tarfile.TarInfo(name="/etc/passwd")
        data = b"root:x:0:0"
        evil.size = len(data)
        return [*members, (evil, data)]

    _repack_tar_gz(good, bad_abs, _add_abs)
    with pytest.raises(VaultIntegrityError, match="Absolute"):
        verify_encrypted_backup(bad_abs)

    # 3. Symlink member
    bad_sym = tmp_path / "sym.tar.gz"

    def _add_sym(members: list[tuple[tarfile.TarInfo, bytes]]):
        evil = tarfile.TarInfo(name="evil-link")
        evil.type = tarfile.SYMTYPE
        evil.linkname = "/etc/passwd"
        return [*members, (evil, b"")]

    _repack_tar_gz(good, bad_sym, _add_sym)
    with pytest.raises(VaultIntegrityError, match="Symlinks"):
        verify_encrypted_backup(bad_sym)

    # 4. Hardlink member
    bad_lnk = tmp_path / "lnk.tar.gz"

    def _add_lnk(members: list[tuple[tarfile.TarInfo, bytes]]):
        evil = tarfile.TarInfo(name="evil-hardlink")
        evil.type = tarfile.LNKTYPE
        evil.linkname = "vault.key.json"
        return [*members, (evil, b"")]

    _repack_tar_gz(good, bad_lnk, _add_lnk)
    with pytest.raises(VaultIntegrityError, match="hardlinks"):
        verify_encrypted_backup(bad_lnk)

    # 5. FIFO member
    bad_fifo = tmp_path / "fifo.tar.gz"

    def _add_fifo(members: list[tuple[tarfile.TarInfo, bytes]]):
        evil = tarfile.TarInfo(name="evil-fifo")
        evil.type = tarfile.FIFOTYPE
        return [*members, (evil, b"")]

    _repack_tar_gz(good, bad_fifo, _add_fifo)
    with pytest.raises(VaultIntegrityError, match="FIFO"):
        verify_encrypted_backup(bad_fifo)

    # 6. Duplicate member
    bad_dup = tmp_path / "dup.tar.gz"

    def _add_dup(members: list[tuple[tarfile.TarInfo, bytes]]):
        info, data = members[0]
        dup_info = tarfile.TarInfo(name=info.name)
        dup_info.size = len(data)
        return [*members, (dup_info, data)]

    _repack_tar_gz(good, bad_dup, _add_dup)
    with pytest.raises(VaultIntegrityError, match="Duplicate"):
        verify_encrypted_backup(bad_dup)

    # 7. Missing manifest
    bad_no_manifest = tmp_path / "no-manifest.tar.gz"
    _repack_tar_gz(
        good,
        bad_no_manifest,
        lambda ms: [(i, d) for i, d in ms if i.name != BACKUP_MANIFEST_FILENAME],
    )
    with pytest.raises(VaultIntegrityError, match=r"Missing backup-manifest\.json"):
        verify_encrypted_backup(bad_no_manifest)

    # 8. Unmanifested extra file
    bad_extra = tmp_path / "extra.tar.gz"

    def _add_extra(members: list[tuple[tarfile.TarInfo, bytes]]):
        extra = tarfile.TarInfo(name="rogue.bin")
        data = b"rogue"
        extra.size = len(data)
        return [*members, (extra, data)]

    _repack_tar_gz(good, bad_extra, _add_extra)
    with pytest.raises(VaultIntegrityError, match="unmanifested"):
        verify_encrypted_backup(bad_extra)

    # 9. Missing manifested file
    bad_missing = tmp_path / "missing-file.tar.gz"
    _repack_tar_gz(
        good,
        bad_missing,
        lambda ms: [(i, d) for i, d in ms if i.name != "audit.jsonl"],
    )
    with pytest.raises(VaultIntegrityError, match="missing manifested"):
        verify_encrypted_backup(bad_missing)

    # 10. Tampered file contents (same byte length, wrong SHA-256)
    bad_tamper = tmp_path / "tampered.tar.gz"

    def _tamper_blob(members: list[tuple[tarfile.TarInfo, bytes]]):
        out = []
        for info, data in members:
            if info.name.startswith("blobs/") and len(data) > 0:
                flipped = bytes([data[0] ^ 0xFF]) + data[1:]
                out.append((info, flipped))
            else:
                out.append((info, data))
        return out

    _repack_tar_gz(good, bad_tamper, _tamper_blob)
    with pytest.raises(VaultIntegrityError, match="SHA-256 mismatch"):
        verify_encrypted_backup(bad_tamper)

    # 11. Malformed manifest JSON
    bad_json = tmp_path / "bad-json.tar.gz"
    _repack_tar_gz(
        good,
        bad_json,
        lambda ms: [(i, b"{not-json" if i.name == BACKUP_MANIFEST_FILENAME else d) for i, d in ms],
    )
    with pytest.raises(VaultIntegrityError, match=r"Malformed backup-manifest\.json"):
        verify_encrypted_backup(bad_json)

    # 12. Manifest digest mismatch vs size check
    bad_size = tmp_path / "bad-size.tar.gz"

    def _tamper_manifest_size(members: list[tuple[tarfile.TarInfo, bytes]]):
        out = []
        for info, data in members:
            if info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"]["audit.jsonl"]["size"] = 999999
                raw = json.dumps(obj).encode("utf-8")
                out.append((info, raw))
            else:
                out.append((info, data))
        return out

    _repack_tar_gz(good, bad_size, _tamper_manifest_size)
    with pytest.raises(VaultIntegrityError, match="Size mismatch"):
        verify_encrypted_backup(bad_size)

    # Suppress unused hashlib warning if any
    assert hashlib.sha256(b"").hexdigest()


def test_title_and_tag_reject_control_and_bidi_chars(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        doc = store.add_document(
            raw_bytes=b"control-test",
            filename="safe.txt",
            mime_type="text/plain",
            extracted_text="hello",
            tags=("initial",),
        )

        for bad in ("bad\x00title", "bad\x1b[31mtitle", "bad\u202etitle", "bad\x7ftitle"):
            with pytest.raises(ValueError, match="control"):
                store.update_document_metadata(doc.id, title=bad)
            with pytest.raises(ValueError, match="control"):
                store.update_document_metadata(doc.id, tags=[bad])
            with pytest.raises(ValueError, match="control"):
                store.add_document(
                    b"other-" + bad.encode("utf-8"), "other.txt", "text/plain", "x", tags=[bad]
                )

        # Internal whitespace normalization still works cleanly for valid titles and tags
        updated = store.update_document_metadata(
            doc.id,
            title="  Facture   EDF   2026.pdf  ",
            tags=["  energie   verte  "],
        )
        assert updated.filename == "Facture EDF 2026.pdf"
        assert updated.tags == ("energie verte",)


def test_backup_lock_and_symlink_ancestor_hardening(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"locked-doc", "locked.txt", "text/plain", "locked content")

        # While VaultStore holds vault.lock, backup with acquire_lock=True raises VaultLockError
        with pytest.raises(VaultLockError):
            create_encrypted_backup(vault_dir, tmp_path / "blocked.tar.gz")

        # CLI backup fails cleanly with exit code 1 while vault is locked
        rc = cli_main(
            [
                "--vault",
                str(vault_dir),
                "--json",
                "backup",
                "--output",
                str(tmp_path / "cli-blocked.tar.gz"),
            ]
        )
        assert rc == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["ok"] is False
        assert "locked" in err_payload["error"].lower()

        # In-process caller holding lock can explicitly pass acquire_lock=False
        unlocked_bak = tmp_path / "inproc.tar.gz"
        res = create_encrypted_backup(vault_dir, unlocked_bak, acquire_lock=False)
        assert res["file_count"] >= 3
        assert verify_encrypted_backup(unlocked_bak)["ok"] is True

    # Symlinked ancestor (both existing and dangling) must be rejected before mkdir
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_dir)
    with pytest.raises(VaultError, match="symlink"):
        create_encrypted_backup(vault_dir, sym_parent / "nested" / "backup.tar.gz")

    dangling_parent = tmp_path / "dangling_parent"
    dangling_parent.symlink_to(tmp_path / "nonexistent_target")
    with pytest.raises(VaultError, match="symlink"):
        create_encrypted_backup(vault_dir, dangling_parent / "nested" / "backup.tar.gz")


def test_verify_encrypted_backup_hardening_regressions(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"hello-world", "note.txt", "text/plain", "hello world")

    good = tmp_path / "good.tar.gz"
    create_encrypted_backup(vault_dir, good)

    def _repack_with_manifest_update(
        dst_archive: Path,
        transform_members,
    ) -> None:
        with tarfile.open(good, "r:gz") as src_tf:
            raw_members: list[tuple[tarfile.TarInfo, bytes]] = []
            for m in src_tf.getmembers():
                f = src_tf.extractfile(m)
                raw_members.append((m, f.read() if f is not None else b""))
        updated_members = transform_members(raw_members)
        with tarfile.open(dst_archive, "w:gz") as dst_tf:
            for info, data in updated_members:
                info.size = len(data)
                dst_tf.addfile(info, io.BytesIO(data))

    # 1. Oversized vault.key.json (> 1 MiB) rejected without buffering unbounded data
    oversized_key_arc = tmp_path / "oversized-key.tar.gz"

    def _make_oversized_key(members):
        huge_key = b"{" + b" " * (1024 * 1024 + 64) + b"}"
        huge_sha = hashlib.sha256(huge_key).hexdigest()
        out = []
        for info, data in members:
            if info.name == "vault.key.json":
                out.append((info, huge_key))
            elif info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"]["vault.key.json"] = {"sha256": huge_sha, "size": len(huge_key)}
                out.append((info, json.dumps(obj).encode("utf-8")))
            else:
                out.append((info, data))
        return out

    _repack_with_manifest_update(oversized_key_arc, _make_oversized_key)
    with pytest.raises(VaultIntegrityError, match="maximum allowed size"):
        verify_encrypted_backup(oversized_key_arc)

    # 2. Truncated sealed snapshot (< SEAL_MAGIC + 12 + 16) rejected
    trunc_snap_arc = tmp_path / "trunc-snap.tar.gz"

    def _make_trunc_snap(members):
        snap_name = next(i.name for i, _ in members if i.name.startswith("vault.0"))
        hdr = json.dumps(
            {
                "version": 1,
                "generation": int(snap_name.split(".")[1]),
                "audit_seq": 0,
                "audit_head_mac": "0" * 64,
                "db_sha256": "a" * 64,
            }
        ).encode("utf-8")
        trunc_snap = struct.pack(">I", len(hdr)) + hdr + SEAL_MAGIC + b"short"
        snap_sha = hashlib.sha256(trunc_snap).hexdigest()
        out = []
        for info, data in members:
            if info.name == snap_name:
                out.append((info, trunc_snap))
            elif info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"][snap_name] = {"sha256": snap_sha, "size": len(trunc_snap)}
                out.append((info, json.dumps(obj).encode("utf-8")))
            else:
                out.append((info, data))
        return out

    _repack_with_manifest_update(trunc_snap_arc, _make_trunc_snap)
    with pytest.raises(VaultIntegrityError, match="truncated"):
        verify_encrypted_backup(trunc_snap_arc)

    # 2b. Oversized snapshot header length (> 64 KiB) rejected before allocation
    huge_hdr_arc = tmp_path / "huge-snap-hdr.tar.gz"

    def _make_huge_snap_hdr(members):
        snap_name = next(i.name for i, _ in members if i.name.startswith("vault.0"))
        bad_snap = struct.pack(">I", 2 * 1024 * 1024) + SEAL_MAGIC + b"x" * 64
        snap_sha = hashlib.sha256(bad_snap).hexdigest()
        out = []
        for info, data in members:
            if info.name == snap_name:
                out.append((info, bad_snap))
            elif info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"][snap_name] = {"sha256": snap_sha, "size": len(bad_snap)}
                out.append((info, json.dumps(obj).encode("utf-8")))
            else:
                out.append((info, data))
        return out

    _repack_with_manifest_update(huge_hdr_arc, _make_huge_snap_hdr)
    with pytest.raises(VaultIntegrityError, match="invalid header length"):
        verify_encrypted_backup(huge_hdr_arc)

    # 3. Invalid snapshot header fields (wrong generation / bad version / non-hex mac)
    bad_snap_hdr_arc = tmp_path / "bad-snap-hdr.tar.gz"

    def _make_bad_snap_hdr(members):
        snap_name = next(i.name for i, _ in members if i.name.startswith("vault.0"))
        hdr = json.dumps(
            {
                "version": 1,
                "generation": 999999,
                "audit_seq": 0,
                "audit_head_mac": "0" * 64,
                "db_sha256": "a" * 64,
            }
        ).encode("utf-8")
        bad_snap = struct.pack(">I", len(hdr)) + hdr + SEAL_MAGIC + b"x" * 32
        snap_sha = hashlib.sha256(bad_snap).hexdigest()
        out = []
        for info, data in members:
            if info.name == snap_name:
                out.append((info, bad_snap))
            elif info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"][snap_name] = {"sha256": snap_sha, "size": len(bad_snap)}
                out.append((info, json.dumps(obj).encode("utf-8")))
            else:
                out.append((info, data))
        return out

    _repack_with_manifest_update(bad_snap_hdr_arc, _make_bad_snap_hdr)
    with pytest.raises(VaultIntegrityError, match="generation mismatch"):
        verify_encrypted_backup(bad_snap_hdr_arc)

    # 4. Manifested arbitrary extra file (evil.sh) rejected
    evil_manifest_arc = tmp_path / "evil-manifest.tar.gz"

    def _make_evil_manifest(members):
        evil_data = b"#!/bin/sh\necho pwned\n"
        evil_info = tarfile.TarInfo(name="evil.sh")
        evil_info.size = len(evil_data)
        out = []
        for info, data in members:
            if info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"]["evil.sh"] = {
                    "sha256": hashlib.sha256(evil_data).hexdigest(),
                    "size": len(evil_data),
                }
                obj["file_count"] = len(obj["files"])
                out.append((info, json.dumps(obj).encode("utf-8")))
            else:
                out.append((info, data))
        out.append((evil_info, evil_data))
        return out

    _repack_with_manifest_update(evil_manifest_arc, _make_evil_manifest)
    with pytest.raises(VaultIntegrityError, match="Forbidden manifest file path"):
        verify_encrypted_backup(evil_manifest_arc)

    # 5. Non-canonical tar member paths rejected (trailing slash, dot segment, double slash)
    for bad_member_name in ("vault.key.json/", "blobs/.", f"blobs//{'a' * 64}.blob"):
        bad_canon_arc = tmp_path / "bad-canon.tar.gz"

        def _make_non_canon(members, bad_name: str = bad_member_name):
            evil = tarfile.TarInfo(name=bad_name)
            data = b"junk"
            evil.size = len(data)
            return [*members, (evil, data)]

        _repack_with_manifest_update(bad_canon_arc, _make_non_canon)
        with pytest.raises(VaultIntegrityError):
            verify_encrypted_backup(bad_canon_arc)


def test_store_hardening_close_clears_keys_iso_currency_and_verify_checks(
    tmp_path: Path,
) -> None:
    vault_dir = tmp_path / "vault"
    store = _init_fast(vault_dir)
    try:
        # Strict ISO-4217 currency validation in store methods
        with pytest.raises(ValueError, match="ISO-4217"):
            store.add_document(
                b"bad-ccy", "inv.txt", "text/plain", "text", amount_cents=100, currency="EURO"
            )
        with pytest.raises(ValueError, match="ISO-4217"):
            store.add_ledger_entry("2026-11-01", "Shop", -100, "INVALID")
        with pytest.raises(ValueError, match="ISO-4217"):
            store.add_ledger_entries_batch(
                [
                    {
                        "entry_date": "2026-11-01",
                        "payee": "Shop",
                        "amount_cents": -100,
                        "currency": "12",
                    }
                ]
            )

        # Add valid doc, then verify catches deleted/corrupted vault.key.json
        store.add_document(b"valid-doc", "valid.txt", "text/plain", "searchable content")
        assert store.verify().ok is True

        key_path = vault_dir / "vault.key.json"
        saved_key = key_path.read_text(encoding="utf-8")
        key_path.write_text("{corrupt", encoding="utf-8")
        with pytest.raises(VaultIntegrityError, match=r"vault\.key\.json"):
            store.verify()
        key_path.write_text(saved_key, encoding="utf-8")
        assert store.verify().ok is True

        # Verify catches FTS5 index desynchronization
        store._conn.execute("DELETE FROM documents_fts")
        store._conn.commit()
        with pytest.raises(VaultIntegrityError, match="FTS5"):
            store.verify()
    finally:
        store.close()

    # Closing clears in-memory key reference
    assert store._keys is None


def test_backup_verify_rejects_gzip_bomb_member_cap_and_bad_blob_magic(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"real-payload", "doc.txt", "text/plain", "hello")

    good = tmp_path / "good.tar.gz"
    create_encrypted_backup(vault_dir, good)

    # 1. Member count cap enforced
    with pytest.raises(VaultIntegrityError, match="maximum member count"):
        verify_encrypted_backup(good, max_members=1)

    # 2. Uncompressed byte cap (gzip bomb defense) enforced
    with pytest.raises(VaultIntegrityError, match="maximum uncompressed size"):
        verify_encrypted_backup(good, max_uncompressed_bytes=64)

    # 3. Corrupted blob magic (non-VD01 payload even with matching manifest SHA-256) rejected
    bad_blob_arc = tmp_path / "bad-blob-magic.tar.gz"
    with tarfile.open(good, "r:gz") as src_tf:
        members = []
        for m in src_tf.getmembers():
            fh = src_tf.extractfile(m)
            members.append((m, fh.read() if fh is not None else b""))

    blob_name = next(info.name for info, _ in members if info.name.startswith("blobs/"))
    fake_blob = b"XXXX" + b"\x00" * 64
    fake_sha = hashlib.sha256(fake_blob).hexdigest()
    with tarfile.open(bad_blob_arc, "w:gz") as dst_tf:
        for info, data in members:
            if info.name == blob_name:
                out_data = fake_blob
            elif info.name == BACKUP_MANIFEST_FILENAME:
                obj = json.loads(data.decode("utf-8"))
                obj["files"][blob_name] = {"sha256": fake_sha, "size": len(fake_blob)}
                out_data = json.dumps(obj).encode("utf-8")
            else:
                out_data = data
            info.size = len(out_data)
            dst_tf.addfile(info, io.BytesIO(out_data))

    with pytest.raises(VaultIntegrityError, match="invalid magic"):
        verify_encrypted_backup(bad_blob_arc)


def test_backup_verify_stops_real_gzip_bomb_and_sparse_before_decompression(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gzip
    from typing import IO, cast

    # 1. Tiny .tar.gz (~65 KiB on disk) carrying a 64 MiB zero-filled member
    bomb_size = 64 * 1024 * 1024
    bomb_arc = tmp_path / "bomb-member.tar.gz"
    zero_chunk = b"\x00" * (1024 * 1024)

    class _ZeroReader(io.RawIOBase):
        def __init__(self, total: int) -> None:
            self._rem = total

        def read(self, size: int = -1) -> bytes:
            if self._rem <= 0:
                return b""
            n = self._rem if size < 0 else min(size, self._rem, len(zero_chunk))
            self._rem -= n
            return zero_chunk[:n]

    with (
        gzip.GzipFile(bomb_arc, mode="wb", mtime=0) as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as tf,
    ):
        info = tarfile.TarInfo(name=f"blobs/{'a' * 64}.blob")
        info.size = bomb_size
        tf.addfile(info, cast(IO[bytes], _ZeroReader(bomb_size)))

    assert bomb_arc.stat().st_size < 256 * 1024

    decompressed_bytes = 0
    orig_read = gzip.GzipFile.read

    def _counting_read(self: gzip.GzipFile, size: int = -1) -> bytes:
        nonlocal decompressed_bytes
        chunk = orig_read(self, size)
        decompressed_bytes += len(chunk)
        return chunk

    monkeypatch.setattr(gzip.GzipFile, "read", _counting_read)
    with pytest.raises(VaultIntegrityError, match="maximum uncompressed size"):
        verify_encrypted_backup(bomb_arc, max_uncompressed_bytes=256 * 1024)
    assert decompressed_bytes < 512 * 1024

    # 2. Stream bomb via giant 4 MiB PAX extended header -> bounded reader aborts immediately
    pax_bomb_arc = tmp_path / "bomb-pax.tar.gz"
    pax_payload = b"1000000 comment=" + (b"x" * (4 * 1024 * 1024)) + b"\n"
    with (
        gzip.GzipFile(pax_bomb_arc, mode="wb", mtime=0) as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as tf,
    ):
        pax_info = tarfile.TarInfo(name="PaxHeader")
        pax_info.type = tarfile.XHDTYPE
        pax_info.size = len(pax_payload)
        tf.addfile(pax_info, io.BytesIO(pax_payload))

    decompressed_bytes = 0
    with pytest.raises(VaultIntegrityError, match="maximum uncompressed size"):
        verify_encrypted_backup(pax_bomb_arc, max_uncompressed_bytes=128 * 1024)
    assert decompressed_bytes < 256 * 1024

    # 3. Sparse tar member (GNUTYPE_SPARSE) rejected cleanly
    sparse_arc = tmp_path / "sparse.tar.gz"
    with (
        gzip.GzipFile(sparse_arc, mode="wb", mtime=0) as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as tf,
    ):
        sp = tarfile.TarInfo(name="vault.key.json")
        sp.type = tarfile.GNUTYPE_SPARSE
        sp.size = 0
        tf.addfile(sp, io.BytesIO(b""))

    with pytest.raises(VaultIntegrityError, match="Sparse"):
        verify_encrypted_backup(sparse_arc)


def test_rotate_passphrase_rejects_oversized_key_manifest(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        key_path = vault_dir / "vault.key.json"
        key_path.write_bytes(b"{" + b" " * (1024 * 1024 + 64) + b"}")
        with pytest.raises(VaultError, match="Failed to rotate passphrase"):
            store.rotate_passphrase(_PASS, "new-pass-456")


def test_restore_encrypted_backup_round_trip_and_permissions(tmp_path: Path) -> None:
    src_vault = tmp_path / "src_vault"
    secret_payload = b"RESTORE_ROUND_TRIP_SECRET_BYTES_2026"
    with _init_fast(src_vault) as store:
        doc = store.add_document(
            raw_bytes=secret_payload,
            filename="contrat_assurance.pdf",
            mime_type="application/pdf",
            extracted_text="Contrat assurance habitation echeance 2027-01-15",
            tags=("assurance", "maison"),
            amount_cents=24900,
            currency="EUR",
            deadlines=(("2027-01-15", "Renouvellement assurance", "renewal", "2027-01-15"),),
        )
        store.add_ledger_entry(
            entry_date="2026-12-01",
            payee="Assureur Alpha",
            amount_cents=-24900,
            currency="EUR",
            category="insurance",
        )
        expected_gen = store.generation

    archive_path = tmp_path / "vault.tar.gz"
    backup_info = create_encrypted_backup(src_vault, archive_path)
    verified = verify_encrypted_backup(archive_path)
    assert verified["ok"] is True

    # Restore into a non-existent nested target directory
    restored_vault = tmp_path / "nested" / "restored_vault"
    restored_info = restore_encrypted_backup(archive_path, restored_vault)
    assert restored_info["ok"] is True
    assert restored_info["target"] == str(restored_vault)
    assert restored_info["archive_sha256"] == backup_info["sha256"]
    assert restored_info["file_count"] == backup_info["file_count"]
    assert not (restored_vault / BACKUP_MANIFEST_FILENAME).exists()

    # Check strict POSIX permissions (0700 on dirs, 0600 on files)
    if os.name == "posix":
        assert stat.S_IMODE(restored_vault.stat().st_mode) == 0o700
        assert stat.S_IMODE((restored_vault / "blobs").stat().st_mode) == 0o700
        for item in restored_vault.rglob("*"):
            if item.is_file():
                assert stat.S_IMODE(item.stat().st_mode) == 0o600
            elif item.is_dir():
                assert stat.S_IMODE(item.stat().st_mode) == 0o700

    # Open restored vault and verify search, blob read, ledger, deadlines, and audit chain
    with VaultStore.open_vault(restored_vault, _PASS) as reopened:
        assert reopened.generation == expected_gen
        report = reopened.verify()
        assert report.ok is True
        assert report.documents_checked == 1
        assert report.blobs_checked == 1
        assert reopened.read_document_bytes(doc.id) == secret_payload
        hits = reopened.search_documents("assurance habitation")
        assert len(hits) == 1
        assert hits[0].document.id == doc.id
        assert reopened.ledger_summary() == {"EUR": -24900}
        assert len(reopened.list_deadlines()) == 1

    # Restore into an existing empty directory also succeeds
    empty_dir = tmp_path / "empty_restore"
    empty_dir.mkdir(mode=0o755)
    assert restore_encrypted_backup(archive_path, empty_dir)["ok"] is True
    if os.name == "posix":
        assert stat.S_IMODE(empty_dir.stat().st_mode) == 0o700
    with VaultStore.open_vault(empty_dir, _PASS) as reopened_empty:
        assert reopened_empty.verify().ok is True


def test_restore_encrypted_backup_rejects_tampered_non_empty_symlinks_and_toctou(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import vaultdesk.store.backup as backup_mod

    src_vault = tmp_path / "src_vault"
    with _init_fast(src_vault) as store:
        store.add_document(b"hello-restore", "note.txt", "text/plain", "hello restore")

    good = tmp_path / "good.tar.gz"
    create_encrypted_backup(src_vault, good)

    # 1. Tampered archive fails before creating target or its missing parent
    tampered = tmp_path / "tampered.tar.gz"
    raw = bytearray(good.read_bytes())
    raw[-1] ^= 0xFF
    tampered.write_bytes(bytes(raw))
    untouched = tmp_path / "missing_parent" / "target"
    with pytest.raises(VaultIntegrityError):
        restore_encrypted_backup(tampered, untouched)
    assert not untouched.exists()
    assert not untouched.parent.exists()

    # 2. Archive containing traversal path or symlink member rejected
    evil_arc = tmp_path / "evil-traversal.tar.gz"
    with tarfile.open(good, "r:gz") as src_tf, tarfile.open(evil_arc, "w:gz") as dst_tf:
        for m in src_tf.getmembers():
            fh = src_tf.extractfile(m)
            dst_tf.addfile(m, io.BytesIO(fh.read() if fh is not None else b""))
        trav = tarfile.TarInfo(name="../escape.txt")
        trav_data = b"pwned"
        trav.size = len(trav_data)
        dst_tf.addfile(trav, io.BytesIO(trav_data))
    evil_target = tmp_path / "evil_target"
    with pytest.raises(VaultIntegrityError):
        restore_encrypted_backup(evil_arc, evil_target)
    assert not evil_target.exists()
    assert not (tmp_path / "escape.txt").exists()

    # 3. Non-empty target directory rejected without disturbing existing content
    non_empty = tmp_path / "non_empty"
    non_empty.mkdir()
    sentinel = non_empty / "keep.txt"
    sentinel.write_text("do-not-touch", encoding="utf-8")
    with pytest.raises(VaultError, match="not empty"):
        restore_encrypted_backup(good, non_empty)
    assert sentinel.read_text(encoding="utf-8") == "do-not-touch"

    # 4. Regular file target rejected
    file_target = tmp_path / "file_target"
    file_target.write_text("existing-file", encoding="utf-8")
    with pytest.raises(VaultError, match="not a directory"):
        restore_encrypted_backup(good, file_target)

    # 5. Symlink target, dangling symlink target, symlink ancestor, and symlink archive rejected
    real_empty = tmp_path / "real_empty"
    real_empty.mkdir()
    sym_target = tmp_path / "sym_target"
    sym_target.symlink_to(real_empty)
    with pytest.raises(VaultError, match="symlink"):
        restore_encrypted_backup(good, sym_target)

    dangling_target = tmp_path / "dangling_target"
    dangling_target.symlink_to(tmp_path / "does_not_exist")
    with pytest.raises(VaultError, match="symlink"):
        restore_encrypted_backup(good, dangling_target)

    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_empty)
    with pytest.raises(VaultError, match="symlink"):
        restore_encrypted_backup(good, sym_parent / "child")

    sym_archive = tmp_path / "sym_archive.tar.gz"
    sym_archive.symlink_to(good)
    with pytest.raises(VaultError, match="symlink"):
        restore_encrypted_backup(sym_archive, tmp_path / "from_sym")

    # 6. Invalid relative dot target rejected
    with pytest.raises(VaultError, match="Invalid restore target"):
        restore_encrypted_backup(good, Path("."))

    # 7. TOCTOU: archive changing between verify and extract aborts and cleans up staging dir
    toctou_parent = tmp_path / "toctou_parent"
    toctou_parent.mkdir()
    toctou_target = toctou_parent / "restored"
    real_verify = backup_mod.verify_encrypted_backup

    def _swap_after_verify(archive: Path, **kwargs):
        res = real_verify(archive, **kwargs)
        mutated = bytearray(archive.read_bytes())
        mutated[-1] ^= 0x01
        archive.write_bytes(bytes(mutated))
        return res

    swappable = tmp_path / "swappable.tar.gz"
    swappable.write_bytes(good.read_bytes())
    monkeypatch.setattr(backup_mod, "verify_encrypted_backup", _swap_after_verify)
    with pytest.raises(VaultIntegrityError, match="changed during restore"):
        restore_encrypted_backup(swappable, toctou_target)
    assert not toctou_target.exists()
    assert list(toctou_parent.iterdir()) == []
