"""Offline unit and integration tests for vaultdesk.store."""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import stat
import threading
from datetime import date
from pathlib import Path
from typing import cast

import pytest

import vaultdesk.store.vault as vault_mod
from vaultdesk.crypto import KdfParams, KeyManifest, unlock_key_manifest
from vaultdesk.store import (
    MAX_ABS_AMOUNT_CENTS,
    DuplicateDocumentError,
    VaultError,
    VaultIntegrityError,
    VaultLockError,
    VaultStore,
    append_audit_entry,
    hash_audit_payload,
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
