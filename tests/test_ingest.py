"""Tests and Red-Team hostile fixture checks for sandboxed ingestion (F05)."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import cast

import pytest

from vaultdesk.domain import Money
from vaultdesk.ingest import (
    FileTooLargeError,
    IngestError,
    ParsedTransaction,
    SandboxError,
    extract_pdf_text_sandboxed,
    ingest_bytes,
    parse_csv_statement,
    parse_markdown_note,
    parse_ofx_statement,
)

HOSTILE_DIR = Path(__file__).parent / "fixtures" / "hostile"


def _load_build_minimal_pdf() -> Callable[[list[str]], bytes]:
    spec = importlib.util.spec_from_file_location("pdf_builder", HOSTILE_DIR / "pdf_builder.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(Callable[[list[str]], bytes], module.build_minimal_pdf)


build_minimal_pdf = _load_build_minimal_pdf()


def _invoice_pdf_bytes() -> bytes:
    return (HOSTILE_DIR / "valid_invoice.pdf").read_bytes()


def test_real_sandboxed_pdf_extraction_and_pipeline() -> None:
    pdf_bytes = _invoice_pdf_bytes()

    extracted = extract_pdf_text_sandboxed(pdf_bytes)
    assert "Facture ACME" in extracted
    assert "1 250,50" in extracted
    assert "15/06/2026" in extracted

    result = ingest_bytes(pdf_bytes, "facture_acme_2026.pdf")
    assert result.safe_filename == "facture_acme_2026.pdf"
    assert result.mime_type == "application/pdf"
    assert result.sha256 == hashlib.sha256(pdf_bytes).hexdigest()
    assert result.size_bytes == len(pdf_bytes)
    assert result.invoice_total == Money(cents=125050, currency="EUR")
    assert len(result.deadlines) == 1
    assert result.deadlines[0].due_date == date(2026, 6, 15)
    assert result.deadlines[0].kind == "deadline"
    assert result.transactions == ()
    assert result.warnings == ()


def test_hostile_corrupted_pdf_raises_sandbox_error() -> None:
    corrupted = (HOSTILE_DIR / "corrupted.pdf").read_bytes()

    with pytest.raises(SandboxError) as exc_info:
        extract_pdf_text_sandboxed(corrupted)

    # Error message must stay bounded and sanitized
    assert len(str(exc_info.value)) <= 360


def test_hostile_shell_script_disguised_as_pdf_rejected() -> None:
    shell_bytes = (HOSTILE_DIR / "shell_as_pdf.pdf").read_bytes()

    with pytest.raises(SandboxError, match="Invalid PDF header"):
        extract_pdf_text_sandboxed(shell_bytes)

    with pytest.raises(SandboxError, match="Invalid PDF header"):
        ingest_bytes(shell_bytes, "invoice.pdf")


@pytest.mark.parametrize(
    ("raw_name", "payload", "expected_safe"),
    [
        ("../../../../etc/passwd", _invoice_pdf_bytes(), "passwd"),
        ("..\\..\\windows\\win.ini", _invoice_pdf_bytes(), "win.ini"),
        ("evil\x00.pdf", _invoice_pdf_bytes(), "evil.pdf"),
        ("../../../../etc/passwd.md", b"# Hello\n", "passwd.md"),
    ],
)
def test_hostile_path_traversal_filenames_neutralized(
    raw_name: str,
    payload: bytes,
    expected_safe: str,
) -> None:
    result = ingest_bytes(payload, raw_name)
    assert result.safe_filename == expected_safe
    assert ".." not in result.safe_filename
    assert "/" not in result.safe_filename
    assert "\\" not in result.safe_filename
    assert "\x00" not in result.safe_filename


def test_hostile_stored_xss_in_markdown_kept_as_inert_text() -> None:
    raw = (HOSTILE_DIR / "xss_note.md").read_bytes()
    result = ingest_bytes(raw, "xss_note.md")

    assert result.mime_type == "text/markdown"
    assert "<script>alert(1)</script><img src=x onerror=alert(2)>" in result.extracted_text
    assert result.invoice_total == Money(cents=42000, currency="EUR")
    assert len(result.deadlines) == 1
    assert result.deadlines[0].due_date == date(2026, 9, 30)


def test_hostile_csv_formula_injection_and_bad_numbers_skipped_with_warnings() -> None:
    raw = (HOSTILE_DIR / "formula_injection.csv").read_bytes()
    result = ingest_bytes(raw, "formula_injection.csv")

    assert result.mime_type == "text/csv"
    assert len(result.warnings) == 7
    assert len(result.transactions) == 3

    assert result.transactions[0] == ParsedTransaction(
        entry_date="2026-05-15",
        payee="ACME Hosting",
        amount_cents=-12990,
        currency="EUR",
        memo="",
        external_ref="REF-001",
    )
    assert result.transactions[1] == ParsedTransaction(
        entry_date="2026-05-23",
        payee="<script>alert(1)</script><img src=x onerror=alert(2)>",
        amount_cents=45025,
        currency="EUR",
        memo="",
        external_ref="REF-002",
    )
    assert result.transactions[2] == ParsedTransaction(
        entry_date="2026-05-24",
        payee="Client Retainer",
        amount_cents=125050,
        currency="EUR",
        memo="",
        external_ref="REF-003",
    )
    assert "<script>alert(1)</script>" in result.extracted_text


def test_csv_debit_credit_and_latin1_support() -> None:
    csv_latin1 = (
        "Date,Description,Debit,Credit,Currency\n"
        "2026-04-01,Café Paris,12.50,,EUR\n"
        "2026-04-02,Remboursement,,45.00,EUR\n"
    ).encode("latin-1")

    text, txs = parse_csv_statement(csv_latin1)
    assert "Café Paris" in text
    assert len(txs) == 2
    assert txs[0].amount_cents == -1250
    assert txs[1].amount_cents == 4500


def test_csv_invalid_header_raises_ingest_error() -> None:
    with pytest.raises(IngestError, match="Invalid CSV statement header"):
        parse_csv_statement(b"foo,bar\n1,2\n")


def test_hostile_ofx_xxe_ignored_and_transactions_extracted() -> None:
    raw = (HOSTILE_DIR / "xxe_statement.ofx").read_bytes()
    result = ingest_bytes(raw, "xxe_statement.ofx")

    assert result.mime_type == "application/x-ofx"
    assert "root:x:0:0" not in result.extracted_text
    assert len(result.warnings) == 1
    assert len(result.transactions) == 2

    assert result.transactions[0] == ParsedTransaction(
        entry_date="2026-05-10",
        payee="EDF & Energie",
        amount_cents=-8450,
        currency="EUR",
        memo="Facture electricite &xxe;",
        external_ref="FIT-2026-001",
    )
    assert result.transactions[1] == ParsedTransaction(
        entry_date="2026-05-12",
        payee="Virement Client SA",
        amount_cents=150000,
        currency="EUR",
        memo="Reglement facture 42",
        external_ref="FIT-2026-002",
    )


def test_ofx_invalid_content_raises_ingest_error() -> None:
    with pytest.raises(IngestError, match="Invalid OFX"):
        parse_ofx_statement(b"just plain text without any ofx markers")


def test_oversized_input_and_output_cap_enforcement() -> None:
    pdf_bytes = _invoice_pdf_bytes()

    # Input size cap
    with pytest.raises(FileTooLargeError):
        extract_pdf_text_sandboxed(pdf_bytes, max_input_bytes=64)

    with pytest.raises(FileTooLargeError):
        ingest_bytes(pdf_bytes, "big.pdf", max_input_bytes=64)

    # Output size cap (real bwrap + prlimit + pdftotext killed when stdout exceeds max_output_bytes)
    large_text_pdf = build_minimal_pdf([f"Line {i:03d} " + ("A" * 60) for i in range(40)])
    with pytest.raises(SandboxError, match="PDF text output exceeded limit"):
        extract_pdf_text_sandboxed(large_text_pdf, max_output_bytes=128)


def test_markdown_nul_stripping_and_unsupported_binary_rejected() -> None:
    assert parse_markdown_note(b"\xef\xbb\xbfHello\x00World\r\nLine 2\r") == "HelloWorld\nLine 2"

    with pytest.raises(IngestError, match="Empty input"):
        ingest_bytes(b"", "empty.txt")

    with pytest.raises(IngestError, match="Unsupported"):
        ingest_bytes(b"\x7fELF\x02\x01\x01\x00binary", "payload.bin")

    with pytest.raises(IngestError, match="Unsupported binary"):
        ingest_bytes(b"\x7fELF\x02\x01\x01\x00binary", "disguised.csv")


def test_pipeline_custom_pdf_extractor_hook() -> None:
    pdf_bytes = _invoice_pdf_bytes()
    result = ingest_bytes(
        pdf_bytes,
        "custom.pdf",
        pdf_extractor=lambda _: "Amount due: $99.50\nPayment due: 2026-12-01",
    )
    assert result.invoice_total == Money(cents=9950, currency="USD")
    assert len(result.deadlines) == 1
    assert result.deadlines[0].due_date == date(2026, 12, 1)


def test_csv_explicit_currency_short_rows_and_exact_size_boundary() -> None:
    raw_csv = (
        b"date,payee,amount,currency,memo\n"
        b"2026-08-01,Stripe,42.50,USD\n"
        b"2026-08-02,Mismatch,10.00 EUR,USD,bad\n"
    )
    warnings: list[str] = []
    _, txs = parse_csv_statement(raw_csv, default_currency="EUR", warnings=warnings)
    assert len(txs) == 1
    assert txs[0].currency == "USD"
    assert txs[0].amount_cents == 4250
    assert txs[0].memo == ""
    assert any("skipped" in w for w in warnings)

    # Exact max_input_bytes boundary succeeds; <= 0 rejected
    exact = b"hello world"
    res = ingest_bytes(exact, "note.md", max_input_bytes=len(exact))
    assert res.extracted_text == "hello world"
    with pytest.raises(ValueError, match="max_input_bytes"):
        ingest_bytes(exact, "note.md", max_input_bytes=0)


def test_csv_field_size_limit_error_raises_ingest_error() -> None:
    prev_limit = csv.field_size_limit()
    try:
        csv.field_size_limit(32)
        oversized_csv = b"date,payee,amount\n2026-08-01," + (b"A" * 64) + b",10.00\n"
        with pytest.raises(IngestError, match="Malformed CSV input"):
            parse_csv_statement(oversized_csv)
    finally:
        csv.field_size_limit(prev_limit)
