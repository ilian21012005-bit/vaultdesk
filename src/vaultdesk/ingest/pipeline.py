"""Unified untrusted document ingestion pipeline."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from vaultdesk.domain import (
    ExtractedDeadline,
    Money,
    extract_deadlines,
    extract_invoice_total,
    sanitize_display_filename,
)
from vaultdesk.ingest.parsers import (
    ParsedTransaction,
    parse_csv_statement,
    parse_markdown_note,
    parse_ofx_statement,
)
from vaultdesk.ingest.sandbox_pdf import (
    FileTooLargeError,
    IngestError,
    SandboxError,
    extract_pdf_text_sandboxed,
)

_PDF_MAGIC = b"%PDF-"
_PDF_MAGIC_WINDOW = 1024
_BINARY_SIGNATURES: tuple[bytes, ...] = (
    b"\x7fELF",
    b"PK\x03\x04",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"\x1f\x8b",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
)


@dataclass(frozen=True, slots=True)
class IngestResult:
    """Normalized output of ingesting an untrusted document."""

    safe_filename: str
    mime_type: str
    sha256: str
    size_bytes: int
    extracted_text: str
    invoice_total: Money | None
    deadlines: tuple[ExtractedDeadline, ...]
    transactions: tuple[ParsedTransaction, ...]
    warnings: tuple[str, ...]


def _looks_like_binary(raw_bytes: bytes) -> bool:
    head = raw_bytes[:1024]
    if any(head.startswith(sig) for sig in _BINARY_SIGNATURES):
        return True
    return b"\x00" in head


def ingest_bytes(
    raw_bytes: bytes,
    filename: str,
    *,
    max_input_bytes: int = 25 * 1024 * 1024,
    default_currency: str = "EUR",
    pdf_extractor: Callable[[bytes], str] | None = None,
) -> IngestResult:
    """Validate, sanitize, extract, and analyze untrusted document bytes."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError(f"raw_bytes must be bytes, got {type(raw_bytes).__name__}")
    if not isinstance(filename, str):
        raise TypeError(f"filename must be str, got {type(filename).__name__}")
    if (
        isinstance(max_input_bytes, bool)
        or not isinstance(max_input_bytes, int)
        or max_input_bytes <= 0
    ):
        raise ValueError(f"max_input_bytes must be a positive int, got {max_input_bytes!r}")

    # Validate currency eagerly
    Money(cents=0, currency=default_currency)

    safe_filename = sanitize_display_filename(filename)

    if not raw_bytes:
        raise IngestError("Empty input file")
    if len(raw_bytes) > max_input_bytes:
        raise FileTooLargeError(
            f"Input size {len(raw_bytes)} exceeds limit of {max_input_bytes} bytes"
        )

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    size_bytes = len(raw_bytes)
    ext = Path(safe_filename).suffix.lower()
    has_pdf_magic = _PDF_MAGIC in raw_bytes[:_PDF_MAGIC_WINDOW]

    warnings: list[str] = []
    transactions: list[ParsedTransaction] = []

    if ext == ".pdf" or has_pdf_magic:
        if not has_pdf_magic:
            raise SandboxError("Invalid PDF header")
        mime_type = "application/pdf"
        if pdf_extractor is not None:
            extracted_text = pdf_extractor(raw_bytes)
        else:
            extracted_text = extract_pdf_text_sandboxed(
                raw_bytes,
                max_input_bytes=max_input_bytes,
            )
    elif ext == ".csv":
        if _looks_like_binary(raw_bytes):
            raise IngestError("Unsupported binary content disguised as CSV")
        mime_type = "text/csv"
        extracted_text, transactions = parse_csv_statement(
            raw_bytes,
            default_currency=default_currency,
            warnings=warnings,
        )
    elif ext in {".ofx", ".qfx"}:
        if _looks_like_binary(raw_bytes):
            raise IngestError("Unsupported binary content disguised as OFX")
        mime_type = "application/x-ofx"
        extracted_text, transactions = parse_ofx_statement(
            raw_bytes,
            default_currency=default_currency,
            warnings=warnings,
        )
    elif ext in {".md", ".markdown"}:
        if _looks_like_binary(raw_bytes):
            raise IngestError("Unsupported binary content disguised as Markdown")
        mime_type = "text/markdown"
        extracted_text = parse_markdown_note(raw_bytes)
    elif ext == ".txt":
        if _looks_like_binary(raw_bytes):
            raise IngestError("Unsupported binary content disguised as text")
        mime_type = "text/plain"
        extracted_text = parse_markdown_note(raw_bytes)
    else:
        raise IngestError(f"Unsupported file format: {safe_filename!r}")

    invoice_total = extract_invoice_total(extracted_text, default_currency=default_currency)
    deadlines = tuple(extract_deadlines(extracted_text))

    return IngestResult(
        safe_filename=safe_filename,
        mime_type=mime_type,
        sha256=sha256,
        size_bytes=size_bytes,
        extracted_text=extracted_text,
        invoice_total=invoice_total,
        deadlines=deadlines,
        transactions=tuple(transactions),
        warnings=tuple(warnings),
    )
