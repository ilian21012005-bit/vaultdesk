"""Minimal pure-Python valid PDF builder for real sandboxed pdftotext testing."""

from __future__ import annotations


def _escape_pdf_winansi(text: str) -> str:
    raw = text.encode("cp1252")
    escaped = bytearray()
    for byte in raw:
        if byte in (0x28, 0x29, 0x5C):
            escaped.extend(b"\\" + bytes([byte]))
        elif byte < 32 or byte > 126:
            escaped.extend(f"\\{byte:03o}".encode("ascii"))
        else:
            escaped.append(byte)
    return escaped.decode("ascii")


def build_minimal_pdf(lines: list[str]) -> bytes:
    """Build a valid single-page PDF 1.4 document with Helvetica WinAnsiEncoding text."""
    ops = ["BT", "/F1 12 Tf", "72 720 Td", "14 TL"]
    for idx, line in enumerate(lines):
        encoded = _escape_pdf_winansi(line)
        if idx == 0:
            ops.append(f"({encoded}) Tj")
        else:
            ops.append(f"T* ({encoded}) Tj")
    ops.append("ET")
    stream = "\n".join(ops).encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
        (
            b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>\nendobj\n"
        ),
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)
