"""Pure-Python safe parsers for CSV statements, OFX/SGML statements, and Markdown notes."""

from __future__ import annotations

import csv
import html
import io
import re
import unicodedata
from dataclasses import dataclass
from datetime import date

from vaultdesk.domain import Money, parse_money
from vaultdesk.ingest.sandbox_pdf import IngestError

_RE_HAS_CURRENCY = re.compile(r"[€$£]|\b[A-Z]{3}\b")
_RE_DATE_ISO = re.compile(r"^(\d{4})[-/](\d{2})[-/](\d{2})$")
_RE_DATE_DMY = re.compile(r"^(\d{2})[./-](\d{2})[./-](\d{4})$")
_RE_DATE_COMPACT = re.compile(r"^(\d{4})(\d{2})(\d{2})")

_RE_OFX_CURDEF = re.compile(r"<CURDEF>\s*([A-Za-z]{3})\b", flags=re.IGNORECASE)
_RE_OFX_BLOCK = re.compile(
    r"<STMTTRN>(.*?)(?:</STMTTRN>|(?=<STMTTRN>)|(?=</BANKTRANLIST>)|\Z)",
    flags=re.IGNORECASE | re.DOTALL,
)
_RE_OFX_TAG = re.compile(r"<([A-Za-z0-9_.-]+)>\s*([^<\r\n]*)")
_RE_OFX_MARKER = re.compile(r"(?:OFXHEADER\s*:|<OFX>|<STMTTRN>)", flags=re.IGNORECASE)

_HEADER_ALIASES: dict[str, frozenset[str]] = {
    "date": frozenset(
        {
            "date",
            "date operation",
            "date doperation",
            "date valeur",
            "date comptable",
            "entry date",
            "transaction date",
            "posted date",
            "posting date",
        }
    ),
    "payee": frozenset(
        {
            "libelle",
            "libelle operation",
            "label",
            "payee",
            "description",
            "tiers",
            "merchant",
            "name",
            "beneficiaire",
            "intitule",
        }
    ),
    "amount": frozenset({"montant", "amount", "valeur", "total", "somme"}),
    "debit": frozenset({"debit", "debits", "sortie", "withdrawal"}),
    "credit": frozenset({"credit", "credits", "entree", "deposit"}),
    "currency": frozenset({"devise", "currency", "ccy", "monnaie"}),
    "memo": frozenset(
        {"memo", "note", "notes", "commentaire", "detail", "details", "categorie", "category"}
    ),
    "ref": frozenset({"ref", "reference", "id", "fitid", "external ref", "numero", "num"}),
}


@dataclass(frozen=True, slots=True)
class ParsedTransaction:
    """Normalized financial transaction extracted from CSV or OFX."""

    entry_date: str
    payee: str
    amount_cents: int
    currency: str
    memo: str
    external_ref: str


def _decode_text_bytes(raw_bytes: bytes) -> str:
    if not isinstance(raw_bytes, bytes):
        raise TypeError(f"raw_bytes must be bytes, got {type(raw_bytes).__name__}")
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text = raw_bytes.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:  # pragma: no cover - latin-1 never raises UnicodeDecodeError
        text = raw_bytes.decode("utf-8", errors="replace")
    return text.replace("\x00", "")


def _normalize_header(raw: str) -> str:
    decomposed = unicodedata.normalize("NFKD", raw)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    cleaned = re.sub(r"[^a-z0-9]+", " ", stripped.lower()).strip()
    return cleaned


def _detect_csv_delimiter(sample: str) -> str:
    lines = [line for line in sample.splitlines() if line.strip()][:5]
    if not lines:
        return ","
    first_line = lines[0]
    semicolons = first_line.count(";")
    commas = first_line.count(",")
    if semicolons > commas:
        return ";"
    if commas > semicolons:
        return ","
    try:
        dialect = csv.Sniffer().sniff("\n".join(lines), delimiters=",;")
        return dialect.delimiter if dialect.delimiter in (",", ";") else ","
    except csv.Error:
        return ";" if semicolons > 0 else ","


def _parse_date_iso(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None
    if match := _RE_DATE_ISO.match(text):
        y, m, d = int(match.group(1)), int(match.group(2)), int(match.group(3))
    elif match := _RE_DATE_DMY.match(text):
        d, m, y = int(match.group(1)), int(match.group(2)), int(match.group(3))
    elif match := _RE_DATE_COMPACT.match(text):
        y, m, d = int(match.group(1)), int(match.group(2)), int(match.group(3))
    else:
        return None
    try:
        return date(y, m, d).isoformat()
    except ValueError:
        return None


def _parse_amount_strict(
    raw_amount: str,
    *,
    explicit_currency: str | None,
    default_currency: str,
) -> Money:
    candidate = raw_amount.strip()
    if explicit_currency is not None:
        return parse_money(candidate, currency=explicit_currency)
    if _RE_HAS_CURRENCY.search(candidate) is not None:
        return parse_money(candidate)
    return parse_money(candidate, currency=default_currency)


def _map_csv_headers(headers: list[str]) -> dict[str, int]:
    mapping: dict[str, int] = {}
    for idx, raw_header in enumerate(headers):
        norm = _normalize_header(raw_header)
        for field, aliases in _HEADER_ALIASES.items():
            if field not in mapping and norm in aliases:
                mapping[field] = idx
                break
    return mapping


def _cell(row: list[str], idx: int | None) -> str:
    if idx is None or idx >= len(row):
        return ""
    return row[idx].strip()


def _parse_csv_row_amount(
    row: list[str],
    col_map: dict[str, int],
    *,
    explicit_currency: str | None,
    default_currency: str,
) -> Money:
    raw_amount = _cell(row, col_map.get("amount"))
    if raw_amount:
        return _parse_amount_strict(
            raw_amount,
            explicit_currency=explicit_currency,
            default_currency=default_currency,
        )

    raw_debit = _cell(row, col_map.get("debit"))
    raw_credit = _cell(row, col_map.get("credit"))
    if not raw_debit and not raw_credit:
        raise ValueError("Missing amount, debit, and credit values")

    total: Money | None = None
    if raw_debit:
        debit_money = _parse_amount_strict(
            raw_debit,
            explicit_currency=explicit_currency,
            default_currency=default_currency,
        )
        debit_signed = Money(cents=-abs(debit_money.cents), currency=debit_money.currency)
        total = debit_signed
    if raw_credit:
        credit_money = _parse_amount_strict(
            raw_credit,
            explicit_currency=explicit_currency,
            default_currency=default_currency,
        )
        credit_signed = Money(cents=abs(credit_money.cents), currency=credit_money.currency)
        total = credit_signed if total is None else total + credit_signed

    assert total is not None
    return total


def parse_csv_statement(
    raw_bytes: bytes,
    default_currency: str = "EUR",
    *,
    warnings: list[str] | None = None,
) -> tuple[str, list[ParsedTransaction]]:
    """Parse a FR/EN bank CSV statement into searchable text and exact-cent transactions."""
    Money(cents=0, currency=default_currency)
    text = _decode_text_bytes(raw_bytes)
    if not text.strip():
        raise IngestError("Empty CSV statement")

    delimiter = _detect_csv_delimiter(text)
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)

    header_row: list[str] | None = None
    try:
        for row in reader:
            if any(cell.strip() for cell in row):
                header_row = row
                break
    except csv.Error as exc:
        raise IngestError(f"Malformed CSV input: {exc}") from exc

    if header_row is None:
        raise IngestError("Empty CSV statement")

    col_map = _map_csv_headers(header_row)
    has_amount_col = "amount" in col_map or "debit" in col_map or "credit" in col_map
    if "date" not in col_map or not has_amount_col:
        raise IngestError("Invalid CSV statement header: missing required date or amount column")

    transactions: list[ParsedTransaction] = []
    text_lines: list[str] = []

    try:
        for row_num, row in enumerate(reader, start=2):
            if not any(cell.strip() for cell in row):
                continue

            raw_date = _cell(row, col_map.get("date"))
            entry_date = _parse_date_iso(raw_date)
            if entry_date is None:
                if warnings is not None:
                    warnings.append(f"CSV row {row_num}: skipped invalid date {raw_date!r}")
                continue

            raw_currency = _cell(row, col_map.get("currency")).upper()
            explicit_currency: str | None = None
            if raw_currency:
                try:
                    Money(cents=0, currency=raw_currency)
                    explicit_currency = raw_currency
                except TypeError, ValueError:
                    if warnings is not None:
                        warnings.append(
                            f"CSV row {row_num}: skipped invalid currency {raw_currency!r}"
                        )
                    continue

            try:
                money = _parse_csv_row_amount(
                    row,
                    col_map,
                    explicit_currency=explicit_currency,
                    default_currency=default_currency,
                )
            except (TypeError, ValueError) as exc:
                if warnings is not None:
                    warnings.append(f"CSV row {row_num}: skipped invalid amount ({exc})")
                continue

            payee = _cell(row, col_map.get("payee"))
            memo = _cell(row, col_map.get("memo"))
            external_ref = _cell(row, col_map.get("ref"))

            tx = ParsedTransaction(
                entry_date=entry_date,
                payee=payee,
                amount_cents=money.cents,
                currency=money.currency,
                memo=memo,
                external_ref=external_ref,
            )
            transactions.append(tx)
            parts = [entry_date, payee, money.format_display(), memo, external_ref]
            text_lines.append(" | ".join(part for part in parts if part))
    except csv.Error as exc:
        raise IngestError(f"Malformed CSV input: {exc}") from exc

    return "\n".join(text_lines), transactions


def parse_ofx_statement(
    raw_bytes: bytes,
    default_currency: str = "EUR",
    *,
    warnings: list[str] | None = None,
) -> tuple[str, list[ParsedTransaction]]:
    """Parse an OFX/SGML bank statement without an XML parser (immune to XXE)."""
    Money(cents=0, currency=default_currency)
    text = _decode_text_bytes(raw_bytes)
    if not text.strip() or _RE_OFX_MARKER.search(text) is None:
        raise IngestError("Invalid OFX statement: missing OFX header or STMTTRN blocks")

    stmt_currency = default_currency
    if cur_match := _RE_OFX_CURDEF.search(text):
        candidate_ccy = cur_match.group(1).upper()
        try:
            Money(cents=0, currency=candidate_ccy)
            stmt_currency = candidate_ccy
        except TypeError, ValueError:
            if warnings is not None:
                warnings.append(f"OFX: ignored invalid CURDEF {candidate_ccy!r}")

    transactions: list[ParsedTransaction] = []
    text_lines: list[str] = []

    for idx, block_match in enumerate(_RE_OFX_BLOCK.finditer(text), start=1):
        block = block_match.group(1)
        fields: dict[str, str] = {}
        for tag_match in _RE_OFX_TAG.finditer(block):
            tag = tag_match.group(1).upper()
            val = html.unescape(tag_match.group(2).strip())
            if tag not in fields and val:
                fields[tag] = val

        raw_date = fields.get("DTPOSTED", "")
        entry_date = _parse_date_iso(raw_date)
        if entry_date is None:
            if warnings is not None:
                warnings.append(f"OFX transaction #{idx}: skipped invalid DTPOSTED {raw_date!r}")
            continue

        tx_currency = stmt_currency
        if "CURSYM" in fields:
            candidate = fields["CURSYM"].upper()
            try:
                Money(cents=0, currency=candidate)
                tx_currency = candidate
            except TypeError, ValueError:
                if warnings is not None:
                    warnings.append(f"OFX transaction #{idx}: ignored invalid CURSYM {candidate!r}")

        raw_amount = fields.get("TRNAMT", "")
        try:
            money = parse_money(raw_amount, currency=tx_currency)
        except (TypeError, ValueError) as exc:
            if warnings is not None:
                warnings.append(f"OFX transaction #{idx}: skipped invalid TRNAMT ({exc})")
            continue

        payee = fields.get("NAME", "")
        memo = fields.get("MEMO", "")
        external_ref = fields.get("FITID", "")

        tx = ParsedTransaction(
            entry_date=entry_date,
            payee=payee,
            amount_cents=money.cents,
            currency=money.currency,
            memo=memo,
            external_ref=external_ref,
        )
        transactions.append(tx)
        parts = [entry_date, payee, money.format_display(), memo, external_ref]
        text_lines.append(" | ".join(part for part in parts if part))

    return "\n".join(text_lines), transactions


def parse_markdown_note(raw_bytes: bytes) -> str:
    """Decode untrusted Markdown/plain-text bytes into normalized inert searchable text."""
    if not isinstance(raw_bytes, bytes):
        raise TypeError(f"raw_bytes must be bytes, got {type(raw_bytes).__name__}")
    text = raw_bytes.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\x00", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.strip()
