"""Comprehensive offline unit tests for vaultdesk.domain (zero I/O)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import date
from typing import Any

import pytest

from vaultdesk.domain import (
    ExtractedDeadline,
    IcsDeadlineInput,
    Money,
    classify_deadline,
    escape_ics_text,
    extract_deadlines,
    extract_invoice_total,
    fold_ics_line,
    neutralize_csv_cell,
    parse_money,
    render_deadlines_ics,
    sanitize_display_filename,
    sanitize_fts5_query,
)

# ---------------------------------------------------------------------------
# Money & parse_money
# ---------------------------------------------------------------------------


class TestMoney:
    def test_construction_and_from_cents(self) -> None:
        m = Money(cents=123456, currency="EUR")
        assert m.cents == 123456
        assert m.currency == "EUR"
        assert Money.from_cents(123456) == m
        assert Money.from_cents(0, "USD") == Money(0, "USD")

    def test_immutability(self) -> None:
        m: Any = Money(100, "EUR")
        with pytest.raises(FrozenInstanceError):
            m.cents = 200

    @pytest.mark.parametrize("bad_cents", [12.34, True, False, "100", None])
    def test_rejects_invalid_cents_type(self, bad_cents: Any) -> None:
        with pytest.raises(TypeError):
            Money(cents=bad_cents, currency="EUR")

    @pytest.mark.parametrize("bad_currency", ["eur", "EU", "EURO", "123", "EÜR", "EU1", ""])
    def test_rejects_invalid_currency(self, bad_currency: str) -> None:
        with pytest.raises(ValueError):
            Money(cents=100, currency=bad_currency)

    def test_arithmetic_same_currency_and_large_values(self) -> None:
        a = Money(10**15 + 1, "EUR")
        b = Money(99, "EUR")
        assert (a + b) == Money(10**15 + 100, "EUR")
        assert (a - b) == Money(10**15 - 98, "EUR")
        assert (-b) == Money(-99, "EUR")
        assert (-Money(0, "EUR")) == Money(0, "EUR")

    def test_arithmetic_currency_mismatch_raises(self) -> None:
        eur = Money(100, "EUR")
        usd = Money(100, "USD")
        with pytest.raises(ValueError, match="Currency mismatch"):
            _ = eur + usd
        with pytest.raises(ValueError, match="Currency mismatch"):
            _ = eur - usd

    def test_arithmetic_wrong_operand_type(self) -> None:
        eur = Money(100, "EUR")
        assert eur.__add__(100) is NotImplemented
        assert eur.__sub__(100) is NotImplemented
        bad_operand: Any = 100
        with pytest.raises(TypeError):
            _ = eur + bad_operand
        with pytest.raises(TypeError):
            _ = eur - bad_operand

    @pytest.mark.parametrize(
        ("money", "expected"),
        [
            (Money(123456, "EUR"), "1234.56 EUR"),
            (Money(-4250, "EUR"), "-42.50 EUR"),
            (Money(-5, "USD"), "-0.05 USD"),
            (Money(-99, "GBP"), "-0.99 GBP"),
            (Money(0, "EUR"), "0.00 EUR"),
            (Money(100000000, "CHF"), "1000000.00 CHF"),
        ],
    )
    def test_format_display(self, money: Money, expected: str) -> None:
        assert money.format_display() == expected


class TestParseMoney:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            # French / European formats
            ("1 234,56 €", Money(123456, "EUR")),
            ("1\u00a0234,56 €", Money(123456, "EUR")),
            ("1\u202f234,56 EUR", Money(123456, "EUR")),
            ("1.234,56 EUR", Money(123456, "EUR")),
            ("-42,50", Money(-4250, "EUR")),
            ("+42,50", Money(4250, "EUR")),
            ("42,5", Money(4250, "EUR")),
            ("100", Money(10000, "EUR")),
            ("0", Money(0, "EUR")),
            ("0,00", Money(0, "EUR")),
            ("-0.00", Money(0, "EUR")),
            ("1 000 000,00 €", Money(100000000, "EUR")),
            ("1.000.000", Money(100000000, "EUR")),
            # US / UK formats
            ("$1,234.56", Money(123456, "USD")),
            ("-$1,234.56", Money(-123456, "USD")),
            ("$-1,234.56", Money(-123456, "USD")),
            ("1234.56", Money(123456, "EUR")),
            ("-0.99", Money(-99, "EUR")),
            ("£99.95", Money(9995, "GBP")),
            ("USD 250.00", Money(25000, "USD")),
            ("1,000,000.00", Money(100000000, "EUR")),
            ("1,000,000", Money(100000000, "EUR")),
        ],
    )
    def test_valid_formats(self, raw: str, expected: Money) -> None:
        assert parse_money(raw) == expected

    def test_explicit_currency_validation(self) -> None:
        assert parse_money("42.50", currency="USD") == Money(4250, "USD")
        assert parse_money("$42.50", currency="USD") == Money(4250, "USD")
        with pytest.raises(ValueError, match="Currency mismatch"):
            parse_money("42,50 €", currency="USD")
        with pytest.raises(ValueError, match="Currency mismatch"):
            parse_money("100 USD", currency="EUR")

    @pytest.mark.parametrize("bad_input", [12.34, 100, True, False, None, ["100"]])
    def test_rejects_non_str(self, bad_input: Any) -> None:
        with pytest.raises(TypeError):
            parse_money(bad_input)

    @pytest.mark.parametrize(
        "malformed",
        [
            "",
            "   ",
            "NaN",
            "nan",
            "Infinity",
            "-Infinity",
            "inf",
            "1e5",
            "1E-2",
            "12.345",
            "12,345",
            "1,23.45",
            "1.23,45",
            "1,234.567",
            "1.234,567",
            "€100 USD",
            "$100 €",
            "--10",
            "+-10",
            "-$-10",
            "1_000",
            "12.",
            ".50",
            ",50",
            "abc",
            "100 eur",
            "100\n00",
        ],
    )
    def test_rejects_malformed_and_ambiguous(self, malformed: str) -> None:
        with pytest.raises(ValueError):
            parse_money(malformed)


# ---------------------------------------------------------------------------
# Security sanitizers
# ---------------------------------------------------------------------------


class TestSecuritySanitizers:
    def test_fts5_normal_and_accented_tokens(self) -> None:
        assert sanitize_fts5_query("facture-2026.pdf échéance EDF") == (
            '"facture-2026.pdf" "échéance" "EDF"'
        )

    @pytest.mark.parametrize(
        ("payload", "expected"),
        [
            ("col:secret OR 1=1", '"col" "secret" "OR" "1" "1"'),
            ("foo* NEAR/3 ^bar", '"foo" "NEAR" "3" "bar"'),
            ('unbalanced "quote AND NOT (test)', '"unbalanced" "quote" "AND" "NOT" "test"'),
            ("foo\x00bar\x07\nbaz\tqux", '"foobar" "baz" "qux"'),
            ("", ""),
            ("   \t\n  ", ""),
            ("*** --- ... :^()", ""),
        ],
    )
    def test_fts5_neutralizes_injection_and_control_chars(
        self, payload: str, expected: str
    ) -> None:
        result = sanitize_fts5_query(payload)
        assert result == expected
        # Every token is cleanly quoted; no unquoted FTS5 operators remain.
        if result:
            for part in result.split(" "):
                assert part.startswith('"') and part.endswith('"')

    def test_fts5_caps_tokens_and_token_length(self) -> None:
        many = " ".join(f"tok{i}" for i in range(25))
        capped = sanitize_fts5_query(many, max_tokens=5, max_token_len=4)
        assert capped == '"tok0" "tok1" "tok2" "tok3" "tok4"'

        long_word = "a" * 100
        assert sanitize_fts5_query(long_word, max_token_len=10) == f'"{"a" * 10}"'

    @pytest.mark.parametrize(
        ("cell", "expected"),
        [
            ("=SUM(A1:A2)", "'=SUM(A1:A2)"),
            ("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0"),
            ("-42.50", "'-42.50"),
            ("@SUM(1+1)", "'@SUM(1+1)"),
            ("\t=1+1", "'\t=1+1"),
            ("\r=1+1", "'\r=1+1"),
            ("   =1+1", "'   =1+1"),
            ("  -100", "'  -100"),
            ("  \tpayload", "'  \tpayload"),
            ("\n=CMD('calc')", "'\n=CMD('calc')"),
            (" \n=1+1", "' \n=1+1"),
            ("\v+1+1", "'\v+1+1"),
            ("\f@SUM(1,2)", "'\f@SUM(1,2)"),
            ("Facture EDF", "Facture EDF"),
            ("1234.56", "1234.56"),
            ("a=b+c", "a=b+c"),
            ("", ""),
        ],
    )
    def test_neutralize_csv_cell(self, cell: str, expected: str) -> None:
        assert neutralize_csv_cell(cell) == expected

    @pytest.mark.parametrize(
        ("raw_name", "expected"),
        [
            ("/etc/passwd", "passwd"),
            (r"C:\Users\alice\..\..\secret\doc.pdf", "doc.pdf"),
            ("../../etc/shadow", "shadow"),
            ("../../../", "unnamed.bin"),
            ("..", "unnamed.bin"),
            (".", "unnamed.bin"),
            ("", "unnamed.bin"),
            ("   ", "unnamed.bin"),
            ("\x00\x01\x02", "unnamed.bin"),
            ("a..b.pdf", "ab.pdf"),
            ("a....b.pdf", "ab.pdf"),
            ("doc\x00\r\n.pdf", "doc.pdf"),
            ("  ...hidden.txt...  ", "hidden.txt"),
            ("facture_2026-03.pdf", "facture_2026-03.pdf"),
        ],
    )
    def test_sanitize_display_filename(self, raw_name: str, expected: str) -> None:
        assert sanitize_display_filename(raw_name) == expected

    def test_sanitize_display_filename_max_len_preserves_extension(self) -> None:
        long_name = "a" * 200 + ".pdf"
        sanitized = sanitize_display_filename(long_name, max_len=180)
        assert len(sanitized) == 180
        assert sanitized.endswith(".pdf")
        assert sanitized == ("a" * 176) + ".pdf"

        no_ext = "b" * 200
        assert sanitize_display_filename(no_ext, max_len=50) == "b" * 50


# ---------------------------------------------------------------------------
# Deadlines & Invoice Total Extraction
# ---------------------------------------------------------------------------


class TestDeadlinesAndInvoices:
    def test_extract_deadlines_french_invoice_and_contract(self) -> None:
        text = """
        FACTURE N° 2026-0042 — EDF
        Date d'émission : 01/03/2026
        Date d'échéance : 31/03/2026
        À payer avant le 15.04.2026 par virement SEPA.
        Date limite de contestation : 2026-05-01.
        Renouvellement automatique : 01-01-2027.
        Préavis de résiliation de 2 mois avant le 01/11/2026.
        """
        deadlines = extract_deadlines(text)
        assert [(d.due_date, d.kind) for d in deadlines] == [
            (date(2026, 3, 31), "deadline"),
            (date(2026, 4, 15), "payment"),
            (date(2026, 5, 1), "deadline"),
            (date(2027, 1, 1), "renewal"),
            (date(2026, 11, 1), "notice"),
        ]
        assert all(isinstance(d, ExtractedDeadline) for d in deadlines)
        assert all(d.source_excerpt for d in deadlines)

    def test_extract_deadlines_english_contract(self) -> None:
        text = """
        SaaS Subscription Agreement
        Due date: 2026-06-30
        Payment due by 15/07/2026
        Contract renews on 2027-01-01
        Notice period ends 2026-11-30
        """
        deadlines = extract_deadlines(text)
        assert [(d.due_date, d.kind) for d in deadlines] == [
            (date(2026, 6, 30), "deadline"),
            (date(2026, 7, 15), "payment"),
            (date(2027, 1, 1), "renewal"),
            (date(2026, 11, 30), "notice"),
        ]

    def test_extract_deadlines_dedup_and_invalid_calendar_dates(self) -> None:
        assert sanitize_display_filename("a.txt", max_len=1) == "a"
        text = """
        Échéance : 31/02/2026
        Échéance : 29/02/2025
        Due date: 2026-13-01
        Échéance : 29/02/2028
        Date limite : 2028-02-29
        Payment due: 29/02/2028
        """
        deadlines = extract_deadlines(text)
        # 29/02/2028 is a valid leap day; duplicate (2028-02-29, "deadline") is deduplicated,
        # while (2028-02-29, "payment") has a distinct kind and is preserved.
        assert [(d.due_date, d.kind) for d in deadlines] == [
            (date(2028, 2, 29), "deadline"),
            (date(2028, 2, 29), "payment"),
        ]

    def test_extract_deadlines_empty(self) -> None:
        assert extract_deadlines("") == []
        assert extract_deadlines("No dates or keywords here.") == []

    @pytest.mark.parametrize(
        ("text", "default_currency", "expected"),
        [
            ("Total TTC : 1 234,56 €", "EUR", Money(123456, "EUR")),
            ("NET À PAYER : 42,50 EUR", "EUR", Money(4250, "EUR")),
            ("Montant à payer\n1.234,56 €", "EUR", Money(123456, "EUR")),
            ("Montant total : 89,90", "EUR", Money(8990, "EUR")),
            ("Amount Due: $1,234.56", "EUR", Money(123456, "USD")),
            ("Total due: £500.00", "EUR", Money(50000, "GBP")),
            ("Balance due: 99.95", "USD", Money(9995, "USD")),
            ("No total marker in this text: 100.00 EUR", "EUR", None),
            ("", "EUR", None),
        ],
    )
    def test_extract_invoice_total(
        self, text: str, default_currency: str, expected: Money | None
    ) -> None:
        assert extract_invoice_total(text, default_currency=default_currency) == expected

    def test_classify_deadline_boundaries(self) -> None:
        today = date(2026, 6, 15)
        assert classify_deadline(date(2026, 6, 14), today, soon_days=14) == "overdue"
        assert classify_deadline(date(2026, 6, 15), today, soon_days=14) == "due_soon"
        assert classify_deadline(date(2026, 6, 29), today, soon_days=14) == "due_soon"
        assert classify_deadline(date(2026, 6, 30), today, soon_days=14) == "upcoming"

        # soon_days=0 boundary
        assert classify_deadline(date(2026, 6, 15), today, soon_days=0) == "due_soon"
        assert classify_deadline(date(2026, 6, 16), today, soon_days=0) == "upcoming"

        with pytest.raises(ValueError):
            classify_deadline(today, today, soon_days=-1)


class TestIcsExport:
    def test_escape_ics_text_escapes_special_chars_and_strips_controls(self) -> None:
        raw = "Facture; EDF, 2026\\ref\r\nLigne 2\x00\x07"
        assert escape_ics_text(raw) == r"Facture\; EDF\, 2026\\ref\nLigne 2"

    def test_fold_ics_line_respects_75_octet_utf8_limit(self) -> None:
        long_line = "SUMMARY:" + ("é" * 50)
        folded = fold_ics_line(long_line)
        segments = folded.split("\r\n")
        assert len(segments) > 1
        assert all(len(seg.encode("utf-8")) <= 75 for seg in segments)
        assert all(seg.startswith(" ") for seg in segments[1:])
        # Unfolding recovers exact original line
        unfolded = segments[0] + "".join(seg[1:] for seg in segments[1:])
        assert unfolded == long_line

    def test_render_deadlines_ics_crlf_and_vevent_fields(self) -> None:
        ics = render_deadlines_ics(
            [
                IcsDeadlineInput(
                    deadline_id=7,
                    due_date="2026-12-20",
                    label="À payer; gaz, eau\\2026\nUrgent",
                    kind="payment",
                    urgency="due_soon",
                    source_excerpt="Montant; 50,00 EUR",
                    created_at="2026-11-30T01:02:03+00:00",
                )
            ]
        )
        assert "\r\n" in ics
        assert "\n" not in ics.replace("\r\n", "")
        assert ics.endswith("\r\n")
        assert "BEGIN:VCALENDAR\r\n" in ics
        assert "BEGIN:VEVENT\r\n" in ics
        assert "UID:deadline-7@vaultdesk.local\r\n" in ics
        assert "DTSTAMP:20261130T010203Z\r\n" in ics
        assert "DTSTART;VALUE=DATE:20261220\r\n" in ics
        assert "DTEND;VALUE=DATE:20261221\r\n" in ics
        assert r"SUMMARY:À payer\; gaz\, eau\\2026\nUrgent" in ics
        assert "END:VEVENT\r\n" in ics
        assert "END:VCALENDAR\r\n" in ics
