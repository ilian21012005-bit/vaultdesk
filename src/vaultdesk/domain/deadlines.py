"""Deterministic FR/EN deadline extraction, invoice total parsing, and urgency classification."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Literal

from vaultdesk.domain.money import Money, parse_money

DeadlineKind = Literal["payment", "renewal", "notice", "deadline"]
DeadlineUrgency = Literal["overdue", "due_soon", "upcoming"]

_KEYWORD_PATTERNS: tuple[tuple[str, DeadlineKind], ...] = (
    (r"[àa]\s+payer\s+avant", "payment"),
    (r"payment\s+due", "payment"),
    (r"renouvellement", "renewal"),
    (r"renews\s+on", "renewal"),
    (r"pr[ée]avis", "notice"),
    (r"notice\s+period", "notice"),
    (r"[ée]ch[ée]ance", "deadline"),
    (r"date\s+limite", "deadline"),
    (r"due\s+date", "deadline"),
)

_KEYWORD_GROUP = "|".join(f"(?P<kw_{idx}>{pat})" for idx, (pat, _) in enumerate(_KEYWORD_PATTERNS))
_DATE_GROUP = (
    r"(?<!\d)(?:"
    r"(?P<iso_y>\d{4})-(?P<iso_m>\d{2})-(?P<iso_d>\d{2})"
    r"|"
    r"(?P<fr_d>\d{2})[./-](?P<fr_m>\d{2})[./-](?P<fr_y>\d{4})"
    r")(?!\d)"
)

_RE_DEADLINE = re.compile(
    rf"\b(?P<keyword>{_KEYWORD_GROUP})\b"
    rf"(?:[^\n\r]|\r?\n(?!\r?\n)){{0,48}}?"
    rf"{_DATE_GROUP}",
    flags=re.IGNORECASE | re.UNICODE,
)

_RE_INVOICE_TOTAL = re.compile(
    r"\b(?i:total\s+ttc|net\s+[àa]\s+payer|montant\s+[àa]\s+payer|"
    r"montant\s+total|amount\s+due|total\s+due|balance\s+due)\b"
    r"(?:[^\n\r\d€$£]{0,24}(?:\r?\n[^\n\r\d€$£]{0,12})?)"
    r"(?P<amount>"
    r"(?:[+-]\s*)?(?:[€$£]\s*|[A-Z]{3}\s+)?(?:[+-]\s*)?"
    r"\d+(?:[ \u00a0\u202f.,]\d+)*"
    r"(?:\s*(?:[€$£]|[A-Z]{3}\b))?"
    r")",
    flags=re.UNICODE,
)

_RE_HAS_CURRENCY = re.compile(r"[€$£]|\b[A-Z]{3}\b")


@dataclass(frozen=True, slots=True)
class ExtractedDeadline:
    """A deadline deterministically extracted from document text."""

    due_date: date
    label: str
    source_excerpt: str
    kind: DeadlineKind


def _resolve_kind(match: re.Match[str]) -> DeadlineKind:
    for idx, (_, kind) in enumerate(_KEYWORD_PATTERNS):
        if match.group(f"kw_{idx}") is not None:
            return kind
    return "deadline"


def _parse_matched_date(match: re.Match[str]) -> date | None:
    if match.group("iso_y") is not None:
        year = int(match.group("iso_y"))
        month = int(match.group("iso_m"))
        day = int(match.group("iso_d"))
    else:
        day = int(match.group("fr_d"))
        month = int(match.group("fr_m"))
        year = int(match.group("fr_y"))

    try:
        return date(year, month, day)
    except ValueError:
        return None


def _normalize_excerpt(raw: str, max_len: int = 120) -> str:
    collapsed = " ".join(raw.split())
    return collapsed[:max_len]


def extract_deadlines(text: str) -> list[ExtractedDeadline]:
    """Extract and deduplicate valid calendar deadlines from FR/EN document text."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if not text.strip():
        return []

    results: list[ExtractedDeadline] = []
    seen: set[tuple[date, DeadlineKind]] = set()

    for match in _RE_DEADLINE.finditer(text):
        parsed_date = _parse_matched_date(match)
        if parsed_date is None:
            continue

        kind = _resolve_kind(match)
        dedup_key = (parsed_date, kind)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        label = " ".join(match.group("keyword").split()).lower()
        excerpt = _normalize_excerpt(match.group(0))
        results.append(
            ExtractedDeadline(
                due_date=parsed_date,
                label=label,
                source_excerpt=excerpt,
                kind=kind,
            )
        )

    return results


def extract_invoice_total(text: str, default_currency: str = "EUR") -> Money | None:
    """Extract the first valid invoice total near FR/EN total markers."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    # Validate default_currency eagerly even if text has no match.
    Money(cents=0, currency=default_currency)

    if not text.strip():
        return None

    for match in _RE_INVOICE_TOTAL.finditer(text):
        candidate = match.group("amount").strip()
        # Strip trailing punctuation if captured outside numeric groups
        candidate = candidate.rstrip(".,;:")
        has_currency = _RE_HAS_CURRENCY.search(candidate) is not None
        try:
            if has_currency:
                return parse_money(candidate)
            return parse_money(candidate, currency=default_currency)
        except ValueError:
            continue

    return None


def classify_deadline(due_date: date, today: date, soon_days: int = 14) -> DeadlineUrgency:
    """Classify a deadline date relative to `today` and a `soon_days` threshold."""
    if not isinstance(due_date, date):
        raise TypeError(f"due_date must be date, got {type(due_date).__name__}")
    if not isinstance(today, date):
        raise TypeError(f"today must be date, got {type(today).__name__}")
    if isinstance(soon_days, bool) or not isinstance(soon_days, int) or soon_days < 0:
        raise ValueError(f"soon_days must be a non-negative int, got {soon_days!r}")

    if due_date < today:
        return "overdue"
    if due_date <= today + timedelta(days=soon_days):
        return "due_soon"
    return "upcoming"
