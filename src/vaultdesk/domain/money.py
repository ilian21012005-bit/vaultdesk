"""Exact integer-cent monetary representation and strict string parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Self

_SYMBOL_TO_CURRENCY: dict[str, str] = {
    "€": "EUR",
    "$": "USD",
    "£": "GBP",
}

_RE_PREFIX_SYMBOL = re.compile(r"^([€$£])\s*(.*)$")
_RE_PREFIX_ISO = re.compile(r"^([A-Z]{3})\s+(.*)$")
_RE_SUFFIX_SYMBOL = re.compile(r"^(.*?)\s*([€$£])$")
_RE_SUFFIX_ISO = re.compile(r"^(.*?)\s+([A-Z]{3})$")

_RE_SPACE_THOUSANDS = re.compile(r"^(\d{1,3}(?:[ \u00a0\u202f]\d{3})+)(?:[.,](\d{1,2}))?$")
_RE_FR_BOTH = re.compile(r"^(\d{1,3}(?:\.\d{3})+),(\d{1,2})$")
_RE_US_BOTH = re.compile(r"^(\d{1,3}(?:,\d{3})+)\.(\d{1,2})$")
_RE_SINGLE_DEC = re.compile(r"^(\d+)[.,](\d{1,2})$")
_RE_MULTI_DOT = re.compile(r"^(\d{1,3}(?:\.\d{3}){2,})$")
_RE_MULTI_COMMA = re.compile(r"^(\d{1,3}(?:,\d{3}){2,})$")
_RE_INT_ONLY = re.compile(r"^(\d+)$")


def _validate_currency(currency: str) -> None:
    if not isinstance(currency, str):
        raise TypeError(f"currency must be str, got {type(currency).__name__}")
    if (
        len(currency) != 3
        or not currency.isascii()
        or not currency.isalpha()
        or not currency.isupper()
    ):
        raise ValueError(f"Invalid ISO-4217 currency code: {currency!r}")


@dataclass(frozen=True, slots=True)
class Money:
    """Immutable monetary value stored strictly as integer minor units (cents)."""

    cents: int
    currency: str = "EUR"

    def __post_init__(self) -> None:
        if isinstance(self.cents, bool) or not isinstance(self.cents, int):
            raise TypeError(f"cents must be int (not bool), got {type(self.cents).__name__}")
        _validate_currency(self.currency)

    @classmethod
    def from_cents(cls, cents: int, currency: str = "EUR") -> Self:
        return cls(cents=cents, currency=currency)

    def __add__(self, other: object) -> Money:
        if not isinstance(other, Money):
            return NotImplemented
        if self.currency != other.currency:
            raise ValueError(f"Currency mismatch: {self.currency} vs {other.currency}")
        return Money(cents=self.cents + other.cents, currency=self.currency)

    def __sub__(self, other: object) -> Money:
        if not isinstance(other, Money):
            return NotImplemented
        if self.currency != other.currency:
            raise ValueError(f"Currency mismatch: {self.currency} vs {other.currency}")
        return Money(cents=self.cents - other.cents, currency=self.currency)

    def __neg__(self) -> Money:
        return Money(cents=-self.cents, currency=self.currency)

    def format_display(self) -> str:
        sign = "-" if self.cents < 0 else ""
        whole, frac = divmod(abs(self.cents), 100)
        return f"{sign}{whole}.{frac:02d} {self.currency}"


def _extract_sign_and_currency(text: str) -> tuple[int, str | None, str]:
    sign = 1
    sign_seen = False
    detected_currency: str | None = None
    body = text

    if body.startswith(("+", "-")):
        sign = -1 if body[0] == "-" else 1
        sign_seen = True
        body = body[1:].lstrip()

    prefix_sym = _RE_PREFIX_SYMBOL.match(body)
    if prefix_sym is not None:
        detected_currency = _SYMBOL_TO_CURRENCY[prefix_sym.group(1)]
        body = prefix_sym.group(2)
    else:
        prefix_iso = _RE_PREFIX_ISO.match(body)
        if prefix_iso is not None:
            detected_currency = prefix_iso.group(1)
            body = prefix_iso.group(2)

    if body.startswith(("+", "-")):
        if sign_seen:
            raise ValueError(f"Duplicate sign in monetary string: {text!r}")
        sign = -1 if body[0] == "-" else 1
        body = body[1:].lstrip()

    suffix_sym = _RE_SUFFIX_SYMBOL.match(body)
    if suffix_sym is not None:
        if detected_currency is not None:
            raise ValueError(f"Duplicate currency marker in monetary string: {text!r}")
        detected_currency = _SYMBOL_TO_CURRENCY[suffix_sym.group(2)]
        body = suffix_sym.group(1)
    else:
        suffix_iso = _RE_SUFFIX_ISO.match(body)
        if suffix_iso is not None:
            if detected_currency is not None:
                raise ValueError(f"Duplicate currency marker in monetary string: {text!r}")
            detected_currency = suffix_iso.group(2)
            body = suffix_iso.group(1)

    return sign, detected_currency, body.strip()


def _normalize_numeric_body(body: str, raw: str) -> str:
    if not body:
        raise ValueError(f"Missing numeric amount in: {raw!r}")

    if match := _RE_SPACE_THOUSANDS.match(body):
        whole = re.sub(r"[ \u00a0\u202f]", "", match.group(1))
        frac = match.group(2)
        return f"{whole}.{frac}" if frac is not None else whole

    if match := _RE_FR_BOTH.match(body):
        whole = match.group(1).replace(".", "")
        return f"{whole}.{match.group(2)}"

    if match := _RE_US_BOTH.match(body):
        whole = match.group(1).replace(",", "")
        return f"{whole}.{match.group(2)}"

    if match := _RE_SINGLE_DEC.match(body):
        return f"{match.group(1)}.{match.group(2)}"

    if match := _RE_MULTI_DOT.match(body):
        return match.group(1).replace(".", "")

    if match := _RE_MULTI_COMMA.match(body):
        return match.group(1).replace(",", "")

    if match := _RE_INT_ONLY.match(body):
        return match.group(1)

    raise ValueError(f"Malformed or ambiguous monetary amount: {raw!r}")


def parse_money(raw: str, currency: str | None = None) -> Money:
    """Parse a FR or US formatted monetary string into exact integer cents via Decimal."""
    if not isinstance(raw, str):
        raise TypeError(f"raw must be str, got {type(raw).__name__}")

    if currency is not None:
        _validate_currency(currency)

    text = raw.strip()
    if not text or any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"Invalid or empty monetary string: {raw!r}")

    sign, detected_currency, body = _extract_sign_and_currency(text)

    if currency is not None:
        if detected_currency is not None and detected_currency != currency:
            raise ValueError(
                f"Currency mismatch in {raw!r}: detected {detected_currency}, expected {currency}"
            )
        final_currency = currency
    else:
        final_currency = detected_currency if detected_currency is not None else "EUR"

    normalized = _normalize_numeric_body(body, raw)

    try:
        dec = Decimal(normalized)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid decimal amount: {raw!r}") from exc

    if not dec.is_finite():
        raise ValueError(f"Non-finite monetary amount: {raw!r}")

    cents_dec = dec * Decimal(100)
    cents = int(cents_dec)
    if cents_dec != cents:
        raise ValueError(f"Amount has sub-cent precision: {raw!r}")

    return Money(cents=sign * cents, currency=final_currency)
