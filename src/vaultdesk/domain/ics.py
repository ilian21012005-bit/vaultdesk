"""Pure RFC 5545 iCalendar (.ics) formatting helpers for VaultDesk deadlines."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

_MAX_ICS_LINE_OCTETS = 75


@dataclass(frozen=True, slots=True)
class IcsDeadlineInput:
    """Minimal pure-domain representation of a deadline for iCalendar rendering."""

    deadline_id: int
    due_date: str
    label: str
    kind: str
    urgency: str
    source_excerpt: str
    created_at: str


def escape_ics_text(value: str) -> str:
    """Escape TEXT values per RFC 5545 Section 3.3.11 and strip control characters."""
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(
        ch for ch in normalized if ch == "\n" or (ord(ch) >= 0x20 and ord(ch) != 0x7F)
    )
    return (
        cleaned.replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\n", "\\n")
    )


def fold_ics_line(line: str, max_octets: int = _MAX_ICS_LINE_OCTETS) -> str:
    """Fold a single iCalendar content line at <= 75 UTF-8 octets per RFC 5545 Section 3.1."""
    if max_octets < 4:
        raise ValueError(f"max_octets must be >= 4, got {max_octets}")
    encoded = line.encode("utf-8")
    if len(encoded) <= max_octets:
        return line

    chunks: list[str] = []
    current_chars: list[str] = []
    current_bytes = 0
    limit = max_octets

    for ch in line:
        ch_len = len(ch.encode("utf-8"))
        if current_bytes + ch_len > limit and current_chars:
            chunks.append("".join(current_chars))
            current_chars = [" ", ch]
            current_bytes = 1 + ch_len
            limit = max_octets
        else:
            current_chars.append(ch)
            current_bytes += ch_len

    if current_chars:
        chunks.append("".join(current_chars))

    return "\r\n".join(chunks)


def format_ics_dtstamp(iso_timestamp: str) -> str:
    """Format an ISO-8601 timestamp into UTC RFC 5545 DTSTAMP (YYYYMMDDTHHMMSSZ)."""
    try:
        parsed = datetime.fromisoformat(iso_timestamp)
        parsed = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except ValueError:
        parsed = datetime.now(UTC)
    return parsed.strftime("%Y%m%dT%H%M%SZ")


def render_deadlines_ics(deadlines: Sequence[IcsDeadlineInput]) -> str:
    """Render deadlines into a CRLF-terminated RFC 5545 VCALENDAR string."""
    raw_lines: list[str] = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//VaultDesk//Deadlines//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
    ]

    for item in deadlines:
        due = date.fromisoformat(item.due_date)
        next_day = due + timedelta(days=1)
        desc_parts = [f"Type: {item.kind}", f"Urgence: {item.urgency}"]
        if item.source_excerpt.strip():
            desc_parts.append(f"Extrait: {item.source_excerpt.strip()}")
        description = " | ".join(desc_parts)

        raw_lines.extend(
            [
                "BEGIN:VEVENT",
                f"UID:deadline-{item.deadline_id}@vaultdesk.local",
                f"DTSTAMP:{format_ics_dtstamp(item.created_at)}",
                f"DTSTART;VALUE=DATE:{due.strftime('%Y%m%d')}",
                f"DTEND;VALUE=DATE:{next_day.strftime('%Y%m%d')}",
                f"SUMMARY:{escape_ics_text(item.label)}",
                f"CATEGORIES:{escape_ics_text(item.kind.upper())}",
                f"DESCRIPTION:{escape_ics_text(description)}",
                "STATUS:CONFIRMED",
                "END:VEVENT",
            ]
        )

    raw_lines.append("END:VCALENDAR")
    folded = [fold_ics_line(line) for line in raw_lines]
    return "\r\n".join(folded) + "\r\n"
