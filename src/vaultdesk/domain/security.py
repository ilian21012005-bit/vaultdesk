"""Pure security sanitizers for FTS5 queries, CSV cells, and display filenames."""

from __future__ import annotations

import re
import unicodedata

_RE_FTS5_TOKEN = re.compile(r"\w+(?:[-.]\w+)*", flags=re.UNICODE)
_RE_PATH_SPLIT = re.compile(r"[/\\]")
_CSV_FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r", "\n", "\v", "\f")
_CSV_FORMULA_OPERATORS: tuple[str, ...] = ("=", "+", "-", "@")
_CSV_LEADING_WS = " \t\r\n\v\f"
_DEFAULT_FILENAME = "unnamed.bin"


def _strip_control_chars(text: str, *, preserve_whitespace: bool) -> str:
    chars: list[str] = []
    for ch in text:
        if preserve_whitespace and ch in ("\t", "\n", "\r"):
            chars.append(" ")
            continue
        code = ord(ch)
        if code < 32 or code == 127 or unicodedata.category(ch) in {"Cc", "Cf"}:
            continue
        chars.append(ch)
    return "".join(chars)


def sanitize_fts5_query(raw: str, max_tokens: int = 12, max_token_len: int = 64) -> str:
    """Neutralize FTS5 operators and syntax hazards into safe quoted literal tokens."""
    if not isinstance(raw, str):
        raise TypeError(f"raw must be str, got {type(raw).__name__}")
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
        raise ValueError(f"max_tokens must be a positive int, got {max_tokens!r}")
    if isinstance(max_token_len, bool) or not isinstance(max_token_len, int) or max_token_len < 1:
        raise ValueError(f"max_token_len must be a positive int, got {max_token_len!r}")

    cleaned = _strip_control_chars(raw, preserve_whitespace=True)
    tokens = _RE_FTS5_TOKEN.findall(cleaned)
    if not tokens:
        return ""

    safe_tokens: list[str] = []
    for token in tokens[:max_tokens]:
        truncated = token[:max_token_len]
        escaped = truncated.replace('"', '""')
        safe_tokens.append(f'"{escaped}"')

    return " ".join(safe_tokens)


def neutralize_csv_cell(value: str) -> str:
    """Prefix spreadsheet formula triggers with a single quote to prevent CSV injection."""
    if not isinstance(value, str):
        raise TypeError(f"value must be str, got {type(value).__name__}")
    if not value:
        return value
    stripped_spaces = value.lstrip(" ")
    stripped_all_ws = value.lstrip(_CSV_LEADING_WS)
    if (
        value.startswith(_CSV_FORMULA_PREFIXES)
        or stripped_spaces.startswith(_CSV_FORMULA_PREFIXES)
        or stripped_all_ws.startswith(_CSV_FORMULA_OPERATORS)
    ):
        return f"'{value}"
    return value


def sanitize_display_filename(name: str, max_len: int = 180) -> str:
    """Extract a safe display basename across POSIX/Windows separators with length cap."""
    if not isinstance(name, str):
        raise TypeError(f"name must be str, got {type(name).__name__}")
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 1:
        raise ValueError(f"max_len must be a positive int, got {max_len!r}")

    cleaned = _strip_control_chars(name, preserve_whitespace=False)
    segment = _RE_PATH_SPLIT.split(cleaned)[-1]

    while ".." in segment:
        segment = segment.replace("..", "")

    segment = segment.strip(" .")
    if not segment:
        return _DEFAULT_FILENAME[:max_len]

    if len(segment) > max_len:
        stem, dot, ext = segment.rpartition(".")
        if dot and stem and ext and len(ext) + 1 < max_len:
            allowed_stem = max_len - len(ext) - 1
            truncated_stem = stem[:allowed_stem].rstrip(" .")
            segment = f"{truncated_stem}.{ext}" if truncated_stem else segment[:max_len].strip(" .")
        else:
            segment = segment[:max_len].strip(" .")

    return segment if segment else _DEFAULT_FILENAME[:max_len]
