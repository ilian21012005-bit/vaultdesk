"""Security primitives and ASGI hardening helpers for VaultDesk's local web UI."""

from __future__ import annotations

import hmac
import re
import secrets
import threading
from dataclasses import dataclass, field

CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("content-security-policy", CSP_HEADER),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
)

STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_RE_ASCII_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def validate_loopback_host(host: str) -> None:
    """Enforce strict 127.0.0.1 loopback binding."""
    if host != "127.0.0.1":
        raise ValueError(f"VaultDesk web server only allows host '127.0.0.1', got {host!r}")


def is_valid_host_header(host_header: str | None, allowed_hosts: frozenset[str]) -> bool:
    """Verify the HTTP Host header matches an exact allowed host:port (case-insensitive)."""
    if not host_header:
        return False
    normalized = host_header.strip().lower()
    return normalized in {h.lower() for h in allowed_hosts}


def is_valid_origin_header(origin_header: str | None, allowed_origins: frozenset[str]) -> bool:
    """Verify the HTTP Origin header matches an exact allowed scheme://host:port."""
    if not origin_header:
        return False
    return origin_header.strip() in allowed_origins


def safe_ascii_attachment_filename(filename: str, max_len: int = 120) -> str:
    """Produce a strict ASCII-only filename safe for Content-Disposition attachment headers."""
    base = filename.replace("\\", "/").rsplit("/", maxsplit=1)[-1]
    cleaned = _RE_ASCII_SAFE_CHARS.sub("_", base).strip(" .")
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "_")
    cleaned = cleaned.strip(" .")
    if not cleaned:
        return "document.bin"
    if len(cleaned) > max_len:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and stem and ext and len(ext) + 1 < max_len:
            cleaned = f"{stem[: max_len - len(ext) - 1]}.{ext}"
        else:
            cleaned = cleaned[:max_len]
    return cleaned or "document.bin"


@dataclass
class WebAuthState:
    """Per-launch authentication and CSRF state kept strictly in server RAM."""

    cookie_name: str = field(default_factory=lambda: f"vd_sess_{secrets.token_hex(8)}")
    launch_token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    session_token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    csrf_token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    launch_used: bool = False
    locked: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def consume_launch_token(self, candidate: str | None) -> bool:
        """Atomically verify and consume the one-time launch token."""
        if not isinstance(candidate, str) or not candidate:
            return False
        with self._lock:
            if self.locked or self.launch_used:
                return False
            if not hmac.compare_digest(candidate, self.launch_token):
                return False
            self.launch_used = True
            return True

    def verify_session_cookie(self, candidate: str | None) -> bool:
        """Constant-time verification of the HttpOnly session cookie."""
        if not isinstance(candidate, str) or not candidate:
            return False
        with self._lock:
            if self.locked:
                return False
            return hmac.compare_digest(candidate, self.session_token)

    def verify_csrf_token(self, candidate: str | None) -> bool:
        """Constant-time verification of the server-RAM CSRF token."""
        if not isinstance(candidate, str) or not candidate:
            return False
        with self._lock:
            if self.locked:
                return False
            return hmac.compare_digest(candidate, self.csrf_token)

    def lock_session(self) -> None:
        """Invalidate the active session cookie and CSRF token in server RAM."""
        with self._lock:
            self.locked = True
            self.launch_used = True
            self.session_token = secrets.token_urlsafe(32)
            self.csrf_token = secrets.token_urlsafe(32)
