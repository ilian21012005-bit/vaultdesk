"""Hardened local-only web UI and REST API for VaultDesk."""

from vaultdesk.web.security import (
    CSP_HEADER,
    SECURITY_HEADERS,
    STATE_CHANGING_METHODS,
    WebAuthState,
    is_valid_host_header,
    is_valid_origin_header,
    safe_ascii_attachment_filename,
    validate_loopback_host,
)
from vaultdesk.web.server import (
    MAX_UPLOAD_BYTES,
    HardenedLocalMiddleware,
    create_app,
    run_server,
)

__all__ = [
    "CSP_HEADER",
    "MAX_UPLOAD_BYTES",
    "SECURITY_HEADERS",
    "STATE_CHANGING_METHODS",
    "HardenedLocalMiddleware",
    "WebAuthState",
    "create_app",
    "is_valid_host_header",
    "is_valid_origin_header",
    "run_server",
    "safe_ascii_attachment_filename",
    "validate_loopback_host",
]
