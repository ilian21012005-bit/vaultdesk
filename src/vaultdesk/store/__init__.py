"""Sealed SQLite FTS5 store, encrypted blob storage, and HMAC-chained audit log."""

from vaultdesk.store.audit import (
    GENESIS_MAC,
    AuditCheckResult,
    AuditEntry,
    VaultError,
    VaultIntegrityError,
    append_audit_entry,
    hash_audit_payload,
    verify_audit_log,
)
from vaultdesk.store.vault import (
    MAX_ABS_AMOUNT_CENTS,
    SNAPSHOT_VERSION,
    DeadlineRecord,
    DocumentRecord,
    DuplicateDocumentError,
    LedgerCategorySummary,
    LedgerRecord,
    SearchHit,
    VaultLockError,
    VaultStore,
    VerificationReport,
)

__all__ = [
    "GENESIS_MAC",
    "MAX_ABS_AMOUNT_CENTS",
    "SNAPSHOT_VERSION",
    "AuditCheckResult",
    "AuditEntry",
    "DeadlineRecord",
    "DocumentRecord",
    "DuplicateDocumentError",
    "LedgerCategorySummary",
    "LedgerRecord",
    "SearchHit",
    "VaultError",
    "VaultIntegrityError",
    "VaultLockError",
    "VaultStore",
    "VerificationReport",
    "append_audit_entry",
    "hash_audit_payload",
    "verify_audit_log",
]
