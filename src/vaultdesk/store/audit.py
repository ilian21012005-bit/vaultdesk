"""Append-only HMAC-chained JSONL audit log for VaultDesk."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from vaultdesk.crypto import compute_audit_mac, verify_audit_mac

GENESIS_MAC = "0" * 64
_AUDIT_FIELDS = frozenset({"seq", "ts", "action", "payload_hash", "prev_mac", "mac"})


class VaultError(Exception):
    """Base exception for VaultDesk store failures."""


class VaultIntegrityError(VaultError):
    """Raised when cryptographic, snapshot, blob, or audit integrity verification fails."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def utc_now_iso() -> str:
    """Return current UTC timestamp in canonical ISO-8601 format with Z suffix."""
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def hash_audit_payload(payload: Mapping[str, object]) -> str:
    """Compute a deterministic SHA-256 hex digest of an audit metadata mapping."""
    canonical = json.dumps(
        payload,
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """A single HMAC-chained audit log record."""

    seq: int
    ts: str
    action: str
    payload_hash: str
    prev_mac: str
    mac: str

    def to_dict(self) -> dict[str, object]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "action": self.action,
            "payload_hash": self.payload_hash,
            "prev_mac": self.prev_mac,
            "mac": self.mac,
        }

    def to_json_line(self) -> str:
        return (
            json.dumps(
                self.to_dict(),
                separators=(",", ":"),
                sort_keys=True,
                ensure_ascii=True,
            )
            + "\n"
        )

    @classmethod
    def from_json_line(cls, line: str) -> AuditEntry:
        try:
            parsed = json.loads(line)
        except (json.JSONDecodeError, TypeError) as exc:
            raise VaultIntegrityError("Malformed JSON in audit log") from exc

        if not isinstance(parsed, Mapping) or set(parsed.keys()) != _AUDIT_FIELDS:
            raise VaultIntegrityError("Malformed audit log entry schema")

        seq = parsed["seq"]
        ts = parsed["ts"]
        action = parsed["action"]
        payload_hash = parsed["payload_hash"]
        prev_mac = parsed["prev_mac"]
        mac = parsed["mac"]

        if not _is_strict_int(seq) or seq < 1:
            raise VaultIntegrityError("Invalid audit entry sequence number")
        if not (
            isinstance(ts, str)
            and isinstance(action, str)
            and isinstance(payload_hash, str)
            and isinstance(prev_mac, str)
            and isinstance(mac, str)
        ):
            raise VaultIntegrityError("Audit entry fields must be strings")

        assert isinstance(seq, int)
        return cls(
            seq=seq,
            ts=ts,
            action=action,
            payload_hash=payload_hash,
            prev_mac=prev_mac,
            mac=mac,
        )


@dataclass(frozen=True, slots=True)
class AuditCheckResult:
    """Result of walking and verifying the audit log against a pinned snapshot head."""

    entries: tuple[AuditEntry, ...]
    last_seq: int
    last_mac: str
    pinned_seq: int
    pinned_mac: str
    uncommitted_tail: tuple[AuditEntry, ...]


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("Short write to audit log")
        written += count


def append_audit_entry(
    audit_path: Path,
    k_audit: bytes,
    *,
    seq: int,
    action: str,
    payload_hash: str,
    prev_mac: str,
    ts: str | None = None,
) -> AuditEntry:
    """Append a single HMAC-chained entry to audit.jsonl with O_APPEND and fsync."""
    if not _is_strict_int(seq) or seq < 1:
        raise ValueError("Audit sequence number must be an integer >= 1")
    if not isinstance(action, str) or not action:
        raise ValueError("Audit action must be a non-empty string")

    timestamp = ts if ts is not None else utc_now_iso()
    mac = compute_audit_mac(
        k_audit=k_audit,
        seq=seq,
        ts=timestamp,
        action=action,
        payload_hash=payload_hash,
        prev_mac=prev_mac,
    )
    entry = AuditEntry(
        seq=seq,
        ts=timestamp,
        action=action,
        payload_hash=payload_hash,
        prev_mac=prev_mac,
        mac=mac,
    )
    encoded = entry.to_json_line().encode("ascii")

    if audit_path.is_symlink():
        raise VaultIntegrityError(f"Refusing to append to symlinked audit log: {audit_path}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(audit_path, flags, 0o600)
    try:
        _write_all(fd, encoded)
        os.fsync(fd)
    finally:
        os.close(fd)

    return entry


def verify_audit_log(
    audit_path: Path,
    k_audit: bytes,
    *,
    pinned_seq: int,
    pinned_head_mac: str,
) -> AuditCheckResult:
    """Verify the entire audit.jsonl HMAC chain and compare against the pinned snapshot head."""
    if not _is_strict_int(pinned_seq) or pinned_seq < 0:
        raise VaultIntegrityError("Invalid pinned audit sequence number")

    if audit_path.is_symlink():
        raise VaultIntegrityError(f"Audit log must not be a symlink: {audit_path}")

    if not audit_path.exists():
        if pinned_seq > 0:
            raise VaultIntegrityError("Audit log is missing relative to sealed snapshot")
        if not hmac.compare_digest(pinned_head_mac, GENESIS_MAC):
            raise VaultIntegrityError("Pinned audit head MAC does not match genesis MAC")
        return AuditCheckResult(
            entries=(),
            last_seq=0,
            last_mac=GENESIS_MAC,
            pinned_seq=0,
            pinned_mac=GENESIS_MAC,
            uncommitted_tail=(),
        )

    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(audit_path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise VaultIntegrityError(f"Audit log must be a regular file: {audit_path}")
            chunks: list[bytes] = []
            while chunk := os.read(fd, 65536):
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
        finally:
            os.close(fd)
    except OSError as exc:
        raise VaultIntegrityError(f"Unable to read audit log: {exc}") from exc

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultIntegrityError("Audit log contains invalid UTF-8") from exc

    lines = text.splitlines()
    entries: list[AuditEntry] = []
    expected_seq = 1
    expected_prev_mac = GENESIS_MAC

    for line in lines:
        if not line.strip():
            raise VaultIntegrityError("Audit log contains an empty or corrupted line")
        entry = AuditEntry.from_json_line(line)
        if entry.seq != expected_seq:
            raise VaultIntegrityError(
                f"Audit sequence gap or reorder: expected {expected_seq}, got {entry.seq}"
            )
        if not hmac.compare_digest(entry.prev_mac, expected_prev_mac):
            raise VaultIntegrityError(f"Audit chain broken at seq {entry.seq}")
        if not verify_audit_mac(
            k_audit=k_audit,
            seq=entry.seq,
            ts=entry.ts,
            action=entry.action,
            payload_hash=entry.payload_hash,
            prev_mac=entry.prev_mac,
            mac=entry.mac,
        ):
            raise VaultIntegrityError(f"Audit HMAC verification failed at seq {entry.seq}")

        entries.append(entry)
        expected_seq += 1
        expected_prev_mac = entry.mac

    if len(entries) < pinned_seq:
        raise VaultIntegrityError(
            f"Audit log truncated: found {len(entries)} entries, snapshot pins seq {pinned_seq}"
        )

    if pinned_seq == 0:
        if not hmac.compare_digest(pinned_head_mac, GENESIS_MAC):
            raise VaultIntegrityError("Pinned audit head MAC mismatch for genesis state")
        uncommitted_tail = tuple(entries)
    else:
        pinned_entry = entries[pinned_seq - 1]
        if not hmac.compare_digest(pinned_entry.mac, pinned_head_mac):
            raise VaultIntegrityError(f"Pinned audit head MAC mismatch at seq {pinned_seq}")
        uncommitted_tail = tuple(entries[pinned_seq:])

    last_seq = entries[-1].seq if entries else 0
    last_mac = entries[-1].mac if entries else GENESIS_MAC
    return AuditCheckResult(
        entries=tuple(entries),
        last_seq=last_seq,
        last_mac=last_mac,
        pinned_seq=pinned_seq,
        pinned_mac=pinned_head_mac,
        uncommitted_tail=uncommitted_tail,
    )
