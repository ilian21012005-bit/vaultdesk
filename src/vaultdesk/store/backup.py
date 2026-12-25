"""Encrypted portable vault backup and offline cryptographic archive verification."""

from __future__ import annotations

import contextlib
import errno
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Any, cast

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from vaultdesk.crypto import NONCE_SIZE, SEAL_MAGIC, CryptoError, KeyManifest
from vaultdesk.crypto.engine import GCM_TAG_SIZE
from vaultdesk.store.audit import VaultError, VaultIntegrityError, utc_now_iso
from vaultdesk.store.vault import VaultLockError

BACKUP_FORMAT_VERSION = 1
BACKUP_MANIFEST_FILENAME = "backup-manifest.json"
_KEY_MANIFEST_FILENAME = "vault.key.json"
_LOCK_FILENAME = "vault.lock"
_AUDIT_FILENAME = "audit.jsonl"
_BLOBS_DIRNAME = "blobs"
_SNAPSHOT_RE = re.compile(r"^vault\.(\d{8})\.sealed$")
_BLOB_FILENAME_RE = re.compile(r"^[0-9a-f]{64}\.blob$")
_BLOB_MEMBER_RE = re.compile(r"^blobs/[0-9a-f]{64}\.blob$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEADER_FIELDS = frozenset({"version", "generation", "audit_seq", "audit_head_mac", "db_sha256"})
_MANIFEST_KEYS = frozenset({"format_version", "created_at", "file_count", "files"})
_FILE_ENTRY_KEYS = frozenset({"sha256", "size"})
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_KEY_MANIFEST_BYTES = 1 * 1024 * 1024
_MAX_SNAPSHOT_HEADER_BYTES = 64 * 1024
_MIN_SEALED_PAYLOAD_BYTES = len(SEAL_MAGIC) + NONCE_SIZE + GCM_TAG_SIZE
MAX_ARCHIVE_MEMBERS = 10_000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
_READ_CHUNK_BYTES = 65536


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nofollow_flags(base_flags: int) -> int:
    return base_flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)


def _read_regular_nofollow(path: Path, *, max_bytes: int | None = None) -> bytes:
    if path.is_symlink():
        raise VaultIntegrityError(f"Refusing to follow symlink: {path}")
    fd = os.open(path, _nofollow_flags(os.O_RDONLY))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultIntegrityError(f"Expected regular file: {path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise VaultIntegrityError(f"File exceeds maximum allowed size ({max_bytes} B): {path}")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, _READ_CHUNK_BYTES):
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise VaultIntegrityError(
                    f"File exceeds maximum allowed size ({max_bytes} B): {path}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _fsync_dir(dir_path: Path) -> None:
    if sys.platform == "win32":
        return
    fd = os.open(dir_path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _validate_snapshot_header_dict(parsed: object, filename: str) -> None:
    match = _SNAPSHOT_RE.fullmatch(filename)
    if match is None:
        raise VaultIntegrityError(f"Invalid sealed snapshot filename: {filename}")
    expected_generation = int(match.group(1))

    if not isinstance(parsed, Mapping) or set(parsed.keys()) != _HEADER_FIELDS:
        raise VaultIntegrityError(f"Sealed snapshot header schema mismatch: {filename}")

    version = parsed["version"]
    generation = parsed["generation"]
    audit_seq = parsed["audit_seq"]
    audit_head_mac = parsed["audit_head_mac"]
    db_sha256 = parsed["db_sha256"]

    if not _is_strict_int(version) or version != 1:
        raise VaultIntegrityError(f"Unsupported sealed snapshot version: {filename}")
    if not _is_strict_int(generation) or generation != expected_generation:
        raise VaultIntegrityError(
            f"Sealed snapshot generation mismatch for {filename}: {generation!r}"
        )
    if not _is_strict_int(audit_seq) or audit_seq < 0:
        raise VaultIntegrityError(f"Invalid audit_seq in sealed snapshot: {filename}")
    if not isinstance(audit_head_mac, str) or not _HEX64_RE.fullmatch(audit_head_mac):
        raise VaultIntegrityError(f"Invalid audit_head_mac in sealed snapshot: {filename}")
    if not isinstance(db_sha256, str) or not _HEX64_RE.fullmatch(db_sha256):
        raise VaultIntegrityError(f"Invalid db_sha256 in sealed snapshot: {filename}")


def _read_exact_stream_bytes(stream: Any, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _validate_sealed_snapshot_stream(
    stream: Any,
    filename: str,
    *,
    max_bytes: int | None = None,
) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0

    len_prefix = _read_exact_stream_bytes(stream, 4)
    if len(len_prefix) < 4:
        raise VaultIntegrityError(f"Sealed snapshot is truncated: {filename}")
    hasher.update(len_prefix)
    total += len(len_prefix)

    (header_len,) = struct.unpack(">I", len_prefix)
    if header_len == 0 or header_len > _MAX_SNAPSHOT_HEADER_BYTES:
        raise VaultIntegrityError(f"Sealed snapshot has invalid header length: {filename}")

    header_bytes = _read_exact_stream_bytes(stream, header_len)
    if len(header_bytes) != header_len:
        raise VaultIntegrityError(f"Sealed snapshot is truncated: {filename}")
    hasher.update(header_bytes)
    total += len(header_bytes)

    try:
        parsed = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultIntegrityError(f"Sealed snapshot header is malformed JSON: {filename}") from exc
    _validate_snapshot_header_dict(parsed, filename)

    payload_prefix = _read_exact_stream_bytes(stream, _MIN_SEALED_PAYLOAD_BYTES)
    if len(payload_prefix) < _MIN_SEALED_PAYLOAD_BYTES:
        raise VaultIntegrityError(f"Sealed snapshot payload is truncated: {filename}")
    if not payload_prefix.startswith(SEAL_MAGIC):
        raise VaultIntegrityError(f"Sealed snapshot payload has invalid magic: {filename}")
    hasher.update(payload_prefix)
    total += len(payload_prefix)
    if max_bytes is not None and total > max_bytes:
        raise VaultIntegrityError(
            f"Backup archive exceeds maximum uncompressed size limit ({max_bytes} B)"
        )

    while chunk := stream.read(_READ_CHUNK_BYTES):
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum uncompressed size limit ({max_bytes} B)"
            )
        hasher.update(chunk)

    return hasher.hexdigest(), total


def _validate_sealed_blob_stream(
    stream: Any,
    filename: str,
    *,
    max_bytes: int | None = None,
) -> tuple[str, int, str | None]:
    hasher = hashlib.sha256()
    prefix = _read_exact_stream_bytes(stream, _MIN_SEALED_PAYLOAD_BYTES)
    format_error: str | None = None
    if len(prefix) < _MIN_SEALED_PAYLOAD_BYTES:
        format_error = f"Sealed blob payload is truncated: {filename}"
    elif not prefix.startswith(SEAL_MAGIC):
        format_error = f"Sealed blob payload has invalid magic: {filename}"
    hasher.update(prefix)
    total = len(prefix)
    if max_bytes is not None and total > max_bytes:
        raise VaultIntegrityError(
            f"Backup archive exceeds maximum uncompressed size limit ({max_bytes} B)"
        )

    while chunk := stream.read(_READ_CHUNK_BYTES):
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum uncompressed size limit ({max_bytes} B)"
            )
        hasher.update(chunk)

    return hasher.hexdigest(), total, format_error


def _validate_sealed_snapshot_bytes(raw: bytes, filename: str) -> None:
    _validate_sealed_snapshot_stream(io.BytesIO(raw), filename)


def _collect_vault_files(vault_dir: Path) -> list[tuple[str, bytes]]:
    if vault_dir.is_symlink():
        raise VaultError(f"Vault directory must not be a symlink: {vault_dir}")
    if not vault_dir.exists() or not vault_dir.is_dir():
        raise VaultError(f"Vault directory not found: {vault_dir}")

    key_path = vault_dir / _KEY_MANIFEST_FILENAME
    if key_path.is_symlink():
        raise VaultIntegrityError(f"{_KEY_MANIFEST_FILENAME} must not be a symlink")
    if not key_path.is_file():
        raise VaultError(f"Missing {_KEY_MANIFEST_FILENAME} in vault directory: {vault_dir}")
    key_bytes = _read_regular_nofollow(key_path, max_bytes=_MAX_KEY_MANIFEST_BYTES)
    try:
        KeyManifest.from_json(key_bytes.decode("utf-8"))
    except (UnicodeDecodeError, CryptoError) as exc:
        raise VaultIntegrityError(f"Invalid {_KEY_MANIFEST_FILENAME}: {exc}") from exc

    snapshots: list[tuple[int, Path]] = []
    for entry in vault_dir.iterdir():
        match = _SNAPSHOT_RE.match(entry.name)
        if match is None:
            continue
        if entry.is_symlink():
            raise VaultIntegrityError(f"Snapshot must not be a symlink: {entry.name}")
        if entry.is_file():
            snapshots.append((int(match.group(1)), entry))
    if not snapshots:
        raise VaultIntegrityError("No sealed vault snapshot found in vault directory")
    snapshots.sort(key=lambda item: item[0])
    _, latest_snap_path = snapshots[-1]
    latest_snap_bytes = _read_regular_nofollow(latest_snap_path)
    _validate_sealed_snapshot_bytes(latest_snap_bytes, latest_snap_path.name)

    collected: list[tuple[str, bytes]] = [
        (_KEY_MANIFEST_FILENAME, key_bytes),
        (latest_snap_path.name, latest_snap_bytes),
    ]

    audit_path = vault_dir / _AUDIT_FILENAME
    if audit_path.exists() or audit_path.is_symlink():
        if audit_path.is_symlink():
            raise VaultIntegrityError(f"{_AUDIT_FILENAME} must not be a symlink")
        if not audit_path.is_file():
            raise VaultIntegrityError(f"{_AUDIT_FILENAME} must be a regular file")
        collected.append((_AUDIT_FILENAME, _read_regular_nofollow(audit_path)))

    blobs_dir = vault_dir / _BLOBS_DIRNAME
    if blobs_dir.exists() or blobs_dir.is_symlink():
        if blobs_dir.is_symlink():
            raise VaultIntegrityError(f"{_BLOBS_DIRNAME} directory must not be a symlink")
        if not blobs_dir.is_dir():
            raise VaultIntegrityError(f"{_BLOBS_DIRNAME} must be a directory")
        for blob_entry in sorted(blobs_dir.iterdir(), key=lambda p: p.name):
            if blob_entry.is_symlink():
                raise VaultIntegrityError(f"Blob must not be a symlink: {blob_entry.name}")
            if not _BLOB_FILENAME_RE.match(blob_entry.name):
                continue
            if not blob_entry.is_file():
                raise VaultIntegrityError(f"Blob must be a regular file: {blob_entry.name}")
            collected.append(
                (f"{_BLOBS_DIRNAME}/{blob_entry.name}", _read_regular_nofollow(blob_entry))
            )

    collected.sort(key=lambda item: item[0])
    return collected


def _assert_no_symlink_in_path(path: Path) -> None:
    for candidate in (path, *path.parents):
        if candidate.is_symlink():
            raise VaultError(f"Refusing to follow symlink path component: {candidate}")


def _acquire_backup_lock(vault_dir: Path) -> int:
    if vault_dir.is_symlink():
        raise VaultError(f"Vault directory must not be a symlink: {vault_dir}")
    if not vault_dir.exists() or not vault_dir.is_dir():
        raise VaultError(f"Vault directory not found: {vault_dir}")
    lock_path = vault_dir / _LOCK_FILENAME
    if lock_path.is_symlink():
        raise VaultError(f"Vault lock path must not be a symlink: {lock_path}")
    try:
        fd = os.open(lock_path, _nofollow_flags(os.O_CREAT | os.O_RDWR), 0o600)
    except OSError as exc:
        raise VaultLockError(f"Failed to open vault lock {lock_path}: {exc}") from exc
    try:
        if sys.platform == "win32":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise VaultLockError(f"Vault is already locked: {lock_path}") from exc
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES, errno.EDEADLK):
            raise VaultLockError(f"Vault is already locked: {lock_path}") from exc
        raise VaultLockError(f"Failed to acquire vault lock: {exc}") from exc
    return fd


def _release_backup_lock(fd: int) -> None:
    try:
        if sys.platform == "win32":
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _atomic_write_tar_gz(output_path: Path, entries: list[tuple[str, bytes]]) -> tuple[int, str]:
    _assert_no_symlink_in_path(output_path)
    if output_path.exists() and output_path.is_dir():
        raise VaultError(f"Output path is a directory: {output_path}")

    parent = output_path.parent
    if parent.is_symlink():
        raise VaultError(f"Output parent directory must not be a symlink: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if parent.is_symlink():
        raise VaultError(f"Output parent directory must not be a symlink: {parent}")

    tmp_path = parent / f".{output_path.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp_path, _nofollow_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL), 0o600)
    try:
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as raw_fh:
            fd = -1
            with (
                gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh,
                tarfile.open(fileobj=gz_fh, mode="w") as tf,
            ):
                for rel_path, payload in entries:
                    info = tarfile.TarInfo(name=rel_path)
                    info.size = len(payload)
                    info.mode = 0o600
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    info.type = tarfile.REGTYPE
                    tf.addfile(info, io.BytesIO(payload))
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        if output_path.is_symlink():
            raise VaultError(f"Refusing to overwrite symlink output path: {output_path}")
        os.replace(tmp_path, output_path)
        if os.name == "posix":
            os.chmod(output_path, 0o600)
        _fsync_dir(parent)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise

    archive_bytes = _read_regular_nofollow(output_path)
    return len(archive_bytes), hashlib.sha256(archive_bytes).hexdigest()


def create_encrypted_backup(
    vault_dir: Path,
    output_path: Path,
    *,
    acquire_lock: bool = True,
) -> dict[str, Any]:
    """Create a deterministic, atomic 0600 encrypted .tar.gz backup of vault ciphertext files."""
    resolved_vault = Path(vault_dir).expanduser()
    resolved_output = Path(output_path).expanduser()

    lock_fd: int | None = _acquire_backup_lock(resolved_vault) if acquire_lock else None
    try:
        vault_files = _collect_vault_files(resolved_vault)

        with tempfile.TemporaryDirectory(prefix="vaultdesk-backup-") as tmp_root:
            staging_dir = Path(tmp_root)
            os.chmod(staging_dir, 0o700)

            manifest_files: dict[str, dict[str, object]] = {}
            staged_entries: list[tuple[str, bytes]] = []
            for rel_path, content in vault_files:
                dest = staging_dir / rel_path
                dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(dest.parent, 0o700)
                dest.write_bytes(content)
                os.chmod(dest, 0o600)
                staged_bytes = dest.read_bytes()
                manifest_files[rel_path] = {
                    "sha256": hashlib.sha256(staged_bytes).hexdigest(),
                    "size": len(staged_bytes),
                }
                staged_entries.append((rel_path, staged_bytes))

            created_at = utc_now_iso()
            manifest_obj: dict[str, object] = {
                "format_version": BACKUP_FORMAT_VERSION,
                "created_at": created_at,
                "file_count": len(manifest_files),
                "files": manifest_files,
            }
            manifest_bytes = (
                json.dumps(manifest_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
            ).encode("utf-8")
            archive_size, archive_sha256 = _atomic_write_tar_gz(
                resolved_output,
                [(BACKUP_MANIFEST_FILENAME, manifest_bytes), *staged_entries],
            )
    finally:
        if lock_fd is not None:
            _release_backup_lock(lock_fd)

    return {
        "output": str(resolved_output),
        "file_count": len(manifest_files),
        "bytes": archive_size,
        "sha256": archive_sha256,
        "created_at": created_at,
    }


def _normalize_member_path(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise VaultIntegrityError(f"Unsafe archive member name: {raw_name!r}")
    if raw_name.startswith("/"):
        raise VaultIntegrityError(f"Absolute path forbidden in archive: {raw_name!r}")
    if raw_name.endswith("/"):
        raise VaultIntegrityError(f"Trailing slash forbidden in archive member name: {raw_name!r}")
    trimmed = raw_name[2:] if raw_name.startswith("./") else raw_name
    if not trimmed or trimmed.startswith("/"):
        raise VaultIntegrityError(f"Unsafe archive member name: {raw_name!r}")
    segments = trimmed.split("/")
    for part in segments:
        if part in ("", ".", ".."):
            raise VaultIntegrityError(
                f"Path traversal or non-canonical path forbidden in archive: {raw_name!r}"
            )
    return "/".join(segments)


def _validate_manifest_payload(raw_manifest: bytes) -> tuple[str, dict[str, tuple[str, int]]]:
    try:
        parsed = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultIntegrityError("Malformed backup-manifest.json") from exc
    if not isinstance(parsed, Mapping) or set(parsed.keys()) != _MANIFEST_KEYS:
        raise VaultIntegrityError("backup-manifest.json schema mismatch")

    version, created_at = parsed["format_version"], parsed["created_at"]
    file_count, raw_files = parsed["file_count"], parsed["files"]
    if not _is_strict_int(version) or version != BACKUP_FORMAT_VERSION:
        raise VaultIntegrityError(f"Unsupported backup format_version: {version!r}")
    if not isinstance(created_at, str) or not created_at.strip():
        raise VaultIntegrityError("backup-manifest.json created_at must be a non-empty string")
    if not _is_strict_int(file_count) or file_count < 1:
        raise VaultIntegrityError("backup-manifest.json file_count must be a positive integer")
    if not isinstance(raw_files, Mapping) or len(raw_files) != file_count:
        raise VaultIntegrityError("backup-manifest.json file_count does not match files entries")

    validated: dict[str, tuple[str, int]] = {}
    snapshot_keys: list[str] = []
    for rel_key, entry in raw_files.items():
        if not isinstance(rel_key, str):
            raise VaultIntegrityError("Manifest file keys must be strings")
        norm_key = _normalize_member_path(rel_key)
        if norm_key != rel_key or norm_key == BACKUP_MANIFEST_FILENAME:
            raise VaultIntegrityError(f"Invalid manifest file path: {rel_key!r}")
        if norm_key in (_KEY_MANIFEST_FILENAME, _AUDIT_FILENAME):
            pass
        elif _SNAPSHOT_RE.fullmatch(norm_key):
            snapshot_keys.append(norm_key)
        elif _BLOB_MEMBER_RE.fullmatch(norm_key):
            pass
        else:
            raise VaultIntegrityError(f"Forbidden manifest file path: {rel_key!r}")
        if not isinstance(entry, Mapping) or set(entry.keys()) != _FILE_ENTRY_KEYS:
            raise VaultIntegrityError(f"Malformed manifest entry for {rel_key!r}")
        digest, size = entry["sha256"], entry["size"]
        if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
            raise VaultIntegrityError(f"Invalid SHA-256 in manifest for {rel_key!r}")
        if not _is_strict_int(size) or size < 0:
            raise VaultIntegrityError(f"Invalid file size in manifest for {rel_key!r}")
        assert isinstance(size, int)
        validated[norm_key] = (digest, size)

    if _KEY_MANIFEST_FILENAME not in validated:
        raise VaultIntegrityError(f"Backup archive missing {_KEY_MANIFEST_FILENAME}")
    if len(snapshot_keys) != 1:
        raise VaultIntegrityError(
            f"Backup archive must contain exactly one sealed snapshot, found {len(snapshot_keys)}"
        )
    return created_at, validated


def _hash_stream_and_count(stream: Any, *, max_bytes: int | None = None) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0
    while chunk := stream.read(_READ_CHUNK_BYTES):
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum uncompressed size limit ({max_bytes} B)"
            )
        hasher.update(chunk)
    return hasher.hexdigest(), total


class _BoundedGzipReader:
    """Byte-counting sequential wrapper around gzip.GzipFile to stop decompression bombs."""

    def __init__(self, gz_fh: gzip.GzipFile, max_bytes: int) -> None:
        self._gz = gz_fh
        self._max_bytes = max_bytes
        self.bytes_read = 0

    def allow_framing(self, extra_bytes: int) -> None:
        self._max_bytes += extra_bytes

    def read(self, size: int = -1) -> bytes:
        remaining = self._max_bytes - self.bytes_read
        if remaining < 0:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum uncompressed size limit ({self._max_bytes} B)"
            )
        to_read = remaining + 1 if size < 0 or size > remaining + 1 else size
        chunk = self._gz.read(to_read)
        self.bytes_read += len(chunk)
        if self.bytes_read > self._max_bytes:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum uncompressed size limit ({self._max_bytes} B)"
            )
        return chunk

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        raise io.UnsupportedOperation("Streaming archive verification does not support seek")

    def tell(self) -> int:
        return self.bytes_read


def _is_allowed_restore_member(norm_name: str) -> bool:
    return (
        norm_name in (_KEY_MANIFEST_FILENAME, _AUDIT_FILENAME)
        or _SNAPSHOT_RE.fullmatch(norm_name) is not None
        or _BLOB_MEMBER_RE.fullmatch(norm_name) is not None
    )


def _validate_tar_member_header(member: tarfile.TarInfo, seen_names: set[str]) -> str:
    if member.issym() or member.islnk():
        raise VaultIntegrityError(
            f"Symlinks and hardlinks are forbidden in backup archive: {member.name!r}"
        )
    if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
        raise VaultIntegrityError(
            f"Special device/FIFO entries are forbidden in backup archive: {member.name!r}"
        )
    if member.issparse():
        raise VaultIntegrityError(
            f"Sparse archive members are forbidden in backup archive: {member.name!r}"
        )
    if not member.isreg():
        raise VaultIntegrityError(f"Non-regular archive member forbidden: {member.name!r}")
    if member.size < 0:
        raise VaultIntegrityError(
            f"Negative archive member size forbidden: {member.name!r} ({member.size})"
        )
    norm_name = _normalize_member_path(member.name)
    if norm_name in seen_names:
        raise VaultIntegrityError(f"Duplicate archive member forbidden: {norm_name!r}")
    seen_names.add(norm_name)
    return norm_name


def _verify_tar_members(
    tf: tarfile.TarFile,
    *,
    bounded_reader: _BoundedGzipReader | None = None,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES,
) -> tuple[str, dict[str, tuple[str, int]], int]:
    seen_names: set[str] = set()
    raw_manifest: bytes | None = None
    verified_entries: dict[str, tuple[int, int, str, str | None]] = {}
    cumulative_data_bytes = 0

    for member_count, member in enumerate(tf, start=1):
        if member_count > max_members:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum member count ({max_members})"
            )
        if bounded_reader is not None:
            bounded_reader.allow_framing(2048)
        norm_name = _validate_tar_member_header(member, seen_names)

        if norm_name == BACKUP_MANIFEST_FILENAME:
            if member.size > _MAX_MANIFEST_BYTES:
                raise VaultIntegrityError("backup-manifest.json exceeds maximum allowed size")
            if bounded_reader is not None:
                bounded_reader.allow_framing(member.size)
            manifest_stream = tf.extractfile(member)
            if manifest_stream is None:
                raise VaultIntegrityError("Unable to read backup-manifest.json from archive")
            with manifest_stream:
                raw_manifest = manifest_stream.read(_MAX_MANIFEST_BYTES + 1)
            if len(raw_manifest) > _MAX_MANIFEST_BYTES:
                raise VaultIntegrityError("backup-manifest.json exceeds maximum allowed size")
            continue

        if norm_name == _KEY_MANIFEST_FILENAME and member.size > _MAX_KEY_MANIFEST_BYTES:
            raise VaultIntegrityError(f"{_KEY_MANIFEST_FILENAME} exceeds maximum allowed size")

        if cumulative_data_bytes + member.size > max_uncompressed_bytes:
            raise VaultIntegrityError(
                "Backup archive exceeds maximum uncompressed size limit "
                f"({max_uncompressed_bytes} B)"
            )

        remaining_budget = max_uncompressed_bytes - cumulative_data_bytes
        deferred_error: str | None = None
        stream = tf.extractfile(member)
        if stream is None:
            raise VaultIntegrityError(f"Unable to read archive member: {norm_name}")
        with stream:
            if norm_name == _KEY_MANIFEST_FILENAME:
                key_cap = min(_MAX_KEY_MANIFEST_BYTES, remaining_budget)
                data = stream.read(key_cap + 1)
                if len(data) > _MAX_KEY_MANIFEST_BYTES:
                    raise VaultIntegrityError(
                        f"{_KEY_MANIFEST_FILENAME} exceeds maximum allowed size"
                    )
                if len(data) > remaining_budget:
                    raise VaultIntegrityError(
                        "Backup archive exceeds maximum uncompressed size limit "
                        f"({max_uncompressed_bytes} B)"
                    )
                actual_size = len(data)
                actual_sha256 = hashlib.sha256(data).hexdigest()
                try:
                    KeyManifest.from_json(data.decode("utf-8"))
                except (UnicodeDecodeError, CryptoError) as exc:
                    deferred_error = f"Corrupted {_KEY_MANIFEST_FILENAME} in backup: {exc}"
            elif _SNAPSHOT_RE.fullmatch(norm_name):
                actual_sha256, actual_size = _validate_sealed_snapshot_stream(
                    stream,
                    norm_name,
                    max_bytes=remaining_budget,
                )
            elif _BLOB_MEMBER_RE.fullmatch(norm_name):
                actual_sha256, actual_size, deferred_error = _validate_sealed_blob_stream(
                    stream,
                    norm_name,
                    max_bytes=remaining_budget,
                )
            else:
                actual_sha256, actual_size = _hash_stream_and_count(
                    stream,
                    max_bytes=remaining_budget,
                )

        cumulative_data_bytes += actual_size
        verified_entries[norm_name] = (member.size, actual_size, actual_sha256, deferred_error)

    if raw_manifest is None:
        raise VaultIntegrityError("Missing backup-manifest.json in archive")

    created_at, manifest_files = _validate_manifest_payload(raw_manifest)
    actual_data_names = set(verified_entries.keys())
    manifest_names = set(manifest_files.keys())

    if missing := sorted(manifest_names - actual_data_names):
        raise VaultIntegrityError(f"Backup missing manifested file(s): {', '.join(missing)}")
    if extra := sorted(actual_data_names - manifest_names):
        raise VaultIntegrityError(f"Backup contains unmanifested file(s): {', '.join(extra)}")

    declared_total = sum(size for _, size in manifest_files.values())
    if declared_total > max_uncompressed_bytes:
        raise VaultIntegrityError(
            f"Backup archive exceeds maximum uncompressed size limit ({max_uncompressed_bytes} B)"
        )

    total_bytes = 0
    for rel_name in sorted(manifest_names):
        expected_sha256, expected_size = manifest_files[rel_name]
        header_size, actual_size, actual_sha256, deferred_error = verified_entries[rel_name]
        if header_size != expected_size:
            raise VaultIntegrityError(
                f"Size mismatch for {rel_name}: header {header_size} != manifest {expected_size}"
            )
        if actual_size != expected_size:
            raise VaultIntegrityError(
                f"Byte size mismatch for {rel_name}: {actual_size} != {expected_size}"
            )
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise VaultIntegrityError(f"SHA-256 mismatch for {rel_name}")
        if deferred_error is not None:
            raise VaultIntegrityError(deferred_error)
        total_bytes += actual_size

    return created_at, manifest_files, total_bytes


def verify_encrypted_backup(
    archive_path: Path,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES,
) -> dict[str, Any]:
    """Safely verify a VaultDesk .tar.gz backup archive without extracting files to disk."""
    if not _is_strict_int(max_members) or max_members < 1:
        raise ValueError("max_members must be a positive integer")
    if not _is_strict_int(max_uncompressed_bytes) or max_uncompressed_bytes < 1:
        raise ValueError("max_uncompressed_bytes must be a positive integer")
    resolved_archive = Path(archive_path).expanduser()
    if resolved_archive.is_symlink():
        raise VaultError(f"Backup archive path must not be a symlink: {resolved_archive}")
    if not resolved_archive.exists() or not resolved_archive.is_file():
        raise VaultError(f"Backup archive not found: {resolved_archive}")

    archive_fd = os.open(resolved_archive, _nofollow_flags(os.O_RDONLY))
    try:
        st = os.fstat(archive_fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultIntegrityError(f"Expected regular file: {resolved_archive}")
        with os.fdopen(archive_fd, "rb") as archive_fh:
            archive_fd = -1
            archive_sha256, _ = _hash_stream_and_count(archive_fh)
            archive_fh.seek(0)
            initial_stream_cap = max_uncompressed_bytes + 32 * 1024
            with gzip.GzipFile(fileobj=archive_fh, mode="rb") as gz_fh:
                bounded_gz = _BoundedGzipReader(gz_fh, initial_stream_cap)
                with tarfile.open(fileobj=cast(IO[bytes], bounded_gz), mode="r|") as tf:
                    created_at, manifest_files, total_bytes = _verify_tar_members(
                        tf,
                        bounded_reader=bounded_gz,
                        max_members=max_members,
                        max_uncompressed_bytes=max_uncompressed_bytes,
                    )
                while bounded_gz.read(_READ_CHUNK_BYTES):
                    pass
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise VaultIntegrityError(f"Corrupted or invalid backup archive: {exc}") from exc
    finally:
        if archive_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(archive_fd)

    return {
        "ok": True,
        "archive": str(resolved_archive),
        "format_version": BACKUP_FORMAT_VERSION,
        "created_at": created_at,
        "file_count": len(manifest_files),
        "total_bytes": total_bytes,
        "archive_sha256": archive_sha256,
    }


def _validate_restore_target(target_dir: Path) -> None:
    if target_dir.name in ("", ".", "..") or target_dir == target_dir.parent:
        raise VaultError(f"Invalid restore target directory: {target_dir}")
    _assert_no_symlink_in_path(target_dir)
    if target_dir.exists():
        if not target_dir.is_dir():
            raise VaultError(f"Restore target path is not a directory: {target_dir}")
        if any(target_dir.iterdir()):
            raise VaultError(f"Restore target directory is not empty: {target_dir}")
    parent = target_dir.parent
    if parent.exists() and not parent.is_dir():
        raise VaultError(f"Restore target parent path is not a directory: {parent}")


def _write_stream_nofollow(
    dest: Path,
    stream: Any,
    *,
    max_bytes: int,
    expected_size: int,
) -> tuple[str, int]:
    if dest.is_symlink():
        raise VaultIntegrityError(f"Refusing to write through symlink: {dest}")
    fd = os.open(dest, _nofollow_flags(os.O_WRONLY | os.O_CREAT | os.O_EXCL), 0o600)
    hasher = hashlib.sha256()
    total = 0
    try:
        if os.name == "posix":
            os.chmod(dest, 0o600)
        with os.fdopen(fd, "wb") as out_fh:
            fd = -1
            while chunk := stream.read(_READ_CHUNK_BYTES):
                total += len(chunk)
                if total > max_bytes:
                    raise VaultIntegrityError(
                        f"Backup archive exceeds maximum uncompressed size limit ({max_bytes} B)"
                    )
                hasher.update(chunk)
                out_fh.write(chunk)
            if total != expected_size:
                raise VaultIntegrityError(
                    f"Byte size mismatch extracting {dest.name}: {total} != {expected_size}"
                )
            out_fh.flush()
            os.fsync(out_fh.fileno())
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            dest.unlink(missing_ok=True)
        raise
    return hasher.hexdigest(), total


def _ensure_staging_dir(dir_path: Path) -> None:
    if dir_path.is_symlink():
        raise VaultIntegrityError(f"Refusing to follow symlink staging directory: {dir_path}")
    dir_path.mkdir(mode=0o700, exist_ok=True)
    if dir_path.is_symlink():
        raise VaultIntegrityError(f"Refusing to follow symlink staging directory: {dir_path}")
    if os.name == "posix":
        os.chmod(dir_path, 0o700)


def _extract_tar_to_staging(
    tf: tarfile.TarFile,
    staging_dir: Path,
    *,
    bounded_reader: _BoundedGzipReader,
    max_members: int,
    max_uncompressed_bytes: int,
) -> tuple[str, dict[str, tuple[str, int]], int]:
    staging_root = staging_dir.resolve()
    blobs_dir = staging_dir / _BLOBS_DIRNAME
    seen_names: set[str] = set()
    raw_manifest: bytes | None = None
    extracted_entries: dict[str, tuple[int, int, str]] = {}
    cumulative_data_bytes = 0

    for member_count, member in enumerate(tf, start=1):
        if member_count > max_members:
            raise VaultIntegrityError(
                f"Backup archive exceeds maximum member count ({max_members})"
            )
        bounded_reader.allow_framing(2048)
        norm_name = _validate_tar_member_header(member, seen_names)

        if norm_name == BACKUP_MANIFEST_FILENAME:
            if member.size > _MAX_MANIFEST_BYTES:
                raise VaultIntegrityError("backup-manifest.json exceeds maximum allowed size")
            bounded_reader.allow_framing(member.size)
            manifest_stream = tf.extractfile(member)
            if manifest_stream is None:
                raise VaultIntegrityError("Unable to read backup-manifest.json from archive")
            with manifest_stream:
                raw_manifest = manifest_stream.read(_MAX_MANIFEST_BYTES + 1)
            if len(raw_manifest) > _MAX_MANIFEST_BYTES:
                raise VaultIntegrityError("backup-manifest.json exceeds maximum allowed size")
            continue

        if not _is_allowed_restore_member(norm_name):
            raise VaultIntegrityError(f"Forbidden member in backup archive: {norm_name!r}")
        if norm_name == _KEY_MANIFEST_FILENAME and member.size > _MAX_KEY_MANIFEST_BYTES:
            raise VaultIntegrityError(f"{_KEY_MANIFEST_FILENAME} exceeds maximum allowed size")
        if cumulative_data_bytes + member.size > max_uncompressed_bytes:
            raise VaultIntegrityError(
                "Backup archive exceeds maximum uncompressed size limit "
                f"({max_uncompressed_bytes} B)"
            )

        dest = staging_dir / norm_name
        if not dest.resolve().is_relative_to(staging_root):
            raise VaultIntegrityError(f"Path traversal forbidden during restore: {norm_name!r}")
        if norm_name.startswith(f"{_BLOBS_DIRNAME}/"):
            _ensure_staging_dir(blobs_dir)

        remaining_budget = max_uncompressed_bytes - cumulative_data_bytes
        stream = tf.extractfile(member)
        if stream is None:
            raise VaultIntegrityError(f"Unable to read archive member: {norm_name}")
        with stream:
            actual_sha256, actual_size = _write_stream_nofollow(
                dest,
                stream,
                max_bytes=remaining_budget,
                expected_size=member.size,
            )

        cumulative_data_bytes += actual_size
        extracted_entries[norm_name] = (member.size, actual_size, actual_sha256)

    if raw_manifest is None:
        raise VaultIntegrityError("Missing backup-manifest.json in archive")

    created_at, manifest_files = _validate_manifest_payload(raw_manifest)
    actual_data_names = set(extracted_entries.keys())
    manifest_names = set(manifest_files.keys())

    if missing := sorted(manifest_names - actual_data_names):
        raise VaultIntegrityError(f"Backup missing manifested file(s): {', '.join(missing)}")
    if extra := sorted(actual_data_names - manifest_names):
        raise VaultIntegrityError(f"Backup contains unmanifested file(s): {', '.join(extra)}")

    total_bytes = 0
    for rel_name in sorted(manifest_names):
        expected_sha256, expected_size = manifest_files[rel_name]
        header_size, actual_size, actual_sha256 = extracted_entries[rel_name]
        if header_size != expected_size or actual_size != expected_size:
            raise VaultIntegrityError(f"Size mismatch for {rel_name}")
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise VaultIntegrityError(f"SHA-256 mismatch for {rel_name}")
        total_bytes += actual_size

    _ensure_staging_dir(blobs_dir)
    _fsync_dir(blobs_dir)
    _fsync_dir(staging_dir)
    return created_at, manifest_files, total_bytes


def restore_encrypted_backup(
    archive_path: Path,
    target_dir: Path,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES,
) -> dict[str, Any]:
    """Verify and atomically restore an encrypted VaultDesk .tar.gz backup into target_dir."""
    if not _is_strict_int(max_members) or max_members < 1:
        raise ValueError("max_members must be a positive integer")
    if not _is_strict_int(max_uncompressed_bytes) or max_uncompressed_bytes < 1:
        raise ValueError("max_uncompressed_bytes must be a positive integer")

    resolved_archive = Path(archive_path).expanduser()
    resolved_target = Path(target_dir).expanduser()
    _validate_restore_target(resolved_target)

    verify_summary = verify_encrypted_backup(
        resolved_archive,
        max_members=max_members,
        max_uncompressed_bytes=max_uncompressed_bytes,
    )
    expected_archive_sha256 = str(verify_summary["archive_sha256"])

    # Re-validate target before creating parent or staging directory.
    _validate_restore_target(resolved_target)
    parent = resolved_target.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _validate_restore_target(resolved_target)

    staging_dir = Path(tempfile.mkdtemp(prefix=f".{resolved_target.name}.restore-", dir=parent))
    if os.name == "posix":
        os.chmod(staging_dir, 0o700)

    replaced = False
    archive_fd = -1
    try:
        archive_fd = os.open(resolved_archive, _nofollow_flags(os.O_RDONLY))
        st = os.fstat(archive_fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultIntegrityError(f"Expected regular file: {resolved_archive}")
        with os.fdopen(archive_fd, "rb") as archive_fh:
            archive_fd = -1
            actual_archive_sha256, _ = _hash_stream_and_count(archive_fh)
            if not hmac.compare_digest(actual_archive_sha256, expected_archive_sha256):
                raise VaultIntegrityError("Backup archive changed during restore")
            archive_fh.seek(0)
            initial_stream_cap = max_uncompressed_bytes + 32 * 1024
            with gzip.GzipFile(fileobj=archive_fh, mode="rb") as gz_fh:
                bounded_gz = _BoundedGzipReader(gz_fh, initial_stream_cap)
                with tarfile.open(fileobj=cast(IO[bytes], bounded_gz), mode="r|") as tf:
                    created_at, manifest_files, total_bytes = _extract_tar_to_staging(
                        tf,
                        staging_dir,
                        bounded_reader=bounded_gz,
                        max_members=max_members,
                        max_uncompressed_bytes=max_uncompressed_bytes,
                    )

        _validate_restore_target(resolved_target)
        if sys.platform == "win32" and resolved_target.exists():
            if not resolved_target.is_dir():
                raise VaultError(f"Restore target path is not a directory: {resolved_target}")
            resolved_target.rmdir()
        os.replace(staging_dir, resolved_target)
        replaced = True
        if os.name == "posix":
            os.chmod(resolved_target, 0o700)
        _fsync_dir(parent)
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise VaultIntegrityError(f"Corrupted or invalid backup archive: {exc}") from exc
    finally:
        if archive_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(archive_fd)
        if not replaced:
            with contextlib.suppress(OSError):
                shutil.rmtree(staging_dir, ignore_errors=True)

    return {
        "ok": True,
        "archive": str(resolved_archive),
        "target": str(resolved_target),
        "format_version": BACKUP_FORMAT_VERSION,
        "created_at": created_at,
        "file_count": len(manifest_files),
        "total_bytes": total_bytes,
        "archive_sha256": expected_archive_sha256,
    }
