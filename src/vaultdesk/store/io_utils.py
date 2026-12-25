"""Low-level crash-safe, symlink-safe file I/O and exclusive vault lock primitives."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
import sys
from pathlib import Path

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from vaultdesk.store.audit import VaultIntegrityError
from vaultdesk.store.records import VaultLockError
from vaultdesk.store.schema import READ_CHUNK_BYTES


def write_all(fd: int, data: bytes) -> None:
    """Write all bytes in data to fd, retrying short writes."""
    view = memoryview(data)
    written = 0
    while written < len(data):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("Short write to file")
        written += count


def read_regular_nofollow(path: Path, *, max_bytes: int | None = None) -> bytes:
    """Read a regular file without following symlinks and optionally enforce a byte cap."""
    if path.is_symlink():
        raise VaultIntegrityError(f"Refusing to follow symlink: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultIntegrityError(f"Expected regular file: {path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise VaultIntegrityError(f"File exceeds maximum allowed size ({max_bytes} B): {path}")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, READ_CHUNK_BYTES):
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise VaultIntegrityError(
                    f"File exceeds maximum allowed size ({max_bytes} B): {path}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def fsync_dir(dir_path: Path) -> None:
    """Flush directory entry updates to durable storage on POSIX platforms."""
    if sys.platform == "win32":
        return
    fd = os.open(dir_path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes via a randomized O_EXCL/O_NOFOLLOW sibling temp file + fsync."""
    if path.is_symlink():
        raise VaultIntegrityError(f"Refusing to overwrite symlink: {path}")
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(tmp_path, flags, mode)
    try:
        if os.name == "posix":
            os.chmod(tmp_path, mode)
        write_all(fd, data)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    if path.is_symlink():
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise VaultIntegrityError(f"Refusing to overwrite symlink: {path}")
    os.replace(tmp_path, path)
    fsync_dir(path.parent)


def acquire_lock(lock_path: Path) -> int:
    """Acquire an exclusive non-blocking lock on lock_path without following symlinks."""
    if lock_path.is_symlink():
        raise VaultLockError(f"Vault lock path must not be a symlink: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        if os.name == "posix":
            os.chmod(lock_path, 0o600)
        if sys.platform == "win32":
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES, errno.EDEADLK):
            raise VaultLockError(f"Vault is already locked: {lock_path}") from exc
        raise VaultLockError(f"Failed to acquire vault lock: {exc}") from exc
    return fd


def release_lock(fd: int) -> None:
    """Release an exclusive vault lock and close its file descriptor."""
    try:
        if sys.platform == "win32":
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
