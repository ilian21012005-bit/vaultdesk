"""Sandboxed PDF text extraction using Bubblewrap, prlimit, and pdftotext."""

from __future__ import annotations

import contextlib
import os
import selectors
import shutil
import signal
import subprocess
import threading
import time
from typing import IO

_PDF_MAGIC = b"%PDF-"
_PDF_MAGIC_WINDOW = 1024
_READ_CHUNK_BYTES = 16 * 1024
_WRITE_CHUNK_BYTES = 64 * 1024
_MAX_STDERR_CAPTURE = 4096
_MAX_STDERR_EXCERPT = 300


class IngestError(Exception):
    """Base error raised when untrusted document ingestion fails."""


class SandboxError(IngestError):
    """Raised when sandboxed extraction fails, times out, or violates resource caps."""


class FileTooLargeError(IngestError):
    """Raised when an input payload exceeds the configured maximum size."""


def _terminate_process_group(pid: int) -> None:
    if os.name != "posix":
        return
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(pid, signal.SIGKILL)


def _sanitize_stderr_excerpt(raw_stderr: bytes, max_chars: int = _MAX_STDERR_EXCERPT) -> str:
    text = raw_stderr.decode("utf-8", errors="replace")
    cleaned = "".join(ch if (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in text)
    collapsed = " ".join(cleaned.split())
    return collapsed[:max_chars]


def _feed_stdin(pipe: IO[bytes], payload: bytes) -> None:
    try:
        view = memoryview(payload)
        offset = 0
        total = len(view)
        while offset < total:
            end = min(offset + _WRITE_CHUNK_BYTES, total)
            pipe.write(view[offset:end])
            offset = end
        pipe.flush()
    except BrokenPipeError, OSError, ValueError:
        pass
    finally:
        with contextlib.suppress(OSError, ValueError):
            pipe.close()


def _validate_positive_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive int, got {value!r}")


def _build_bwrap_command(
    bwrap_path: str,
    *,
    mem_limit_mb: int,
    cpu_limit_s: int,
    max_output_bytes: int,
) -> list[str]:
    return [
        bwrap_path,
        "--unshare-all",
        "--clearenv",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",  # noqa: S108 (ephemeral sandbox tmpfs mount point inside bwrap)
        "--",
        "prlimit",
        f"--as={mem_limit_mb * 1024 * 1024}",
        f"--cpu={cpu_limit_s}",
        f"--fsize={max_output_bytes}",
        "--nofile=64",
        "--",
        "pdftotext",
        "-enc",
        "UTF-8",
        "-nopgbrk",
        "-q",
        "-",
        "-",
    ]


def _read_bounded_streams(
    proc: subprocess.Popen[bytes],
    *,
    deadline: float,
    timeout_s: float,
    max_output_bytes: int,
) -> tuple[bytes, bytes]:
    assert proc.stdout is not None
    assert proc.stderr is not None

    stdout_chunks: list[bytes] = []
    stdout_total = 0
    stderr_buf = bytearray()

    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    if os.name == "posix":
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)

    selector = selectors.DefaultSelector()
    selector.register(stdout_fd, selectors.EVENT_READ, data="stdout")
    selector.register(stderr_fd, selectors.EVENT_READ, data="stderr")
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(proc.pid)
                raise SandboxError(f"PDF extraction timed out after {timeout_s:.1f}s")

            events = selector.select(timeout=remaining)
            if not events:
                _terminate_process_group(proc.pid)
                raise SandboxError(f"PDF extraction timed out after {timeout_s:.1f}s")

            for key, _ in events:
                fd = key.fileobj
                assert isinstance(fd, int)
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except BlockingIOError:
                    continue
                except OSError:
                    selector.unregister(fd)
                    continue

                if not chunk:
                    selector.unregister(fd)
                    continue

                if key.data == "stdout":
                    stdout_total += len(chunk)
                    if stdout_total > max_output_bytes:
                        _terminate_process_group(proc.pid)
                        raise SandboxError("PDF text output exceeded limit")
                    stdout_chunks.append(chunk)
                elif len(stderr_buf) < _MAX_STDERR_CAPTURE:
                    room = _MAX_STDERR_CAPTURE - len(stderr_buf)
                    stderr_buf.extend(chunk[:room])
    finally:
        selector.close()

    return b"".join(stdout_chunks), bytes(stderr_buf)


def _validate_pdf_inputs(
    pdf_bytes: bytes,
    *,
    timeout_s: float,
    max_output_bytes: int,
    max_input_bytes: int,
    mem_limit_mb: int,
    cpu_limit_s: int,
) -> None:
    if not isinstance(pdf_bytes, bytes):
        raise TypeError(f"pdf_bytes must be bytes, got {type(pdf_bytes).__name__}")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
        raise ValueError(f"timeout_s must be positive, got {timeout_s!r}")
    _validate_positive_int("max_output_bytes", max_output_bytes)
    _validate_positive_int("max_input_bytes", max_input_bytes)
    _validate_positive_int("mem_limit_mb", mem_limit_mb)
    _validate_positive_int("cpu_limit_s", cpu_limit_s)
    if len(pdf_bytes) > max_input_bytes:
        raise FileTooLargeError(
            f"PDF input size {len(pdf_bytes)} exceeds limit of {max_input_bytes} bytes"
        )
    if not pdf_bytes or _PDF_MAGIC not in pdf_bytes[:_PDF_MAGIC_WINDOW]:
        raise SandboxError("Invalid PDF header")


def extract_pdf_text_sandboxed(
    pdf_bytes: bytes,
    *,
    timeout_s: float = 10.0,
    max_output_bytes: int = 2 * 1024 * 1024,
    max_input_bytes: int = 25 * 1024 * 1024,
    mem_limit_mb: int = 256,
    cpu_limit_s: int = 8,
) -> str:
    """Extract UTF-8 text from untrusted PDF bytes inside a bwrap + prlimit sandbox."""
    _validate_pdf_inputs(
        pdf_bytes,
        timeout_s=timeout_s,
        max_output_bytes=max_output_bytes,
        max_input_bytes=max_input_bytes,
        mem_limit_mb=mem_limit_mb,
        cpu_limit_s=cpu_limit_s,
    )

    bwrap_path = shutil.which("bwrap")
    if bwrap_path is None:
        raise SandboxError("bwrap executable not found on host")

    cmd = _build_bwrap_command(
        bwrap_path,
        mem_limit_mb=mem_limit_mb,
        cpu_limit_s=cpu_limit_s,
        max_output_bytes=max_output_bytes,
    )

    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        raise SandboxError(f"Failed to launch sandboxed extractor: {exc}") from exc

    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None

    writer = threading.Thread(
        target=_feed_stdin,
        args=(proc.stdin, pdf_bytes),
        daemon=True,
    )
    writer.start()
    deadline = time.monotonic() + float(timeout_s)

    try:
        stdout_bytes, stderr_bytes = _read_bounded_streams(
            proc,
            deadline=deadline,
            timeout_s=timeout_s,
            max_output_bytes=max_output_bytes,
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process_group(proc.pid)
            raise SandboxError(f"PDF extraction timed out after {timeout_s:.1f}s")

        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_group(proc.pid)
            raise SandboxError(f"PDF extraction timed out after {timeout_s:.1f}s") from exc

        if returncode != 0:
            excerpt = _sanitize_stderr_excerpt(stderr_bytes)
            detail = f": {excerpt}" if excerpt else ""
            raise SandboxError(f"PDF extraction failed (exit {returncode}){detail}")

        text = stdout_bytes.decode("utf-8", errors="replace")
        return text.replace("\x00", "")
    finally:
        if proc.poll() is None:
            _terminate_process_group(proc.pid)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=2.0)
        with contextlib.suppress(OSError, ValueError):
            proc.stdout.close()
        with contextlib.suppress(OSError, ValueError):
            proc.stderr.close()
        writer.join(timeout=1.0)
