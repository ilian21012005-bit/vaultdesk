"""VaultDesk command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from vaultdesk import __version__
from vaultdesk.crypto import CryptoError, KdfParams, disable_core_dumps
from vaultdesk.domain import Money, parse_money
from vaultdesk.ingest import FileTooLargeError, IngestError, ingest_bytes
from vaultdesk.store import (
    DuplicateDocumentError,
    VaultError,
    VaultIntegrityError,
    VaultStore,
    create_encrypted_backup,
    restore_encrypted_backup,
    verify_encrypted_backup,
)

DEFAULT_VAULT_DIR = Path.home() / ".local" / "share" / "vaultdesk"
DEFAULT_PASSPHRASE_ENV = "VAULTDESK_PASSPHRASE"  # noqa: S105
NEW_PASSPHRASE_ENV = "VAULTDESK_NEW_PASSPHRASE"  # noqa: S105
DEFAULT_SERVE_PORT = 0
DEFAULT_MAX_INGEST_BYTES = 25 * 1024 * 1024


class CliUsageError(Exception):
    """Raised on invalid CLI arguments (exit code 2)."""


class CliRuntimeError(Exception):
    """Raised on operational CLI errors (exit code 1)."""


def _default_vault_dir() -> Path:
    return Path.home() / ".local" / "share" / "vaultdesk"


def _resolve_vault_dir(raw_vault: str | None) -> Path:
    if raw_vault is not None and raw_vault.strip():
        return Path(raw_vault).expanduser()
    env_dir = os.environ.get("VAULTDESK_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return _default_vault_dir()


def _acquire_passphrase(
    *,
    passphrase_env: str,
    passphrase_stdin: bool,
    prompt: str = "Vault passphrase: ",
) -> str:
    if passphrase_stdin:
        line = sys.stdin.readline()
        secret = line.rstrip("\r\n")
        if not secret:
            raise CliRuntimeError("No passphrase received on stdin")
        return secret

    env_val = os.environ.get(passphrase_env)
    if env_val:
        return env_val

    if sys.stdin.isatty():
        secret = getpass.getpass(prompt)
        if not secret:
            raise CliRuntimeError("Passphrase must not be empty")
        return secret

    raise CliRuntimeError(
        f"Passphrase required: set {passphrase_env}, pass --passphrase-stdin, "
        "or run in an interactive terminal"
    )


def _acquire_new_passphrase() -> str:
    env_val = os.environ.get(NEW_PASSPHRASE_ENV)
    if env_val:
        return env_val
    if sys.stdin.isatty():
        secret = getpass.getpass("New vault passphrase: ")
        if not secret:
            raise CliRuntimeError("New passphrase must not be empty")
        return secret
    raise CliRuntimeError(
        f"New passphrase required: set {NEW_PASSPHRASE_ENV} or run in an interactive terminal"
    )


def _emit_json(payload: Mapping[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")


def _emit_error(message: str, *, as_json: bool) -> None:
    if as_json:
        _emit_json({"ok": False, "error": message})
    else:
        sys.stderr.write(f"Error: {message}\n")


def _atomic_write_text(path: Path, text: str) -> int:
    data = text.encode("utf-8")
    target = path.expanduser()
    if target.is_symlink():
        raise CliRuntimeError(f"Refusing to overwrite symlink output path: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise
    return len(data)


def _load_run_server() -> Callable[..., Any]:
    module = importlib.import_module("vaultdesk.web.server")
    run_server = getattr(module, "run_server", None)
    if not callable(run_server):
        raise CliRuntimeError("Web server entry point vaultdesk.web.server:run_server not found")
    return run_server


def _add_global_flags(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    if suppress_defaults:
        parser.add_argument("--vault", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        parser.add_argument(
            "--passphrase-env",
            default=argparse.SUPPRESS,
            help=argparse.SUPPRESS,
        )
        parser.add_argument(
            "--passphrase-stdin",
            action="store_true",
            default=argparse.SUPPRESS,
            help=argparse.SUPPRESS,
        )
        parser.add_argument(
            "--json",
            dest="json_output",
            action="store_true",
            default=argparse.SUPPRESS,
            help=argparse.SUPPRESS,
        )
    else:
        parser.add_argument(
            "--vault",
            default=None,
            metavar="PATH",
            help="Vault directory path (default: $VAULTDESK_DIR or ~/.local/share/vaultdesk)",
        )
        parser.add_argument(
            "--passphrase-env",
            default=DEFAULT_PASSPHRASE_ENV,
            metavar="NAME",
            help=(
                "Environment variable holding the vault passphrase "
                f"(default: {DEFAULT_PASSPHRASE_ENV})"
            ),
        )
        parser.add_argument(
            "--passphrase-stdin",
            action="store_true",
            default=False,
            help="Read the vault passphrase from the first line of stdin",
        )
        parser.add_argument(
            "--json",
            dest="json_output",
            action="store_true",
            default=False,
            help="Emit strict JSON output",
        )


def _add_document_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    global_parent: argparse.ArgumentParser,
) -> None:
    ingest_p = subparsers.add_parser(
        "ingest",
        parents=[global_parent],
        allow_abbrev=False,
        help="Ingest a PDF, CSV, OFX, Markdown, or text document",
    )
    ingest_p.add_argument("file", help="Path to the document to ingest")
    ingest_p.add_argument(
        "--tag",
        action="append",
        default=[],
        help="Tag to attach to the document (repeatable)",
    )
    ingest_p.add_argument(
        "--currency",
        default="EUR",
        help="Default ISO-4217 currency code (default: EUR)",
    )
    ingest_p.set_defaults(handler=_cmd_ingest)

    search_p = subparsers.add_parser(
        "search",
        parents=[global_parent],
        allow_abbrev=False,
        help="Full-text search across vaulted documents",
    )
    search_p.add_argument("query", help="Search query")
    search_p.add_argument("--tag", default=None, help="Filter by exact tag")
    search_p.add_argument("--limit", type=int, default=50, help="Maximum number of results")
    search_p.set_defaults(handler=_cmd_search)

    due_p = subparsers.add_parser(
        "due",
        parents=[global_parent],
        allow_abbrev=False,
        help="List upcoming, due-soon, and overdue deadlines",
    )
    due_p.add_argument(
        "--all",
        dest="include_done",
        action="store_true",
        default=False,
        help="Include completed deadlines",
    )
    due_p.add_argument(
        "--notify",
        action="store_true",
        default=False,
        help="Send desktop notifications via notify-send for overdue/due-soon deadlines",
    )
    due_p.set_defaults(handler=_cmd_due)

    edit_p = subparsers.add_parser(
        "edit-doc",
        parents=[global_parent],
        allow_abbrev=False,
        help="Update metadata (title, tags, amount, currency) of a vaulted document",
    )
    edit_p.add_argument("doc_id", type=int, help="Numeric document ID")
    edit_p.add_argument("--title", default=None, help="New display title/filename")
    edit_p.add_argument(
        "--tags",
        default=None,
        help="Comma-separated list of tags (replaces existing tags; pass empty string to clear)",
    )
    edit_p.add_argument(
        "--amount",
        default=None,
        help="Monetary amount string parsed via Decimal into integer cents",
    )
    edit_p.add_argument(
        "--currency",
        default=None,
        help="ISO-4217 currency code (used with --amount or updated alone)",
    )
    edit_p.set_defaults(handler=_cmd_edit_doc)

    delete_p = subparsers.add_parser(
        "delete-doc",
        parents=[global_parent],
        allow_abbrev=False,
        help="Delete a document and its unreferenced encrypted blob (requires --yes)",
    )
    delete_p.add_argument("doc_id", type=int, help="Numeric document ID")
    delete_p.add_argument(
        "--yes",
        action="store_true",
        default=False,
        help="Confirm permanent deletion of the document",
    )
    delete_p.set_defaults(handler=_cmd_delete_doc)

    stats_p = subparsers.add_parser(
        "stats",
        parents=[global_parent],
        allow_abbrev=False,
        help="Show vault statistics (documents, transactions, deadlines, size, audit log)",
    )
    stats_p.set_defaults(handler=_cmd_stats)


def _add_finance_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    global_parent: argparse.ArgumentParser,
) -> None:
    ledger_p = subparsers.add_parser(
        "ledger",
        parents=[global_parent],
        allow_abbrev=False,
        help="List ledger entries or add a manual entry",
    )
    ledger_p.add_argument("--currency", default=None, help="Filter by ISO-4217 currency code")
    ledger_p.add_argument("--limit", type=int, default=200, help="Maximum number of entries")
    ledger_p.set_defaults(handler=_cmd_ledger)

    ledger_sub = ledger_p.add_subparsers(dest="ledger_action")
    ledger_add_p = ledger_sub.add_parser(
        "add",
        parents=[global_parent],
        allow_abbrev=False,
        help="Add a manual ledger entry",
    )
    ledger_add_p.add_argument("--date", required=True, help="Entry date (YYYY-MM-DD)")
    ledger_add_p.add_argument("--payee", required=True, help="Payee or merchant name")
    ledger_add_p.add_argument("--amount", required=True, help="Monetary amount string")
    ledger_add_p.add_argument(
        "--currency",
        default=None,
        help="ISO-4217 currency code (default: detected or EUR)",
    )
    ledger_add_p.add_argument("--category", default="uncategorized", help="Entry category")
    ledger_add_p.add_argument("--memo", default="", help="Optional memo")
    ledger_add_p.add_argument("--ref", default="", help="Optional external reference")
    ledger_add_p.set_defaults(handler=_cmd_ledger_add)

    export_p = subparsers.add_parser(
        "export",
        parents=[global_parent],
        allow_abbrev=False,
        help="Export vault data",
    )
    export_p.add_argument(
        "--format",
        dest="export_format",
        choices=("csv",),
        required=True,
        help="Export format (csv)",
    )
    export_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Output file path (atomic write; defaults to stdout)",
    )
    export_p.set_defaults(handler=_cmd_export)


def _add_maintenance_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    global_parent: argparse.ArgumentParser,
) -> None:
    init_p = subparsers.add_parser(
        "init",
        parents=[global_parent],
        allow_abbrev=False,
        help="Initialize a new encrypted vault",
    )
    init_p.add_argument(
        "--fast-kdf",
        action="store_true",
        default=False,
        help="Use low-cost Argon2id parameters (tests/dev only)",
    )
    init_p.set_defaults(handler=_cmd_init)

    verify_p = subparsers.add_parser(
        "verify",
        parents=[global_parent],
        allow_abbrev=False,
        help="Verify vault cryptographic integrity, blobs, SQLite, and audit chain",
    )
    verify_p.set_defaults(handler=_cmd_verify)

    backup_p = subparsers.add_parser(
        "backup",
        parents=[global_parent],
        allow_abbrev=False,
        help="Create a deterministic encrypted .tar.gz portable backup of the vault",
    )
    backup_p.add_argument(
        "--output",
        required=True,
        metavar="PATH",
        help="Destination .tar.gz backup archive path",
    )
    backup_p.set_defaults(handler=_cmd_backup, requires_passphrase=False)

    verify_backup_p = subparsers.add_parser(
        "verify-backup",
        parents=[global_parent],
        allow_abbrev=False,
        help="Safely verify a portable encrypted .tar.gz vault backup archive",
    )
    verify_backup_p.add_argument(
        "archive",
        metavar="PATH",
        help="Path to the .tar.gz backup archive to verify",
    )
    verify_backup_p.set_defaults(handler=_cmd_verify_backup, requires_passphrase=False)

    restore_backup_p = subparsers.add_parser(
        "restore-backup",
        parents=[global_parent],
        allow_abbrev=False,
        help="Verify and atomically restore an encrypted .tar.gz backup into an empty directory",
    )
    restore_backup_p.add_argument(
        "archive",
        metavar="PATH",
        help="Path to the .tar.gz backup archive to restore",
    )
    restore_backup_p.add_argument(
        "--target",
        required=True,
        metavar="DIR",
        help="Destination directory (must not exist or must be empty)",
    )
    restore_backup_p.set_defaults(handler=_cmd_restore_backup, requires_passphrase=False)

    rotate_p = subparsers.add_parser(
        "rotate-passphrase",
        parents=[global_parent],
        allow_abbrev=False,
        help="Re-wrap the vault key manifest under a new passphrase",
    )
    rotate_p.add_argument(
        "--fast-kdf",
        action="store_true",
        default=False,
        help="Use low-cost Argon2id parameters (tests/dev only)",
    )
    rotate_p.set_defaults(handler=_cmd_rotate_passphrase)

    serve_p = subparsers.add_parser(
        "serve",
        parents=[global_parent],
        allow_abbrev=False,
        help="Launch the on-demand localhost web UI",
    )
    serve_p.add_argument(
        "--port",
        type=int,
        default=DEFAULT_SERVE_PORT,
        help="Localhost port to bind (default: 0 = automatic free ephemeral port)",
    )
    serve_p.add_argument(
        "--open",
        dest="open_browser",
        action="store_true",
        default=False,
        help="Open the UI in the default browser",
    )
    serve_p.set_defaults(handler=_cmd_serve)


def build_parser() -> argparse.ArgumentParser:
    """Construct the VaultDesk CLI argument parser."""
    global_parent = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    _add_global_flags(global_parent, suppress_defaults=True)

    parser = argparse.ArgumentParser(
        prog="vaultdesk",
        description="Local-first encrypted document vault & financial/deadline tracker.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _add_global_flags(parser, suppress_defaults=False)

    subparsers = parser.add_subparsers(dest="command", required=True)
    _add_maintenance_subparsers(subparsers, global_parent)
    _add_document_subparsers(subparsers, global_parent)
    _add_finance_subparsers(subparsers, global_parent)
    return parser


def _cmd_init(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    kdf_params = KdfParams.fast_for_tests() if args.fast_kdf else KdfParams()
    with VaultStore.init_vault(vault_dir, passphrase, kdf_params=kdf_params) as store:
        gen = store.generation

    if args.json_output:
        _emit_json({"ok": True, "vault": str(vault_dir), "generation": gen})
    else:
        print(f"Initialized vault at {vault_dir} (generation {gen})")
    return 0


def _cmd_ingest(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    file_path = Path(args.file).expanduser()
    if not file_path.is_file():
        raise CliRuntimeError(f"File not found: {file_path}")

    max_bytes = DEFAULT_MAX_INGEST_BYTES
    try:
        file_size = file_path.stat().st_size
        if file_size > max_bytes:
            raise FileTooLargeError(f"Input size {file_size} exceeds limit of {max_bytes} bytes")
        with file_path.open("rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)
    except OSError as exc:
        raise CliRuntimeError(f"Unable to read file {file_path}: {exc}") from exc

    if len(raw_bytes) > max_bytes:
        raise FileTooLargeError(f"Input size exceeds limit of {max_bytes} bytes")

    currency = str(args.currency).strip().upper()
    result = ingest_bytes(
        raw_bytes,
        file_path.name,
        max_input_bytes=max_bytes,
        default_currency=currency,
    )

    deadline_tuples = [
        (d.due_date.isoformat(), d.label, d.kind, d.source_excerpt) for d in result.deadlines
    ]
    amount_cents = result.invoice_total.cents if result.invoice_total is not None else None
    invoice_currency = result.invoice_total.currency if result.invoice_total is not None else None

    tx_added = 0
    tx_skipped = 0
    with VaultStore.open_vault(vault_dir, passphrase) as store:
        doc = store.add_document(
            raw_bytes,
            result.safe_filename,
            result.mime_type,
            result.extracted_text,
            tags=args.tag,
            amount_cents=amount_cents,
            currency=invoice_currency,
            deadlines=deadline_tuples,
        )
        if result.transactions:
            tx_added, tx_skipped = store.add_ledger_entries_batch(
                [
                    {
                        "entry_date": tx.entry_date,
                        "payee": tx.payee,
                        "amount_cents": tx.amount_cents,
                        "currency": tx.currency,
                        "memo": tx.memo,
                        "doc_id": doc.id,
                        "external_ref": tx.external_ref,
                    }
                    for tx in result.transactions
                ]
            )

    if args.json_output:
        _emit_json(
            {
                "ok": True,
                "doc_id": doc.id,
                "safe_filename": doc.filename,
                "mime_type": doc.mime_type,
                "sha256": doc.sha256,
                "size_bytes": doc.size_bytes,
                "tags": list(doc.tags),
                "invoice_total_cents": doc.amount_cents,
                "invoice_currency": doc.currency,
                "deadlines_count": len(result.deadlines),
                "transactions_added": tx_added,
                "transactions_skipped": tx_skipped,
                "warnings": list(result.warnings),
            }
        )
    else:
        print(f"Ingested document #{doc.id}: {doc.filename} ({doc.mime_type}, {doc.size_bytes} B)")
        if doc.amount_cents is not None and doc.currency is not None:
            print(f"  Invoice total: {Money(doc.amount_cents, doc.currency).format_display()}")
        print(f"  Deadlines extracted: {len(result.deadlines)}")
        if tx_added or tx_skipped:
            print(f"  Transactions: {tx_added} added, {tx_skipped} skipped")
        for warning in result.warnings:
            print(f"  Warning: {warning}")
    return 0


def _cmd_search(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    if args.limit <= 0:
        raise CliUsageError("--limit must be a positive integer")

    with VaultStore.open_vault(vault_dir, passphrase) as store:
        hits = store.search_documents(args.query, tag=args.tag, limit=args.limit)

    if args.json_output:
        _emit_json(
            {
                "ok": True,
                "query": args.query,
                "count": len(hits),
                "results": [
                    {
                        "doc_id": hit.document.id,
                        "filename": hit.document.filename,
                        "mime_type": hit.document.mime_type,
                        "tags": list(hit.document.tags),
                        "score": hit.score,
                        "snippet": hit.snippet,
                        "created_at": hit.document.created_at,
                    }
                    for hit in hits
                ],
            }
        )
    else:
        if not hits:
            print("No matching documents found.")
        else:
            for hit in hits:
                tags_str = f" [{', '.join(hit.document.tags)}]" if hit.document.tags else ""
                snippet = " ".join(hit.snippet.split())
                print(f"#{hit.document.id} {hit.document.filename}{tags_str}")
                if snippet:
                    print(f"  {snippet}")
    return 0


def _cmd_due(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    with VaultStore.open_vault(vault_dir, passphrase) as store:
        deadlines = store.list_deadlines(include_done=args.include_done)

    notified = 0
    warnings: list[str] = []
    if args.notify:
        urgent = [
            d for d in deadlines if d.status != "done" and d.urgency in ("overdue", "due_soon")
        ]
        if urgent:
            bin_path = shutil.which("notify-send")
            if bin_path is None:
                warnings.append("notify-send not found; skipping desktop notifications")
            else:
                for item in urgent:
                    title = f"VaultDesk: {item.urgency.replace('_', ' ').title()} ({item.due_date})"
                    body = f"{item.label} [{item.kind}]"
                    try:
                        proc = subprocess.run(  # noqa: S603
                            [bin_path, "--", title, body],
                            check=False,
                            shell=False,
                            capture_output=True,
                            text=True,
                            timeout=5,
                        )
                        if proc.returncode == 0:
                            notified += 1
                        else:
                            warnings.append(
                                f"notify-send failed for deadline #{item.id} (rc={proc.returncode})"
                            )
                    except (OSError, subprocess.SubprocessError) as exc:
                        warnings.append(f"notify-send error for deadline #{item.id}: {exc}")

    if args.json_output:
        _emit_json(
            {
                "ok": True,
                "count": len(deadlines),
                "notified": notified,
                "warnings": warnings,
                "deadlines": [
                    {
                        "id": d.id,
                        "doc_id": d.doc_id,
                        "due_date": d.due_date,
                        "label": d.label,
                        "kind": d.kind,
                        "status": d.status,
                        "urgency": d.urgency,
                        "source_excerpt": d.source_excerpt,
                    }
                    for d in deadlines
                ],
            }
        )
    else:
        if not deadlines:
            print("No deadlines found.")
        else:
            for d in deadlines:
                status_tag = f" ({d.status})" if d.status != "open" else ""
                print(
                    f"#{d.id} [{d.urgency.upper()}] {d.due_date} — {d.label} [{d.kind}]{status_tag}"
                )
        for warning in warnings:
            sys.stderr.write(f"Warning: {warning}\n")
    return 0


def _cmd_edit_doc(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    if args.doc_id <= 0:
        raise CliUsageError("doc_id must be a positive integer")

    has_title = args.title is not None
    has_tags = args.tags is not None
    has_amount = args.amount is not None
    has_currency = args.currency is not None
    if not (has_title or has_tags or has_amount or has_currency):
        raise CliUsageError("Provide at least one of --title, --tags, --amount, or --currency")

    parsed_tags: list[str] | None = None
    if has_tags:
        raw_tags = str(args.tags)
        parsed_tags = [part.strip() for part in raw_tags.split(",") if part.strip()]

    amount_cents: int | None = None
    currency_val: str | None = None
    if has_amount:
        currency_hint = str(args.currency).strip().upper() if has_currency else None
        money = parse_money(str(args.amount), currency=currency_hint)
        amount_cents = money.cents
        currency_val = money.currency
    elif has_currency:
        currency_val = Money(cents=0, currency=str(args.currency).strip().upper()).currency

    with VaultStore.open_vault(vault_dir, passphrase) as store:
        updated = store.update_document_metadata(
            args.doc_id,
            title=args.title if has_title else None,
            tags=parsed_tags,
            amount_cents=amount_cents,
            currency=currency_val,
        )

    formatted_amount = (
        Money(updated.amount_cents, updated.currency).format_display()
        if updated.amount_cents is not None and updated.currency is not None
        else None
    )
    if args.json_output:
        _emit_json(
            {
                "ok": True,
                "doc_id": updated.id,
                "filename": updated.filename,
                "tags": list(updated.tags),
                "amount_cents": updated.amount_cents,
                "currency": updated.currency,
                "amount_formatted": formatted_amount,
            }
        )
    else:
        tags_str = ", ".join(updated.tags) if updated.tags else "(none)"
        print(f"Updated document #{updated.id}: {updated.filename}")
        print(f"  Tags: {tags_str}")
        if formatted_amount is not None:
            print(f"  Amount: {formatted_amount}")
        elif updated.currency is not None:
            print(f"  Currency: {updated.currency}")
    return 0


def _cmd_delete_doc(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    if args.doc_id <= 0:
        raise CliUsageError("doc_id must be a positive integer")
    if not args.yes:
        raise CliUsageError("Refusing to delete document without --yes")

    with VaultStore.open_vault(vault_dir, passphrase) as store:
        deleted = store.delete_document(args.doc_id)

    if not deleted:
        raise CliRuntimeError(f"Document {args.doc_id} not found")

    if args.json_output:
        _emit_json({"ok": True, "deleted": True, "doc_id": args.doc_id})
    else:
        print(f"Deleted document #{args.doc_id}")
    return 0


def _cmd_stats(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    with VaultStore.open_vault(vault_dir, passphrase) as store:
        overview = store.overview_stats()
        docs = store.list_documents(limit=1_000_000)
        ledger_entries = store.list_ledger(limit=1_000_000)
        report = store.verify()

    total_bytes = sum(doc.size_bytes for doc in docs)
    raw_totals = overview["ledger_totals"]
    assert isinstance(raw_totals, dict)
    formatted_totals = {
        cur: {
            "cents": total_cents,
            "formatted": Money(total_cents, cur).format_display(),
        }
        for cur, total_cents in raw_totals.items()
    }
    payload: dict[str, Any] = {
        "ok": True,
        "generation": overview["generation"],
        "document_count": overview["document_count"],
        "total_bytes": total_bytes,
        "transaction_count": len(ledger_entries),
        "open_deadlines": overview["open_deadlines"],
        "overdue_deadlines": overview["overdue_deadlines"],
        "due_soon_deadlines": overview["due_soon_deadlines"],
        "ledger_totals": formatted_totals,
        "tags": overview["tags"],
        "audit_entries": report.audit_entries_checked,
        "pinned_audit_seq": report.pinned_audit_seq,
        "uncommitted_audit_tail": len(report.uncommitted_tail),
    }

    if args.json_output:
        _emit_json(payload)
    else:
        print(f"Vault statistics (generation {payload['generation']})")
        print(f"  Documents: {payload['document_count']} ({total_bytes} bytes)")
        print(f"  Transactions: {payload['transaction_count']}")
        print(
            f"  Deadlines: {payload['open_deadlines']} open "
            f"({payload['overdue_deadlines']} overdue, {payload['due_soon_deadlines']} due soon)"
        )
        print(
            f"  Audit log: {payload['audit_entries']} entries "
            f"(pinned seq {payload['pinned_audit_seq']}, tail {payload['uncommitted_audit_tail']})"
        )
        if formatted_totals:
            print("  Ledger totals:")
            for cur, entry in formatted_totals.items():
                print(f"    {cur}: {entry['formatted']}")
    return 0


def _cmd_ledger(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    if args.limit <= 0:
        raise CliUsageError("--limit must be a positive integer")

    currency_filter = args.currency.strip().upper() if args.currency else None
    with VaultStore.open_vault(vault_dir, passphrase) as store:
        entries = store.list_ledger(currency=currency_filter, limit=args.limit)
        summary = store.ledger_summary()

    if currency_filter is not None:
        summary = {cur: cents for cur, cents in summary.items() if cur == currency_filter}

    if args.json_output:
        _emit_json(
            {
                "ok": True,
                "count": len(entries),
                "entries": [
                    {
                        "id": e.id,
                        "entry_date": e.entry_date,
                        "payee": e.payee,
                        "amount_cents": e.amount_cents,
                        "amount_formatted": Money(e.amount_cents, e.currency).format_display(),
                        "currency": e.currency,
                        "category": e.category,
                        "memo": e.memo,
                        "doc_id": e.doc_id,
                    }
                    for e in entries
                ],
                "totals": {
                    cur: {
                        "cents": total_cents,
                        "formatted": Money(total_cents, cur).format_display(),
                    }
                    for cur, total_cents in summary.items()
                },
            }
        )
    else:
        if not entries:
            print("No ledger entries found.")
        else:
            for e in entries:
                formatted = Money(e.amount_cents, e.currency).format_display()
                memo_part = f" — {e.memo}" if e.memo else ""
                print(f"#{e.id} {e.entry_date} | {e.payee} | {formatted} | {e.category}{memo_part}")
        if summary:
            print("Totals:")
            for cur, total_cents in summary.items():
                print(f"  {cur}: {Money(total_cents, cur).format_display()}")
    return 0


def _cmd_ledger_add(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    currency_arg = args.currency.strip().upper() if args.currency is not None else None
    money = parse_money(args.amount, currency=currency_arg)

    with VaultStore.open_vault(vault_dir, passphrase) as store:
        record, created = store.add_ledger_entry(
            args.date,
            args.payee,
            money.cents,
            money.currency,
            category=args.category,
            memo=args.memo,
            external_ref=args.ref,
        )

    formatted = Money(record.amount_cents, record.currency).format_display()
    if args.json_output:
        _emit_json(
            {
                "ok": True,
                "created": created,
                "entry": {
                    "id": record.id,
                    "entry_date": record.entry_date,
                    "payee": record.payee,
                    "amount_cents": record.amount_cents,
                    "amount_formatted": formatted,
                    "currency": record.currency,
                    "category": record.category,
                    "memo": record.memo,
                },
            }
        )
    else:
        verb = "Added" if created else "Skipped duplicate"
        print(
            f"{verb} ledger entry #{record.id}: {record.entry_date} | {record.payee} | {formatted}"
        )
    return 0


def _cmd_verify(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    try:
        with VaultStore.open_vault(vault_dir, passphrase) as store:
            report = store.verify()
    except (VaultIntegrityError, VaultError, CryptoError) as exc:
        if args.json_output:
            _emit_json({"ok": False, "errors": [str(exc)]})
        else:
            sys.stderr.write(f"Verification FAILED: {exc}\n")
        return 1

    if args.json_output:
        _emit_json(
            {
                "ok": report.ok,
                "generation": report.generation,
                "sqlite_quick_check": report.sqlite_quick_check,
                "documents_checked": report.documents_checked,
                "blobs_checked": report.blobs_checked,
                "audit_entries_checked": report.audit_entries_checked,
                "pinned_audit_seq": report.pinned_audit_seq,
                "uncommitted_tail": len(report.uncommitted_tail),
                "errors": [],
            }
        )
    else:
        status = "OK" if report.ok else "FAILED"
        print(f"Vault verification: {status}")
        print(f"  Generation: {report.generation}")
        print(f"  SQLite quick_check: {report.sqlite_quick_check}")
        print(f"  Documents checked: {report.documents_checked}")
        print(f"  Blobs checked: {report.blobs_checked}")
        print(f"  Audit entries checked: {report.audit_entries_checked}")
        print(f"  Uncommitted audit tail: {len(report.uncommitted_tail)}")
    return 0 if report.ok else 1


def _cmd_backup(args: argparse.Namespace, vault_dir: Path, _passphrase: str) -> int:
    out_path = Path(args.output)
    summary = create_encrypted_backup(vault_dir, out_path)
    if args.json_output:
        _emit_json({"ok": True, **summary})
    else:
        print(
            f"Created encrypted backup: {summary['output']} "
            f"({summary['file_count']} files, {summary['bytes']} bytes, sha256={summary['sha256']})"
        )
    return 0


def _cmd_verify_backup(args: argparse.Namespace, _vault_dir: Path, _passphrase: str) -> int:
    archive_path = Path(args.archive)
    try:
        summary = verify_encrypted_backup(archive_path)
    except (VaultIntegrityError, VaultError, CryptoError) as exc:
        if args.json_output:
            _emit_json({"ok": False, "errors": [str(exc)]})
        else:
            sys.stderr.write(f"Backup verification FAILED: {exc}\n")
        return 1

    if args.json_output:
        _emit_json({**summary, "errors": []})
    else:
        print(f"Backup verification: OK ({summary['archive']})")
        print(f"  Format version: {summary['format_version']}")
        print(f"  Files verified: {summary['file_count']} ({summary['total_bytes']} bytes)")
        print(f"  Archive SHA-256: {summary['archive_sha256']}")
    return 0


def _cmd_restore_backup(args: argparse.Namespace, _vault_dir: Path, _passphrase: str) -> int:
    archive_path = Path(args.archive)
    target_dir = Path(args.target)
    try:
        summary = restore_encrypted_backup(archive_path, target_dir)
    except (VaultIntegrityError, VaultError, CryptoError, ValueError, OSError) as exc:
        if args.json_output:
            _emit_json({"ok": False, "error": str(exc)})
        else:
            sys.stderr.write(f"Backup restore FAILED: {exc}\n")
        return 1

    if args.json_output:
        _emit_json(summary)
    else:
        print(f"Restored encrypted backup: {summary['archive']} -> {summary['target']}")
        print(f"  Format version: {summary['format_version']}")
        print(f"  Files restored: {summary['file_count']} ({summary['total_bytes']} bytes)")
        print(f"  Archive SHA-256: {summary['archive_sha256']}")
    return 0


def _cmd_export(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    with VaultStore.open_vault(vault_dir, passphrase) as store:
        csv_text = store.export_ledger_csv()

    if args.output is not None:
        out_path = Path(args.output)
        written = _atomic_write_text(out_path, csv_text)
        if args.json_output:
            _emit_json(
                {
                    "ok": True,
                    "format": args.export_format,
                    "output": str(out_path.expanduser()),
                    "bytes_written": written,
                }
            )
        else:
            print(f"Exported ledger CSV to {out_path.expanduser()} ({written} bytes)")
        return 0

    if args.json_output:
        _emit_json({"ok": True, "format": args.export_format, "content": csv_text})
    else:
        sys.stdout.write(csv_text)
    return 0


def _cmd_rotate_passphrase(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    new_passphrase = _acquire_new_passphrase()
    kdf_params = KdfParams.fast_for_tests() if args.fast_kdf else KdfParams()
    with VaultStore.open_vault(vault_dir, passphrase) as store:
        store.rotate_passphrase(
            old_passphrase=passphrase,
            new_passphrase=new_passphrase,
            kdf_params=kdf_params,
        )
        gen = store.generation

    if args.json_output:
        _emit_json({"ok": True, "vault": str(vault_dir), "generation": gen})
    else:
        print(f"Rotated passphrase for vault at {vault_dir} (generation {gen})")
    return 0


def _cmd_serve(args: argparse.Namespace, vault_dir: Path, passphrase: str) -> int:
    if not (0 <= args.port <= 65535):
        raise CliUsageError("--port must be between 0 and 65535")
    run_server = _load_run_server()
    run_server(
        vault_dir,
        passphrase,
        host="127.0.0.1",
        port=args.port,
        open_browser=args.open_browser,
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """VaultDesk CLI entry point."""
    disable_core_dumps()
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        return 2

    as_json = bool(getattr(args, "json_output", False))
    try:
        vault_dir = _resolve_vault_dir(args.vault)
        requires_passphrase = bool(getattr(args, "requires_passphrase", True))
        passphrase = (
            _acquire_passphrase(
                passphrase_env=args.passphrase_env,
                passphrase_stdin=bool(args.passphrase_stdin),
            )
            if requires_passphrase
            else ""
        )
        handler: Callable[[argparse.Namespace, Path, str], int] = args.handler
        return handler(args, vault_dir, passphrase)
    except CliUsageError as exc:
        _emit_error(str(exc), as_json=as_json)
        return 2
    except DuplicateDocumentError as exc:
        _emit_error(f"Duplicate document: {exc}", as_json=as_json)
        return 1
    except (CliRuntimeError, VaultError, CryptoError, IngestError, ValueError, OSError) as exc:
        _emit_error(str(exc), as_json=as_json)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
