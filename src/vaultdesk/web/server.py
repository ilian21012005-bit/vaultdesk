"""Hardened local-only Starlette web server and REST API for VaultDesk."""

from __future__ import annotations

import contextlib
import functools
import html
import json
import os
import shutil
import socket
import tempfile
import threading
import webbrowser
from collections.abc import Callable, Collection
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

import anyio.to_thread
import uvicorn
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vaultdesk.domain import Money, parse_money
from vaultdesk.ingest import (
    FileTooLargeError,
    IngestError,
    IngestResult,
    SandboxError,
    ingest_bytes,
)
from vaultdesk.store import (
    DeadlineRecord,
    DocumentNotFoundError,
    DocumentRecord,
    DuplicateDocumentError,
    LedgerCategorySummary,
    LedgerRecord,
    VaultError,
    VaultIntegrityError,
    VaultStore,
    create_encrypted_backup,
)
from vaultdesk.web.security import (
    SECURITY_HEADERS,
    STATE_CHANGING_METHODS,
    WebAuthState,
    is_valid_host_header,
    is_valid_origin_header,
    safe_ascii_attachment_filename,
    validate_loopback_host,
)

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_REQUEST_BODY_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024
MAX_JSON_BODY_BYTES = 64 * 1024
_UPLOAD_CHUNK_BYTES = 256 * 1024
_BODY_CAP_METHODS = frozenset({"POST", "PUT", "PATCH"})
_SECURITY_HEADER_NAMES = frozenset(name for name, _ in SECURITY_HEADERS)
_STATIC_DIR = Path(__file__).resolve().parent / "static"
_INDEX_TEMPLATE_PATH = _STATIC_DIR / "index.html"

_P = ParamSpec("_P")
_R = TypeVar("_R")


class _BodyTooLargeError(Exception):
    """Raised when an incoming HTTP request body exceeds MAX_REQUEST_BODY_BYTES."""


def _serialize_document(doc: DocumentRecord) -> dict[str, Any]:
    formatted_amount: str | None = None
    if doc.amount_cents is not None and doc.currency is not None:
        formatted_amount = Money(cents=doc.amount_cents, currency=doc.currency).format_display()
    return {
        "id": doc.id,
        "sha256": doc.sha256,
        "filename": doc.filename,
        "mime_type": doc.mime_type,
        "size_bytes": doc.size_bytes,
        "tags": list(doc.tags),
        "amount_cents": doc.amount_cents,
        "currency": doc.currency,
        "amount_formatted": formatted_amount,
        "created_at": doc.created_at,
    }


def _serialize_deadline(rec: DeadlineRecord) -> dict[str, Any]:
    return {
        "id": rec.id,
        "doc_id": rec.doc_id,
        "due_date": rec.due_date,
        "label": rec.label,
        "kind": rec.kind,
        "status": rec.status,
        "source_excerpt": rec.source_excerpt,
        "created_at": rec.created_at,
        "urgency": rec.urgency,
    }


def _serialize_ledger(rec: LedgerRecord) -> dict[str, Any]:
    return {
        "id": rec.id,
        "doc_id": rec.doc_id,
        "entry_date": rec.entry_date,
        "payee": rec.payee,
        "amount_cents": rec.amount_cents,
        "currency": rec.currency,
        "amount_formatted": Money(cents=rec.amount_cents, currency=rec.currency).format_display(),
        "category": rec.category,
        "memo": rec.memo,
        "created_at": rec.created_at,
    }


def _format_totals(totals: dict[str, int]) -> dict[str, dict[str, Any]]:
    return {
        ccy: {
            "cents": cents,
            "formatted": Money(cents=cents, currency=ccy).format_display(),
        }
        for ccy, cents in totals.items()
    }


def _serialize_category_summary(item: LedgerCategorySummary) -> dict[str, Any]:
    return {
        "currency": item.currency,
        "category": item.category,
        "income_cents": item.income_cents,
        "income_formatted": Money(cents=item.income_cents, currency=item.currency).format_display(),
        "expenses_cents": item.expenses_cents,
        "expenses_formatted": Money(
            cents=item.expenses_cents, currency=item.currency
        ).format_display(),
        "net_cents": item.net_cents,
        "net_formatted": Money(cents=item.net_cents, currency=item.currency).format_display(),
        "entry_count": item.entry_count,
    }


def _build_currency_totals(
    categories: list[LedgerCategorySummary],
) -> dict[str, dict[str, Any]]:
    by_ccy: dict[str, list[int]] = {}
    for item in categories:
        bucket = by_ccy.setdefault(item.currency, [0, 0])
        bucket[0] += item.income_cents
        bucket[1] += item.expenses_cents
    return {
        ccy: {
            "income_cents": income,
            "income_formatted": Money(cents=income, currency=ccy).format_display(),
            "expenses_cents": expenses,
            "expenses_formatted": Money(cents=expenses, currency=ccy).format_display(),
            "net_cents": income - expenses,
            "net_formatted": Money(cents=income - expenses, currency=ccy).format_display(),
        }
        for ccy, (income, expenses) in sorted(by_ccy.items())
    }


def _render_locked_html() -> str:
    return """<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VaultDesk — Session verrouillée</title>
  <link rel="stylesheet" href="/static/styles.css">
</head>
<body class="locked-body">
  <main class="locked-card" role="main">
    <div class="brand-mark" aria-hidden="true">VD</div>
    <h1>VaultDesk — Accès verrouillé</h1>
    <p class="muted">
      Cette session locale nécessite le lien de lancement à usage unique affiché dans votre
      terminal.
    </p>
    <p class="muted small">
      Exécutez <code>vaultdesk serve</code> et ouvrez l'URL locale fournie.
    </p>
  </main>
</body>
</html>
"""


@functools.lru_cache(maxsize=1)
def _load_index_template() -> str:
    return _INDEX_TEMPLATE_PATH.read_text(encoding="utf-8")


def _render_index_html(csrf_token: str) -> str:
    escaped_csrf = html.escape(csrf_token, quote=True)
    return _load_index_template().replace("{{CSRF_TOKEN}}", escaped_csrf)


class HardenedLocalMiddleware:
    """ASGI middleware enforcing Host/Origin, strict body cap, and security headers."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: frozenset[str],
        allowed_origins: frozenset[str],
        max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES,
    ) -> None:
        self.app = app
        self.allowed_hosts = allowed_hosts
        self.allowed_origins = allowed_origins
        self.max_request_body_bytes = max_request_body_bytes

    def _wrap_body_cap_receive(self, receive: Receive) -> Receive:
        received_bytes = 0
        limit = self.max_request_body_bytes

        async def capped_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                if isinstance(body, (bytes, bytearray)):
                    received_bytes += len(body)
                    if received_bytes > limit:
                        raise _BodyTooLargeError
            return message

        return capped_receive

    def _validate_request_headers(
        self,
        method: str,
        headers_map: dict[str, str],
    ) -> JSONResponse | None:
        if not is_valid_host_header(headers_map.get("host"), self.allowed_hosts):
            return JSONResponse({"error": "Invalid Host header"}, status_code=403)
        if method in STATE_CHANGING_METHODS and not is_valid_origin_header(
            headers_map.get("origin"), self.allowed_origins
        ):
            return JSONResponse({"error": "Invalid Origin header"}, status_code=403)
        if method in STATE_CHANGING_METHODS:
            fetch_site = (headers_map.get("sec-fetch-site") or "").strip().lower()
            if fetch_site and fetch_site != "same-origin":
                return JSONResponse({"error": "Cross-site request rejected"}, status_code=403)
        if method in _BODY_CAP_METHODS:
            raw_cl = headers_map.get("content-length")
            if raw_cl is not None:
                try:
                    cl_val = int(raw_cl)
                except ValueError:
                    return JSONResponse({"error": "Invalid Content-Length header"}, status_code=400)
                if cl_val < 0:
                    return JSONResponse({"error": "Invalid Content-Length header"}, status_code=400)
                if cl_val > self.max_request_body_bytes:
                    return JSONResponse({"error": "Payload too large"}, status_code=413)
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_map: dict[str, str] = {}
        duplicate_critical_header: str | None = None
        for raw_k, raw_v in scope.get("headers", []):
            key = raw_k.decode("latin-1").lower()
            if key in {"host", "content-length"} and key in headers_map:
                duplicate_critical_header = key
            headers_map[key] = raw_v.decode("latin-1")
        response_started = False

        async def send_with_security_headers(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                existing = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.decode("latin-1").lower() not in _SECURITY_HEADER_NAMES
                ]
                for name, value in SECURITY_HEADERS:
                    existing.append((name.encode("latin-1"), value.encode("latin-1")))
                message = {**message, "headers": existing}
            await send(message)

        if duplicate_critical_header is not None:
            dup_resp = JSONResponse(
                {"error": f"Duplicate {duplicate_critical_header} header"}, status_code=400
            )
            await dup_resp(scope, receive, send_with_security_headers)
            return

        method = str(scope.get("method", "GET")).upper()
        if err_resp := self._validate_request_headers(method, headers_map):
            await err_resp(scope, receive, send_with_security_headers)
            return

        effective_receive = (
            self._wrap_body_cap_receive(receive) if method in _BODY_CAP_METHODS else receive
        )
        try:
            await self.app(scope, effective_receive, send_with_security_headers)
        except _BodyTooLargeError:
            if not response_started:
                resp = JSONResponse({"error": "Payload too large"}, status_code=413)
                await resp(scope, receive, send_with_security_headers)
        except Exception:
            if not response_started:
                resp = JSONResponse({"error": "Internal server error"}, status_code=500)
                await resp(scope, receive, send_with_security_headers)


class _VaultWebHandlers:
    """Route handlers for VaultDesk's local web UI and REST API."""

    def __init__(self, store: VaultStore, auth_state: WebAuthState) -> None:
        self.store = store
        self.auth_state = auth_state
        self.store_lock = threading.Lock()

    async def _run_store(
        self,
        fn: Callable[_P, _R],
        *args: _P.args,
        **kwargs: _P.kwargs,
    ) -> _R:
        def _locked() -> _R:
            with self.store_lock:
                return fn(*args, **kwargs)

        return await anyio.to_thread.run_sync(_locked)

    def _is_authenticated(self, request: Request) -> bool:
        return self.auth_state.verify_session_cookie(
            request.cookies.get(self.auth_state.cookie_name)
        )

    def _require_api_auth(
        self,
        request: Request,
        *,
        require_csrf: bool = False,
    ) -> JSONResponse | None:
        if not self._is_authenticated(request):
            return JSONResponse({"error": "Authentication required"}, status_code=401)
        if require_csrf and not self.auth_state.verify_csrf_token(
            request.headers.get("x-csrf-token")
        ):
            return JSONResponse({"error": "Invalid CSRF token"}, status_code=403)
        return None

    async def auth_launch(self, request: Request) -> Response:
        token = request.query_params.get("token")
        if not self.auth_state.consume_launch_token(token):
            return JSONResponse({"error": "Invalid or expired launch token"}, status_code=403)
        response = RedirectResponse(url="/", status_code=303)
        response.set_cookie(
            key=self.auth_state.cookie_name,
            value=self.auth_state.session_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    async def index_page(self, request: Request) -> Response:
        if not self._is_authenticated(request):
            return HTMLResponse(_render_locked_html(), status_code=401)
        return HTMLResponse(_render_index_html(self.auth_state.csrf_token), status_code=200)

    async def api_overview(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        stats = await self._run_store(self.store.overview_stats)
        raw_totals = stats["ledger_totals"]
        assert isinstance(raw_totals, dict)
        return JSONResponse(
            {
                "documents_count": stats["document_count"],
                "open_deadlines_count": stats["open_deadlines"],
                "overdue_count": stats["overdue_deadlines"],
                "due_soon_count": stats["due_soon_deadlines"],
                "ledger_totals": _format_totals(raw_totals),
                "generation": stats["generation"],
                "tags": stats["tags"],
            }
        )

    async def api_list_documents(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        q = request.query_params.get("q", "").strip()
        raw_tag = request.query_params.get("tag", "").strip()
        tag = raw_tag if raw_tag else None

        def _query() -> list[dict[str, Any]]:
            if q:
                hits = self.store.search_documents(q, tag=tag)
                return [
                    {
                        **_serialize_document(hit.document),
                        "score": hit.score,
                        "snippet": hit.snippet,
                    }
                    for hit in hits
                ]
            return [_serialize_document(doc) for doc in self.store.list_documents(tag=tag)]

        items = await self._run_store(_query)
        return JSONResponse({"query": q, "tag": tag, "documents": items})

    async def api_get_document(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        def _fetch() -> tuple[DocumentRecord | None, list[DeadlineRecord]]:
            doc = self.store.get_document(doc_id)
            if doc is None:
                return None, []
            return doc, self.store.list_deadlines(include_done=True)

        doc, all_deadlines = await self._run_store(_fetch)
        if doc is None:
            return JSONResponse({"error": "Document not found"}, status_code=404)
        linked = [_serialize_deadline(d) for d in all_deadlines if d.doc_id == doc.id]
        return JSONResponse(
            {
                **_serialize_document(doc),
                "extracted_text": doc.extracted_text,
                "deadlines": linked,
            }
        )

    async def api_download_document(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        def _fetch_bytes() -> tuple[DocumentRecord | None, bytes]:
            doc = self.store.get_document(doc_id)
            if doc is None:
                return None, b""
            return doc, self.store.read_document_bytes(doc_id)

        try:
            doc, raw_bytes = await self._run_store(_fetch_bytes)
        except VaultIntegrityError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        if doc is None:
            return JSONResponse({"error": "Document not found"}, status_code=404)
        safe_name = safe_ascii_attachment_filename(doc.filename)
        return Response(
            content=raw_bytes,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    async def _read_upload_bytes(self, uploaded: UploadFile) -> bytes | None:
        chunks: list[bytes] = []
        total_read = 0
        try:
            while True:
                chunk = await uploaded.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > MAX_UPLOAD_BYTES:
                    return None
                chunks.append(chunk)
        finally:
            await uploaded.close()
        return b"".join(chunks)

    def _persist_upload(
        self,
        raw_bytes: bytes,
        tags: list[str],
        ingested: IngestResult,
    ) -> tuple[DocumentRecord, int]:
        deadlines_payload = [
            (d.due_date.isoformat(), d.label, d.kind, d.source_excerpt) for d in ingested.deadlines
        ]
        doc = self.store.add_document(
            raw_bytes=raw_bytes,
            filename=ingested.safe_filename,
            mime_type=ingested.mime_type,
            extracted_text=ingested.extracted_text,
            tags=tags,
            amount_cents=(
                ingested.invoice_total.cents if ingested.invoice_total is not None else None
            ),
            currency=(
                ingested.invoice_total.currency if ingested.invoice_total is not None else None
            ),
            deadlines=deadlines_payload,
        )
        if not ingested.transactions:
            return doc, 0
        batch_entries: list[dict[str, object]] = [
            {
                "entry_date": tx.entry_date,
                "payee": tx.payee or ingested.safe_filename,
                "amount_cents": tx.amount_cents,
                "currency": tx.currency,
                "category": "import",
                "memo": tx.memo,
                "doc_id": doc.id,
                "external_ref": tx.external_ref,
            }
            for tx in ingested.transactions
        ]
        imported_txs, _ = self.store.add_ledger_entries_batch(batch_entries)
        return doc, imported_txs

    async def api_upload_document(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        try:
            form = await request.form()
        except _BodyTooLargeError:
            raise
        except Exception:
            return JSONResponse({"error": "Invalid multipart form data"}, status_code=400)

        try:
            uploaded = form.get("file")
            if not isinstance(uploaded, UploadFile):
                return JSONResponse({"error": "Missing file upload"}, status_code=400)
            raw_bytes = await self._read_upload_bytes(uploaded)
            if raw_bytes is None:
                return JSONResponse({"error": "File exceeds 25 MiB limit"}, status_code=413)
            filename = uploaded.filename or "unnamed.bin"
            raw_tags = form.get("tags")
            tags_str = raw_tags if isinstance(raw_tags, str) else ""
            tags = [t.strip() for t in tags_str.split(",") if t.strip()]
        finally:
            await form.close()

        try:
            ingested = await anyio.to_thread.run_sync(
                lambda: ingest_bytes(raw_bytes, filename, max_input_bytes=MAX_UPLOAD_BYTES)
            )
        except FileTooLargeError:
            return JSONResponse({"error": "File exceeds 25 MiB limit"}, status_code=413)
        except (IngestError, SandboxError, ValueError, TypeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        try:
            doc, imported_txs = await self._run_store(
                self._persist_upload, raw_bytes, tags, ingested
            )
        except DuplicateDocumentError:
            return JSONResponse({"error": "Document already exists in vault"}, status_code=409)
        except (ValueError, TypeError, VaultError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        return JSONResponse(
            {
                "document": _serialize_document(doc),
                "deadlines_extracted": len(ingested.deadlines),
                "transactions_imported": imported_txs,
                "warnings": list(ingested.warnings),
            },
            status_code=201,
        )

    async def api_delete_document(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        deleted = await self._run_store(self.store.delete_document, doc_id)
        if not deleted:
            return JSONResponse({"error": "Document not found"}, status_code=404)
        return JSONResponse({"deleted": True, "id": doc_id})

    async def _parse_json_object_body(
        self,
        request: Request,
        *,
        max_bytes: int = MAX_JSON_BODY_BYTES,
    ) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        raw_ct = request.headers.get("content-type", "")
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            return None, JSONResponse(
                {"error": "Content-Type must be application/json"},
                status_code=415,
            )

        raw_cl = request.headers.get("content-length")
        if raw_cl is not None:
            try:
                cl_val = int(raw_cl)
            except ValueError:
                return None, JSONResponse(
                    {"error": "Invalid Content-Length header"}, status_code=400
                )
            if cl_val < 0:
                return None, JSONResponse(
                    {"error": "Invalid Content-Length header"}, status_code=400
                )
            if cl_val > max_bytes:
                return None, JSONResponse(
                    {"error": f"JSON body exceeds {max_bytes} bytes"},
                    status_code=413,
                )

        chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                return None, JSONResponse(
                    {"error": f"JSON body exceeds {max_bytes} bytes"},
                    status_code=413,
                )
            chunks.append(chunk)

        try:
            payload = json.loads(b"".join(chunks).decode("utf-8"))
        except UnicodeDecodeError, json.JSONDecodeError, ValueError:
            return None, JSONResponse({"error": "Invalid JSON body"}, status_code=400)
        if not isinstance(payload, dict):
            return None, JSONResponse({"error": "JSON body must be an object"}, status_code=400)
        return payload, None

    async def api_update_document(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        payload, err_resp = await self._parse_json_object_body(request)
        if err_resp is not None or payload is None:
            return err_resp or JSONResponse({"error": "Invalid JSON body"}, status_code=400)

        unexpected = set(payload.keys()) - {"title", "tags"}
        if unexpected:
            return JSONResponse(
                {"error": f"Unexpected fields: {', '.join(sorted(unexpected))}"},
                status_code=422,
            )
        if "title" not in payload and "tags" not in payload:
            return JSONResponse(
                {"error": "At least one of title or tags must be provided"},
                status_code=422,
            )

        raw_title = payload.get("title")
        if "title" in payload and not isinstance(raw_title, str):
            return JSONResponse({"error": "title must be a string"}, status_code=422)

        raw_tags = payload.get("tags")
        if "tags" in payload and (
            not isinstance(raw_tags, list) or not all(isinstance(t, str) for t in raw_tags)
        ):
            return JSONResponse({"error": "tags must be a list of strings"}, status_code=422)

        try:
            updated = await self._run_store(
                self.store.update_document_metadata,
                doc_id,
                title=raw_title if "title" in payload else None,
                tags=raw_tags if "tags" in payload else None,
            )
        except DocumentNotFoundError:
            return JSONResponse({"error": "Document not found"}, status_code=404)
        except (ValueError, TypeError, VaultError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        return JSONResponse({"document": _serialize_document(updated)}, status_code=200)

    async def api_list_deadlines(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        include_done = request.query_params.get("include_done", "0").lower() in {
            "1",
            "true",
            "yes",
        }
        deadlines = await self._run_store(self.store.list_deadlines, include_done=include_done)
        return JSONResponse({"deadlines": [_serialize_deadline(d) for d in deadlines]})

    async def api_mark_deadline_done(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        try:
            deadline_id = int(request.path_params["deadline_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid deadline id"}, status_code=400)

        updated = await self._run_store(self.store.mark_deadline_done, deadline_id)
        if not updated:
            return JSONResponse({"error": "Deadline not found"}, status_code=404)
        return JSONResponse({"id": deadline_id, "status": "done"})

    async def api_list_ledger(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        raw_currency = request.query_params.get("currency", "").strip().upper()
        currency: str | None = None
        if raw_currency:
            try:
                currency = Money(cents=0, currency=raw_currency).currency
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=422)

        def _fetch() -> tuple[list[LedgerRecord], dict[str, int], list[LedgerCategorySummary]]:
            return (
                self.store.list_ledger(currency=currency),
                self.store.ledger_summary(),
                self.store.ledger_category_summary(currency=currency),
            )

        entries, totals, categories = await self._run_store(_fetch)
        filtered_totals = (
            {ccy: cents for ccy, cents in totals.items() if ccy == currency}
            if currency is not None
            else totals
        )
        return JSONResponse(
            {
                "entries": [_serialize_ledger(e) for e in entries],
                "totals": _format_totals(filtered_totals),
                "currency_totals": _build_currency_totals(categories),
                "categories": [_serialize_category_summary(c) for c in categories],
            }
        )

    async def api_ledger_summary(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        raw_currency = request.query_params.get("currency", "").strip().upper()
        currency: str | None = None
        if raw_currency:
            try:
                currency = Money(cents=0, currency=raw_currency).currency
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=422)

        def _fetch() -> tuple[dict[str, int], list[LedgerCategorySummary]]:
            return (
                self.store.ledger_summary(),
                self.store.ledger_category_summary(currency=currency),
            )

        totals, categories = await self._run_store(_fetch)
        filtered_totals = (
            {ccy: cents for ccy, cents in totals.items() if ccy == currency}
            if currency is not None
            else totals
        )
        return JSONResponse(
            {
                "totals": _format_totals(filtered_totals),
                "currency_totals": _build_currency_totals(categories),
                "categories": [_serialize_category_summary(c) for c in categories],
            }
        )

    def _parse_ledger_payload(
        self, payload: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        entry_date = payload.get("entry_date")
        payee = payload.get("payee")
        raw_amount = payload.get("amount")
        raw_currency = payload.get("currency")
        category = payload.get("category", "uncategorized")
        memo = payload.get("memo", "")
        external_ref = payload.get("external_ref", "")

        if not isinstance(entry_date, str) or not entry_date.strip():
            return None, JSONResponse(
                {"error": "entry_date must be an ISO date string"}, status_code=422
            )
        if not isinstance(payee, str) or not payee.strip():
            return None, JSONResponse(
                {"error": "payee must be a non-empty string"}, status_code=422
            )
        if not isinstance(raw_amount, str):
            return None, JSONResponse(
                {"error": "amount must be a decimal string (never float or number)"},
                status_code=422,
            )
        if raw_currency is not None and not isinstance(raw_currency, str):
            return None, JSONResponse(
                {"error": "currency must be a 3-letter string"}, status_code=422
            )
        if (
            not isinstance(category, str)
            or not isinstance(memo, str)
            or not isinstance(external_ref, str)
        ):
            return None, JSONResponse(
                {"error": "category, memo, and external_ref must be strings"},
                status_code=422,
            )

        norm_currency: str | None = None
        if isinstance(raw_currency, str) and raw_currency.strip():
            norm_currency = raw_currency.strip().upper()
        try:
            money = parse_money(raw_amount, currency=norm_currency)
        except (ValueError, TypeError) as exc:
            return None, JSONResponse({"error": str(exc)}, status_code=422)

        return {
            "entry_date": entry_date.strip(),
            "payee": payee.strip(),
            "amount_cents": money.cents,
            "currency": money.currency,
            "category": category.strip() or "uncategorized",
            "memo": memo.strip(),
            "external_ref": external_ref.strip(),
        }, None

    async def api_add_ledger(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        payload, err_resp = await self._parse_json_object_body(request)
        if err_resp is not None or payload is None:
            return err_resp or JSONResponse({"error": "Invalid JSON body"}, status_code=400)

        parsed, err_resp = self._parse_ledger_payload(payload)
        if err_resp is not None or parsed is None:
            return err_resp or JSONResponse({"error": "Invalid payload"}, status_code=422)

        try:
            entry, created = await self._run_store(
                self.store.add_ledger_entry,
                entry_date=parsed["entry_date"],
                payee=parsed["payee"],
                amount_cents=parsed["amount_cents"],
                currency=parsed["currency"],
                category=parsed["category"],
                memo=parsed["memo"],
                external_ref=parsed["external_ref"],
            )
        except (ValueError, TypeError, VaultError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        return JSONResponse(
            {"entry": _serialize_ledger(entry), "created": created},
            status_code=201 if created else 200,
        )

    async def api_export_ledger_csv(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        csv_content = await self._run_store(self.store.export_ledger_csv)
        return Response(
            content=csv_content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vaultdesk-ledger.csv"'},
        )

    async def api_export_deadlines_ics(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        ics_content = await self._run_store(self.store.export_deadlines_ics)
        safe_name = safe_ascii_attachment_filename("vaultdesk-deadlines.ics")
        return Response(
            content=ics_content,
            media_type="text/calendar; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    async def api_export_backup(self, request: Request) -> Response:
        if err := self._require_api_auth(request):
            return err
        tmp_dir = tempfile.mkdtemp(prefix="vaultdesk-web-backup-")
        if os.name == "posix":
            os.chmod(tmp_dir, 0o700)
        tmp_backup = Path(tmp_dir) / "vaultdesk-backup.tar.gz"
        try:
            await self._run_store(
                create_encrypted_backup,
                self.store.vault_dir,
                tmp_backup,
                acquire_lock=False,
            )
        except VaultError, OSError:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return JSONResponse({"error": "Failed to create encrypted backup"}, status_code=500)
        except BaseException:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

        def _cleanup_tmp_dir() -> None:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir, ignore_errors=True)

        date_stamp = datetime.now(UTC).strftime("%Y%m%d")
        filename = safe_ascii_attachment_filename(f"vaultdesk-backup-{date_stamp}.tar.gz")
        return FileResponse(
            path=tmp_backup,
            media_type="application/gzip",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
            background=BackgroundTask(_cleanup_tmp_dir),
        )

    async def api_session_lock(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        self.auth_state.lock_session()
        response = JSONResponse({"locked": True})
        response.delete_cookie(
            key=self.auth_state.cookie_name,
            path="/",
            httponly=True,
            samesite="strict",
        )
        return response

    async def api_verify(self, request: Request) -> Response:
        if err := self._require_api_auth(request, require_csrf=True):
            return err
        try:
            report = await self._run_store(self.store.verify)
        except VaultIntegrityError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=409)
        return JSONResponse(
            {
                "ok": report.ok,
                "generation": report.generation,
                "sqlite_quick_check": report.sqlite_quick_check,
                "documents_checked": report.documents_checked,
                "blobs_checked": report.blobs_checked,
                "audit_entries_checked": report.audit_entries_checked,
                "pinned_audit_seq": report.pinned_audit_seq,
                "uncommitted_tail_count": len(report.uncommitted_tail),
            }
        )

    def routes(self) -> list[Route | Mount]:
        return [
            Route("/", self.index_page, methods=["GET"]),
            Route("/auth/launch", self.auth_launch, methods=["GET"]),
            Route("/api/overview", self.api_overview, methods=["GET"]),
            Route("/api/documents", self.api_list_documents, methods=["GET"]),
            Route("/api/documents/upload", self.api_upload_document, methods=["POST"]),
            Route("/api/documents/{doc_id:int}", self.api_get_document, methods=["GET"]),
            Route("/api/documents/{doc_id:int}", self.api_update_document, methods=["PATCH"]),
            Route("/api/documents/{doc_id:int}", self.api_delete_document, methods=["DELETE"]),
            Route(
                "/api/documents/{doc_id:int}/download",
                self.api_download_document,
                methods=["GET"],
            ),
            Route("/api/deadlines", self.api_list_deadlines, methods=["GET"]),
            Route(
                "/api/deadlines/{deadline_id:int}/done",
                self.api_mark_deadline_done,
                methods=["POST"],
            ),
            Route("/api/ledger", self.api_list_ledger, methods=["GET"]),
            Route("/api/ledger", self.api_add_ledger, methods=["POST"]),
            Route("/api/ledger/summary", self.api_ledger_summary, methods=["GET"]),
            Route("/api/export/ledger.csv", self.api_export_ledger_csv, methods=["GET"]),
            Route("/api/export/deadlines.ics", self.api_export_deadlines_ics, methods=["GET"]),
            Route("/api/export/backup.tar.gz", self.api_export_backup, methods=["GET"]),
            Route("/api/session/lock", self.api_session_lock, methods=["POST"]),
            Route("/api/verify", self.api_verify, methods=["POST"]),
            Mount("/static", app=StaticFiles(directory=str(_STATIC_DIR)), name="static"),
        ]


def create_app(
    store: VaultStore,
    *,
    port: int,
    host: str = "127.0.0.1",
    allowed_hosts: Collection[str] | None = None,
) -> tuple[Starlette, WebAuthState]:
    """Create the hardened local-only Starlette application and per-launch auth state."""
    validate_loopback_host(host)
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"port must be an integer between 1 and 65535, got {port!r}")

    resolved_hosts = (
        frozenset(allowed_hosts) if allowed_hosts is not None else frozenset({f"127.0.0.1:{port}"})
    )
    resolved_origins = frozenset({f"http://{h}" for h in resolved_hosts})

    auth_state = WebAuthState()
    handlers = _VaultWebHandlers(store, auth_state)
    app = Starlette(debug=False, routes=handlers.routes())
    app.add_middleware(
        HardenedLocalMiddleware,
        allowed_hosts=resolved_hosts,
        allowed_origins=resolved_origins,
    )
    return app, auth_state


def run_server(
    vault_dir: Path,
    passphrase: str,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_browser: bool = False,
) -> None:
    """Open the vault, bind a strict loopback socket, print one-time launch URL, and serve."""
    validate_loopback_host(host)
    store = VaultStore.open_vault(vault_dir, passphrase, check_same_thread=False)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(64)
        actual_port = int(sock.getsockname()[1])

        app, auth_state = create_app(store, port=actual_port, host=host)
        launch_url = f"http://{host}:{actual_port}/auth/launch?token={auth_state.launch_token}"
        print(f"VaultDesk ready: {launch_url}", flush=True)

        if open_browser:
            webbrowser.open(launch_url)

        config = uvicorn.Config(
            app=app,
            host=host,
            port=actual_port,
            server_header=False,
            date_header=False,
            log_level="warning",
        )
        server = uvicorn.Server(config)
        server.run(sockets=[sock])
    finally:
        with contextlib.suppress(OSError):
            sock.close()
        store.close()
