"""Hardened local-only Starlette web server and REST API for VaultDesk."""

from __future__ import annotations

import contextlib
import html
import json
import socket
import sqlite3
import threading
import webbrowser
from collections.abc import Collection
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vaultdesk.domain import Money, parse_money
from vaultdesk.ingest import FileTooLargeError, IngestError, SandboxError, ingest_bytes
from vaultdesk.store import (
    DeadlineRecord,
    DocumentRecord,
    DuplicateDocumentError,
    LedgerRecord,
    VaultError,
    VaultIntegrityError,
    VaultStore,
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
_UPLOAD_CHUNK_BYTES = 256 * 1024
_STATIC_DIR = Path(__file__).resolve().parent / "static"


def _prepare_store_for_server(store: VaultStore) -> None:
    """Re-bind in-memory SQLite connection with check_same_thread=False under external lock."""
    if store.is_closed:
        return
    conn = getattr(store, "_conn", None)
    if not isinstance(conn, sqlite3.Connection):
        return
    assert not conn.in_transaction
    db_bytes = conn.serialize(name="main")
    new_conn = sqlite3.connect(":memory:", check_same_thread=False)
    new_conn.deserialize(db_bytes, name="main")
    new_conn.execute("PRAGMA temp_store = MEMORY;")
    new_conn.execute("PRAGMA foreign_keys = ON;")
    new_conn.row_factory = sqlite3.Row
    store._conn = new_conn
    conn.close()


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


def _render_index_html(csrf_token: str) -> str:
    escaped_csrf = html.escape(csrf_token, quote=True)
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="{escaped_csrf}">
  <title>VaultDesk — Coffre local chiffré</title>
  <link rel="stylesheet" href="/static/styles.css">
  <script src="/static/app.js" defer></script>
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">VD</span>
        <div class="brand-text">
          <span class="brand-name">VaultDesk</span>
          <span class="brand-sub">Coffre local chiffré</span>
        </div>
      </div>
      <div class="topbar-actions">
        <span id="vault-status-pill" class="status-pill status-neutral" aria-live="polite">
          Chargement…
        </span>
        <button id="btn-verify" type="button" class="btn btn-secondary">
          Vérifier l'intégrité
        </button>
        <a id="btn-export-csv" href="/api/export/ledger.csv" class="btn btn-primary">
          Exporter CSV
        </a>
      </div>
    </div>
  </header>

  <main class="container" role="main">
    <section class="kpi-grid" aria-label="Indicateurs du coffre">
      <article class="kpi-card">
        <span class="kpi-label">Documents</span>
        <strong id="kpi-documents" class="kpi-value">—</strong>
        <span id="kpi-generation" class="kpi-meta">Génération —</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Échéances actives</span>
        <strong id="kpi-deadlines" class="kpi-value">—</strong>
        <span id="kpi-overdue" class="kpi-meta">—</span>
      </article>
      <article class="kpi-card">
        <span class="kpi-label">Solde financier</span>
        <strong id="kpi-balance" class="kpi-value">—</strong>
        <span id="kpi-currencies" class="kpi-meta">Multi-devises exactes</span>
      </article>
    </section>

    <nav class="tabs" role="tablist" aria-label="Sections VaultDesk">
      <button
        id="tab-documents"
        type="button"
        role="tab"
        aria-selected="true"
        aria-controls="panel-documents"
        class="tab-btn is-active"
        data-tab="documents"
      >
        Documents
      </button>
      <button
        id="tab-deadlines"
        type="button"
        role="tab"
        aria-selected="false"
        aria-controls="panel-deadlines"
        class="tab-btn"
        data-tab="deadlines"
      >
        Échéances
      </button>
      <button
        id="tab-ledger"
        type="button"
        role="tab"
        aria-selected="false"
        aria-controls="panel-ledger"
        class="tab-btn"
        data-tab="ledger"
      >
        Finances
      </button>
    </nav>

    <section id="panel-documents" class="tab-panel" role="tabpanel" aria-labelledby="tab-documents">
      <div class="workspace-grid">
        <div class="workspace-main">
          <div class="toolbar">
            <div class="search-wrap">
              <label for="search-input" class="sr-only">Rechercher dans le coffre</label>
              <input
                id="search-input"
                type="search"
                class="input search-input"
                placeholder="Rechercher (FTS5)… appuyez sur /"
                autocomplete="off"
              >
              <button id="btn-clear-search" type="button" class="btn btn-ghost" hidden>
                Effacer
              </button>
            </div>
            <div id="tag-chips" class="chip-row" aria-label="Filtres par tag"></div>
          </div>

          <form id="upload-form" class="card upload-card">
            <div class="upload-header">
              <h2>Importer un document</h2>
              <span class="muted small">PDF, Markdown, TXT, CSV, OFX · max 25 Mio</span>
            </div>
            <div class="upload-controls">
              <label class="file-dropzone" for="upload-file">
                <input
                  id="upload-file"
                  name="file"
                  type="file"
                  accept=".pdf,.md,.markdown,.txt,.csv,.ofx,.qfx"
                  required
                >
                <span id="upload-file-label">Choisir un fichier ou glisser-déposer</span>
              </label>
              <input
                id="upload-tags"
                name="tags"
                type="text"
                class="input"
                placeholder="Tags (ex: facture, impots)"
                autocomplete="off"
              >
              <button id="btn-upload" type="submit" class="btn btn-primary">
                Chiffrer &amp; importer
              </button>
            </div>
          </form>

          <div id="documents-state" class="state-banner" hidden></div>
          <div id="documents-list" class="doc-list" aria-live="polite"></div>
        </div>

        <aside id="doc-preview-panel" class="card preview-panel" aria-label="Aperçu du document">
          <div class="preview-header">
            <h2 id="preview-title">Aperçu du document</h2>
            <button id="btn-close-preview" type="button" class="btn btn-ghost btn-sm" hidden>
              Fermer
            </button>
          </div>
          <div id="preview-empty" class="empty-state">
            Sélectionnez un document pour consulter son texte extrait en sécurité et ses échéances.
          </div>
          <div id="preview-content" hidden>
            <dl id="preview-meta" class="meta-grid"></dl>
            <div class="preview-actions">
              <a id="preview-download" href="#" class="btn btn-secondary btn-sm">Télécharger</a>
              <button id="preview-delete" type="button" class="btn btn-danger btn-sm">
                Supprimer
              </button>
            </div>
            <div class="preview-section">
              <h3>Échéances liées</h3>
              <ul id="preview-deadlines" class="compact-list"></ul>
            </div>
            <div class="preview-section">
              <h3>Texte extrait (brut sécurisé)</h3>
              <pre id="preview-text" class="extracted-text"></pre>
            </div>
          </div>
        </aside>
      </div>
    </section>

    <section
      id="panel-deadlines"
      class="tab-panel"
      role="tabpanel"
      aria-labelledby="tab-deadlines"
      hidden
    >
      <div class="panel-header">
        <h2>Échéances &amp; rappels</h2>
        <label class="toggle-label">
          <input id="toggle-done-deadlines" type="checkbox">
          <span>Afficher les échéances terminées</span>
        </label>
      </div>
      <div id="deadlines-state" class="state-banner" hidden></div>
      <div id="deadlines-list" class="card-list" aria-live="polite"></div>
    </section>

    <section
      id="panel-ledger"
      class="tab-panel"
      role="tabpanel"
      aria-labelledby="tab-ledger"
      hidden
    >
      <div class="panel-header">
        <h2>Journal financier</h2>
        <div id="ledger-totals-bar" class="chip-row"></div>
      </div>

      <form id="ledger-form" class="card ledger-form">
        <h3>Nouvelle écriture</h3>
        <div class="form-grid">
          <label class="field">
            <span>Date</span>
            <input id="ledger-date" name="entry_date" type="date" class="input" required>
          </label>
          <label class="field">
            <span>Tiers / Libellé</span>
            <input
              id="ledger-payee"
              name="payee"
              type="text"
              class="input"
              placeholder="EDF, Loyers…"
              required
            >
          </label>
          <label class="field">
            <span>Montant</span>
            <input
              id="ledger-amount"
              name="amount"
              type="text"
              class="input"
              placeholder="-84.50 ou 1200,00"
              required
            >
          </label>
          <label class="field">
            <span>Devise</span>
            <input
              id="ledger-currency"
              name="currency"
              type="text"
              class="input"
              value="EUR"
              maxlength="3"
              required
            >
          </label>
          <label class="field">
            <span>Catégorie</span>
            <input
              id="ledger-category"
              name="category"
              type="text"
              class="input"
              placeholder="facture, énergie…"
            >
          </label>
          <label class="field">
            <span>Mémo</span>
            <input
              id="ledger-memo"
              name="memo"
              type="text"
              class="input"
              placeholder="Référence ou note"
            >
          </label>
        </div>
        <div class="form-actions">
          <button id="btn-ledger-submit" type="submit" class="btn btn-primary">
            Enregistrer l'écriture
          </button>
        </div>
      </form>

      <div id="ledger-state" class="state-banner" hidden></div>
      <div class="table-wrap card">
        <table class="data-table">
          <thead>
            <tr>
              <th>Date</th>
              <th>Tiers</th>
              <th>Catégorie</th>
              <th>Mémo</th>
              <th class="num-col">Montant</th>
            </tr>
          </thead>
          <tbody id="ledger-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <div id="toast-region" class="toast-region" role="status" aria-live="polite"></div>
</body>
</html>
"""


class HardenedLocalMiddleware:
    """Pure ASGI middleware enforcing exact Host, exact Origin, and strict security headers."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: frozenset[str],
        allowed_origins: frozenset[str],
    ) -> None:
        self.app = app
        self.allowed_hosts = allowed_hosts
        self.allowed_origins = allowed_origins

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        headers_map: dict[str, str] = {}
        for k, v in raw_headers:
            headers_map[k.decode("latin-1").lower()] = v.decode("latin-1")

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.decode("latin-1").lower() not in {name for name, _ in SECURITY_HEADERS}
                ]
                for name, value in SECURITY_HEADERS:
                    existing.append((name.encode("latin-1"), value.encode("latin-1")))
                message = {**message, "headers": existing}
            await send(message)

        host_header = headers_map.get("host")
        if not is_valid_host_header(host_header, self.allowed_hosts):
            resp = JSONResponse({"error": "Invalid Host header"}, status_code=403)
            await resp(scope, receive, send_with_security_headers)
            return

        method = str(scope.get("method", "GET")).upper()
        if method in STATE_CHANGING_METHODS:
            origin_header = headers_map.get("origin")
            if not is_valid_origin_header(origin_header, self.allowed_origins):
                resp = JSONResponse({"error": "Invalid Origin header"}, status_code=403)
                await resp(scope, receive, send_with_security_headers)
                return

        await self.app(scope, receive, send_with_security_headers)


def create_app(
    store: VaultStore,
    *,
    port: int,
    host: str = "127.0.0.1",
    allowed_hosts: Collection[str] | None = None,
) -> tuple[Starlette, WebAuthState]:
    """Create the hardened local-only Starlette application and per-launch auth state."""
    validate_loopback_host(host)
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise ValueError(f"port must be an integer between 0 and 65535, got {port!r}")

    _prepare_store_for_server(store)

    resolved_hosts = (
        frozenset(allowed_hosts) if allowed_hosts is not None else frozenset({f"127.0.0.1:{port}"})
    )
    resolved_origins = frozenset({f"http://{h}" for h in resolved_hosts})

    auth_state = WebAuthState()
    store_lock = threading.Lock()

    def _is_authenticated(request: Request) -> bool:
        return auth_state.verify_session_cookie(request.cookies.get(auth_state.cookie_name))

    def _require_api_auth(request: Request, *, require_csrf: bool = False) -> JSONResponse | None:
        if not _is_authenticated(request):
            return JSONResponse({"error": "Authentication required"}, status_code=401)
        if require_csrf and not auth_state.verify_csrf_token(request.headers.get("x-csrf-token")):
            return JSONResponse({"error": "Invalid CSRF token"}, status_code=403)
        return None

    async def auth_launch(request: Request) -> Response:
        token = request.query_params.get("token")
        if not auth_state.consume_launch_token(token):
            return JSONResponse({"error": "Invalid or expired launch token"}, status_code=403)
        response = RedirectResponse(url="/", status_code=303)
        response.set_cookie(
            key=auth_state.cookie_name,
            value=auth_state.session_token,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    async def index_page(request: Request) -> Response:
        if not _is_authenticated(request):
            return HTMLResponse(_render_locked_html(), status_code=401)
        return HTMLResponse(_render_index_html(auth_state.csrf_token), status_code=200)

    async def api_overview(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        with store_lock:
            docs = store.list_documents(limit=100_000)
            deadlines = store.list_deadlines(include_done=False)
            totals = store.ledger_summary()
            generation = store.generation

        tag_set: set[str] = set()
        for doc in docs:
            tag_set.update(doc.tags)

        overdue_count = sum(1 for d in deadlines if d.urgency == "overdue")
        due_soon_count = sum(1 for d in deadlines if d.urgency == "due_soon")
        return JSONResponse(
            {
                "documents_count": len(docs),
                "open_deadlines_count": len(deadlines),
                "overdue_count": overdue_count,
                "due_soon_count": due_soon_count,
                "ledger_totals": _format_totals(totals),
                "generation": generation,
                "tags": sorted(tag_set),
            }
        )

    async def api_list_documents(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        q = request.query_params.get("q", "").strip()
        raw_tag = request.query_params.get("tag", "").strip()
        tag = raw_tag if raw_tag else None

        with store_lock:
            if q:
                hits = store.search_documents(q, tag=tag)
                items = [
                    {
                        **_serialize_document(hit.document),
                        "score": hit.score,
                        "snippet": hit.snippet,
                    }
                    for hit in hits
                ]
            else:
                docs = store.list_documents(tag=tag)
                items = [_serialize_document(doc) for doc in docs]

        return JSONResponse({"query": q, "tag": tag, "documents": items})

    async def api_get_document(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        with store_lock:
            doc = store.get_document(doc_id)
            if doc is None:
                return JSONResponse({"error": "Document not found"}, status_code=404)
            all_deadlines = store.list_deadlines(include_done=True)

        linked_deadlines = [_serialize_deadline(d) for d in all_deadlines if d.doc_id == doc.id]
        return JSONResponse(
            {
                **_serialize_document(doc),
                "extracted_text": doc.extracted_text,
                "deadlines": linked_deadlines,
            }
        )

    async def api_download_document(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        with store_lock:
            doc = store.get_document(doc_id)
            if doc is None:
                return JSONResponse({"error": "Document not found"}, status_code=404)
            raw_bytes = store.read_document_bytes(doc_id)

        safe_name = safe_ascii_attachment_filename(doc.filename)
        return Response(
            content=raw_bytes,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    async def api_upload_document(request: Request) -> Response:
        if err := _require_api_auth(request, require_csrf=True):
            return err

        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_UPLOAD_BYTES + 1024 * 1024:
                    return JSONResponse({"error": "File exceeds 25 MiB limit"}, status_code=413)
            except ValueError:
                return JSONResponse({"error": "Invalid Content-Length header"}, status_code=400)

        try:
            form = await request.form()
        except Exception:
            return JSONResponse({"error": "Invalid multipart form data"}, status_code=400)

        uploaded = form.get("file")
        if not isinstance(uploaded, UploadFile):
            return JSONResponse({"error": "Missing file upload"}, status_code=400)

        chunks: list[bytes] = []
        total_read = 0
        try:
            while True:
                chunk = await uploaded.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > MAX_UPLOAD_BYTES:
                    return JSONResponse({"error": "File exceeds 25 MiB limit"}, status_code=413)
                chunks.append(chunk)
        finally:
            await uploaded.close()

        raw_bytes = b"".join(chunks)
        filename = uploaded.filename or "unnamed.bin"
        raw_tags = form.get("tags")
        tags_str = raw_tags if isinstance(raw_tags, str) else ""
        tags = [t.strip() for t in tags_str.split(",") if t.strip()]

        try:
            ingested = ingest_bytes(raw_bytes, filename, max_input_bytes=MAX_UPLOAD_BYTES)
        except FileTooLargeError:
            return JSONResponse({"error": "File exceeds 25 MiB limit"}, status_code=413)
        except (IngestError, SandboxError, ValueError, TypeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        deadlines_payload = [
            (d.due_date.isoformat(), d.label, d.kind, d.source_excerpt) for d in ingested.deadlines
        ]

        try:
            with store_lock:
                doc = store.add_document(
                    raw_bytes=raw_bytes,
                    filename=ingested.safe_filename,
                    mime_type=ingested.mime_type,
                    extracted_text=ingested.extracted_text,
                    tags=tags,
                    amount_cents=(
                        ingested.invoice_total.cents if ingested.invoice_total is not None else None
                    ),
                    currency=(
                        ingested.invoice_total.currency
                        if ingested.invoice_total is not None
                        else None
                    ),
                    deadlines=deadlines_payload,
                )
                imported_txs = 0
                for tx in ingested.transactions:
                    _, created = store.add_ledger_entry(
                        entry_date=tx.entry_date,
                        payee=tx.payee or ingested.safe_filename,
                        amount_cents=tx.amount_cents,
                        currency=tx.currency,
                        category="import",
                        memo=tx.memo,
                        doc_id=doc.id,
                        external_ref=tx.external_ref,
                    )
                    if created:
                        imported_txs += 1
        except DuplicateDocumentError:
            return JSONResponse({"error": "Document already exists in vault"}, status_code=409)
        except VaultError as exc:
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

    async def api_delete_document(request: Request) -> Response:
        if err := _require_api_auth(request, require_csrf=True):
            return err
        try:
            doc_id = int(request.path_params["doc_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid document id"}, status_code=400)

        with store_lock:
            deleted = store.delete_document(doc_id)
        if not deleted:
            return JSONResponse({"error": "Document not found"}, status_code=404)
        return JSONResponse({"deleted": True, "id": doc_id})

    async def api_list_deadlines(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        include_done = request.query_params.get("include_done", "0").lower() in {
            "1",
            "true",
            "yes",
        }
        with store_lock:
            deadlines = store.list_deadlines(include_done=include_done)
        return JSONResponse({"deadlines": [_serialize_deadline(d) for d in deadlines]})

    async def api_mark_deadline_done(request: Request) -> Response:
        if err := _require_api_auth(request, require_csrf=True):
            return err
        try:
            deadline_id = int(request.path_params["deadline_id"])
        except ValueError:
            return JSONResponse({"error": "Invalid deadline id"}, status_code=400)

        with store_lock:
            updated = store.mark_deadline_done(deadline_id)
        if not updated:
            return JSONResponse({"error": "Deadline not found"}, status_code=404)
        return JSONResponse({"id": deadline_id, "status": "done"})

    async def api_list_ledger(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        raw_currency = request.query_params.get("currency", "").strip().upper()
        currency = raw_currency if raw_currency else None

        with store_lock:
            entries = store.list_ledger(currency=currency)
            totals = store.ledger_summary()
        return JSONResponse(
            {
                "entries": [_serialize_ledger(e) for e in entries],
                "totals": _format_totals(totals),
            }
        )

    async def api_add_ledger(request: Request) -> Response:
        if err := _require_api_auth(request, require_csrf=True):
            return err
        try:
            payload = await request.json()
        except json.JSONDecodeError, ValueError:
            return JSONResponse({"error": "Invalid JSON body"}, status_code=400)

        if not isinstance(payload, dict):
            return JSONResponse({"error": "JSON body must be an object"}, status_code=400)

        entry_date = payload.get("entry_date")
        payee = payload.get("payee")
        raw_amount = payload.get("amount")
        raw_currency = payload.get("currency")
        category = payload.get("category", "uncategorized")
        memo = payload.get("memo", "")
        external_ref = payload.get("external_ref", "")

        if not isinstance(entry_date, str) or not entry_date.strip():
            return JSONResponse({"error": "entry_date must be an ISO date string"}, status_code=422)
        if not isinstance(payee, str) or not payee.strip():
            return JSONResponse({"error": "payee must be a non-empty string"}, status_code=422)
        if not isinstance(raw_amount, str):
            return JSONResponse(
                {"error": "amount must be a decimal string (never float or number)"},
                status_code=422,
            )
        if raw_currency is not None and not isinstance(raw_currency, str):
            return JSONResponse({"error": "currency must be a 3-letter string"}, status_code=422)
        if (
            not isinstance(category, str)
            or not isinstance(memo, str)
            or not isinstance(external_ref, str)
        ):
            return JSONResponse(
                {"error": "category, memo, and external_ref must be strings"},
                status_code=422,
            )

        norm_currency: str | None = None
        if isinstance(raw_currency, str) and raw_currency.strip():
            norm_currency = raw_currency.strip().upper()

        try:
            money = parse_money(raw_amount, currency=norm_currency)
        except (ValueError, TypeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        try:
            with store_lock:
                entry, created = store.add_ledger_entry(
                    entry_date=entry_date.strip(),
                    payee=payee.strip(),
                    amount_cents=money.cents,
                    currency=money.currency,
                    category=category.strip() or "uncategorized",
                    memo=memo.strip(),
                    external_ref=external_ref.strip(),
                )
        except (ValueError, TypeError, VaultError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=422)

        return JSONResponse(
            {"entry": _serialize_ledger(entry), "created": created},
            status_code=201 if created else 200,
        )

    async def api_export_ledger_csv(request: Request) -> Response:
        if err := _require_api_auth(request):
            return err
        with store_lock:
            csv_content = store.export_ledger_csv()
        return Response(
            content=csv_content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vaultdesk-ledger.csv"'},
        )

    async def api_verify(request: Request) -> Response:
        if err := _require_api_auth(request, require_csrf=True):
            return err
        try:
            with store_lock:
                report = store.verify()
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

    async def internal_error_handler(_request: Request, _exc: Exception) -> Response:
        return JSONResponse({"error": "Internal server error"}, status_code=500)

    routes = [
        Route("/", index_page, methods=["GET"]),
        Route("/auth/launch", auth_launch, methods=["GET"]),
        Route("/api/overview", api_overview, methods=["GET"]),
        Route("/api/documents", api_list_documents, methods=["GET"]),
        Route("/api/documents/upload", api_upload_document, methods=["POST"]),
        Route("/api/documents/{doc_id:int}", api_get_document, methods=["GET"]),
        Route("/api/documents/{doc_id:int}", api_delete_document, methods=["DELETE"]),
        Route("/api/documents/{doc_id:int}/download", api_download_document, methods=["GET"]),
        Route("/api/deadlines", api_list_deadlines, methods=["GET"]),
        Route("/api/deadlines/{deadline_id:int}/done", api_mark_deadline_done, methods=["POST"]),
        Route("/api/ledger", api_list_ledger, methods=["GET"]),
        Route("/api/ledger", api_add_ledger, methods=["POST"]),
        Route("/api/export/ledger.csv", api_export_ledger_csv, methods=["GET"]),
        Route("/api/verify", api_verify, methods=["POST"]),
        Mount("/static", app=StaticFiles(directory=str(_STATIC_DIR)), name="static"),
    ]

    app = Starlette(
        debug=False,
        routes=routes,
        exception_handlers={Exception: internal_error_handler},
    )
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
    store = VaultStore.open_vault(vault_dir, passphrase)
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
