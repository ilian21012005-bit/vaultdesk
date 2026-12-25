"""Comprehensive security and API tests for VaultDesk's hardened local web server."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from vaultdesk.crypto import KdfParams
from vaultdesk.store import VaultStore, verify_encrypted_backup
from vaultdesk.web import (
    CSP_HEADER,
    MAX_UPLOAD_BYTES,
    WebAuthState,
    create_app,
    is_valid_host_header,
    is_valid_origin_header,
    safe_ascii_attachment_filename,
)
from vaultdesk.web.server import MAX_REQUEST_BODY_BYTES

TEST_PORT = 41234
TEST_BASE_URL = f"http://127.0.0.1:{TEST_PORT}"


@pytest.fixture
def web_ctx(tmp_path: Path):
    """Create an initialized fast test vault, Starlette app, auth state, and TestClient."""
    vault_dir = tmp_path / "vault"
    store = VaultStore.init_vault(
        vault_dir,
        "correct-horse-battery-staple",
        kdf_params=KdfParams.fast_for_tests(),
        check_same_thread=False,
    )
    app, auth_state = create_app(store, port=TEST_PORT, host="127.0.0.1")
    try:
        with TestClient(app, base_url=TEST_BASE_URL) as client:
            yield store, auth_state, client
    finally:
        store.close()


def _authenticate(client: TestClient, auth_state: WebAuthState) -> dict[str, str]:
    """Complete one-time launch auth and return valid mutating headers (Origin + CSRF)."""
    resp = client.get(
        f"/auth/launch?token={auth_state.launch_token}",
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/"
    set_cookie = resp.headers.get("set-cookie", "")
    assert f"{auth_state.cookie_name}=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "samesite=strict" in set_cookie.lower()
    return {
        "Origin": TEST_BASE_URL,
        "X-CSRF-Token": auth_state.csrf_token,
    }


def _assert_security_headers(headers: Mapping[str, str]) -> None:
    lower = {k.lower(): v for k, v in headers.items()}
    assert lower["content-security-policy"] == CSP_HEADER
    assert lower["x-content-type-options"] == "nosniff"
    assert lower["x-frame-options"] == "DENY"
    assert lower["referrer-policy"] == "no-referrer"
    assert lower["cache-control"] == "no-store"


def test_create_app_refuses_non_loopback_host(tmp_path: Path) -> None:
    store = VaultStore.init_vault(
        tmp_path / "v",
        "passphrase-123",
        kdf_params=KdfParams.fast_for_tests(),
        check_same_thread=False,
    )
    try:
        with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
            create_app(store, port=8080, host="0.0.0.0")  # noqa: S104
        with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
            create_app(store, port=8080, host="localhost")
        for bad_port in (0, -1, 65536, True):
            with pytest.raises(ValueError, match="port"):
                create_app(store, port=bad_port, host="127.0.0.1")
        # Boundary valid ports succeed
        app_min, _ = create_app(store, port=1, host="127.0.0.1")
        app_max, _ = create_app(store, port=65535, host="127.0.0.1")
        assert app_min is not None
        assert app_max is not None
    finally:
        store.close()


def test_launch_token_one_time_and_unauthenticated_rejection(web_ctx) -> None:
    _, auth_state, client = web_ctx

    # Unauthenticated API & root rejected
    r_api = client.get("/api/overview")
    assert r_api.status_code == 401
    _assert_security_headers(r_api.headers)

    r_root = client.get("/")
    assert r_root.status_code == 401
    assert "verrouillé" in r_root.text
    _assert_security_headers(r_root.headers)

    # Wrong launch token rejected
    r_bad = client.get("/auth/launch?token=wrong-token", follow_redirects=False)
    assert r_bad.status_code == 403
    assert auth_state.launch_used is False

    # Valid launch token succeeds once
    _authenticate(client, auth_state)
    assert auth_state.launch_used is True

    # Replay of same launch token MUST fail with 403
    r_replay = client.get(
        f"/auth/launch?token={auth_state.launch_token}",
        follow_redirects=False,
    )
    assert r_replay.status_code == 403

    # Authenticated index and overview succeed with strict security headers
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert f'<meta name="csrf-token" content="{auth_state.csrf_token}">' in r_index.text
    assert "<script>" not in r_index.text
    _assert_security_headers(r_index.headers)

    r_overview = client.get("/api/overview")
    assert r_overview.status_code == 200
    assert r_overview.json()["documents_count"] == 0
    _assert_security_headers(r_overview.headers)

    # Static assets also carry security headers
    r_css = client.get("/static/styles.css")
    assert r_css.status_code == 200
    _assert_security_headers(r_css.headers)


def test_host_origin_and_csrf_hardening(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    # DNS rebinding / bad Host header blocked with 403
    for bad_host in ("evil.com", "127.0.0.1:9999", f"localhost:{TEST_PORT}"):
        r_host = client.get("/api/overview", headers={"Host": bad_host})
        assert r_host.status_code == 403
        assert r_host.json()["error"] == "Invalid Host header"
        _assert_security_headers(r_host.headers)

    # Missing Origin on POST blocked with 403
    r_no_origin = client.post(
        "/api/verify",
        headers={"X-CSRF-Token": auth_state.csrf_token},
    )
    assert r_no_origin.status_code == 403
    assert r_no_origin.json()["error"] == "Invalid Origin header"

    # Cross-port localhost Origin blocked with 403
    for bad_origin in (
        "http://127.0.0.1:9999",
        "http://evil.com",
        f"https://127.0.0.1:{TEST_PORT}",
    ):
        r_bad_origin = client.post(
            "/api/verify",
            headers={"Origin": bad_origin, "X-CSRF-Token": auth_state.csrf_token},
        )
        assert r_bad_origin.status_code == 403
        assert r_bad_origin.json()["error"] == "Invalid Origin header"

    # Missing or wrong CSRF token blocked with 403
    r_no_csrf = client.post("/api/verify", headers={"Origin": TEST_BASE_URL})
    assert r_no_csrf.status_code == 403
    assert r_no_csrf.json()["error"] == "Invalid CSRF token"

    r_bad_csrf = client.post(
        "/api/verify",
        headers={"Origin": TEST_BASE_URL, "X-CSRF-Token": "forged-token"},
    )
    assert r_bad_csrf.status_code == 403
    assert r_bad_csrf.json()["error"] == "Invalid CSRF token"

    # Valid Origin + CSRF succeeds
    r_ok = client.post("/api/verify", headers=headers)
    assert r_ok.status_code == 200
    assert r_ok.json()["ok"] is True


def test_document_upload_search_preview_download_deadline_delete(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    md_content = (
        b"# Facture EDF 2026\n"
        b"Total TTC: 142,50 EUR\n"
        b"A payer avant le 2026-12-15\n"
        b"Payload: <script>alert(1)</script>\n"
    )
    r_up = client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("facture édf 2026.md", md_content, "text/markdown")},
        data={"tags": "energie, facture"},
    )
    assert r_up.status_code == 201
    body = r_up.json()
    doc_id = body["document"]["id"]
    assert body["document"]["amount_cents"] == 14250
    assert body["document"]["currency"] == "EUR"
    assert body["deadlines_extracted"] == 1
    assert set(body["document"]["tags"]) == {"energie", "facture"}

    # Duplicate SHA-256 -> 409
    r_dup = client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("facture-dup.md", md_content, "text/markdown")},
    )
    assert r_dup.status_code == 409

    # Unsupported file format -> 422
    r_bad_fmt = client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("archive.zip", b"PK\x03\x04fake", "application/zip")},
    )
    assert r_bad_fmt.status_code == 422

    # FTS5 search (normal + hostile operators)
    r_search = client.get("/api/documents", params={"q": "Facture EDF", "tag": "energie"})
    assert r_search.status_code == 200
    assert len(r_search.json()["documents"]) == 1
    assert r_search.json()["documents"][0]["id"] == doc_id

    r_hostile = client.get("/api/documents", params={"q": 'NEAR/5 "EDF" OR NOT * ()'})
    assert r_hostile.status_code == 200

    # Preview returns extracted text + linked deadlines
    r_detail = client.get(f"/api/documents/{doc_id}")
    assert r_detail.status_code == 200
    detail = r_detail.json()
    assert "<script>alert(1)</script>" in detail["extracted_text"]
    assert len(detail["deadlines"]) == 1
    deadline_id = detail["deadlines"][0]["id"]

    # Download returns raw bytes with octet-stream and safe ASCII attachment header
    r_dl = client.get(f"/api/documents/{doc_id}/download")
    assert r_dl.status_code == 200
    assert r_dl.content == md_content
    assert r_dl.headers["content-type"] == "application/octet-stream"
    disp = r_dl.headers["content-disposition"]
    assert disp.startswith('attachment; filename="')
    assert disp.isascii()

    # Mark deadline done
    r_dl_list = client.get("/api/deadlines")
    assert r_dl_list.status_code == 200
    assert len(r_dl_list.json()["deadlines"]) == 1

    r_done = client.post(f"/api/deadlines/{deadline_id}/done", headers=headers)
    assert r_done.status_code == 200
    assert r_done.json()["status"] == "done"

    assert len(client.get("/api/deadlines").json()["deadlines"]) == 0
    assert len(client.get("/api/deadlines?include_done=1").json()["deadlines"]) == 1

    # Missing deadline -> 404
    assert client.post("/api/deadlines/999999/done", headers=headers).status_code == 404

    # Delete document (missing Origin blocked, valid succeeds, second call 404)
    r_del_no_origin = client.delete(
        f"/api/documents/{doc_id}",
        headers={"X-CSRF-Token": auth_state.csrf_token},
    )
    assert r_del_no_origin.status_code == 403

    r_del = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert r_del.status_code == 200
    assert r_del.json()["deleted"] is True

    r_del_again = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert r_del_again.status_code == 404


def test_csv_upload_ledger_validation_and_formula_neutralized_export(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    csv_statement = (
        b"Date;Libelle;Montant;Devise\n"
        b"2026-10-01;Loyer Appartement;-950,00;EUR\n"
        b"2026-10-05;=CMD|' /C calc'!A0;-12,50;EUR\n"
    )
    r_csv_up = client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("releve-oct.csv", csv_statement, "text/csv")},
        data={"tags": "banque"},
    )
    assert r_csv_up.status_code == 201
    assert r_csv_up.json()["transactions_imported"] == 2

    # Manual ledger add: reject float amount strictly with 422
    r_float = client.post(
        "/api/ledger",
        headers=headers,
        json={
            "entry_date": "2026-10-10",
            "payee": "Float Attack",
            "amount": 19.99,
            "currency": "EUR",
        },
    )
    assert r_float.status_code == 422

    # Invalid amount string -> 422
    r_bad_amt = client.post(
        "/api/ledger",
        headers=headers,
        json={
            "entry_date": "2026-10-10",
            "payee": "Bad Amount",
            "amount": "not-a-number",
            "currency": "EUR",
        },
    )
    assert r_bad_amt.status_code == 422

    # Valid string amount -> 201, duplicate -> 200 (idempotent)
    payload = {
        "entry_date": "2026-10-12",
        "payee": "+SUM(A1:A2)",
        "amount": "250.00",
        "currency": "EUR",
        "category": "remboursement",
        "memo": "@evil_formula",
    }
    r_add1 = client.post("/api/ledger", headers=headers, json=payload)
    assert r_add1.status_code == 201
    assert r_add1.json()["created"] is True
    assert r_add1.json()["entry"]["amount_cents"] == 25000

    r_add2 = client.post("/api/ledger", headers=headers, json=payload)
    assert r_add2.status_code == 200
    assert r_add2.json()["created"] is False

    # Ledger listing & totals
    r_ledger = client.get("/api/ledger")
    assert r_ledger.status_code == 200
    assert r_ledger.json()["totals"]["EUR"]["cents"] == -95000 - 1250 + 25000

    # Export CSV neutralizes spreadsheet formulas
    r_export = client.get("/api/export/ledger.csv")
    assert r_export.status_code == 200
    assert r_export.headers["content-type"].startswith("text/csv")
    assert 'attachment; filename="vaultdesk-ledger.csv"' in r_export.headers["content-disposition"]
    csv_text = r_export.text
    assert "'=CMD|' /C calc'!A0" in csv_text
    assert "'+SUM(A1:A2)" in csv_text
    assert "'@evil_formula" in csv_text


def test_upload_rejects_oversized_content_length(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)
    r_big = client.post(
        "/api/documents/upload",
        headers={**headers, "Content-Length": str(MAX_UPLOAD_BYTES + 2 * 1024 * 1024)},
        content=b"small",
    )
    assert r_big.status_code == 413
    assert r_big.json() == {"error": "Payload too large"}
    _assert_security_headers(r_big.headers)


def test_middleware_rejects_chunked_oversized_body_without_content_length(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    def _oversized_chunks():
        chunk = b"x" * (1024 * 1024)
        total = 0
        while total <= MAX_REQUEST_BODY_BYTES:
            total += len(chunk)
            yield chunk

    r_chunked = client.post(
        "/api/documents/upload",
        headers={**headers, "Content-Type": "multipart/form-data; boundary=abc"},
        content=_oversized_chunks(),
    )
    assert r_chunked.status_code == 413
    assert r_chunked.json() == {"error": "Payload too large"}
    _assert_security_headers(r_chunked.headers)


def test_unhandled_route_exception_returns_500_with_security_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = VaultStore.init_vault(
        tmp_path / "vault_500",
        "passphrase-500",
        kdf_params=KdfParams.fast_for_tests(),
        check_same_thread=False,
    )
    app, auth_state = create_app(store, port=TEST_PORT, host="127.0.0.1")

    def _boom(*_args, **_kwargs):
        raise RuntimeError("secret-internal-stacktrace-marker")

    monkeypatch.setattr(store, "overview_stats", _boom)
    try:
        with TestClient(app, base_url=TEST_BASE_URL, raise_server_exceptions=False) as client:
            _authenticate(client, auth_state)
            resp = client.get("/api/overview")
            assert resp.status_code == 500
            assert resp.json() == {"error": "Internal server error"}
            assert "secret-internal-stacktrace-marker" not in resp.text
            assert "Traceback" not in resp.text
            _assert_security_headers(resp.headers)
    finally:
        store.close()


def test_overview_counts_overdue_and_future_deadlines_precisely(web_ctx) -> None:
    store, auth_state, client = web_ctx
    _authenticate(client, auth_state)

    store.add_document(
        raw_bytes=b"overdue invoice",
        filename="overdue.txt",
        mime_type="text/plain",
        extracted_text="overdue invoice",
        tags=["impots"],
        deadlines=[
            ("2020-01-15", "Facture en retard", "payment", "2020-01-15"),
            ("2099-12-31", "Echeance future", "renewal", "2099-12-31"),
        ],
    )

    resp = client.get("/api/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert data["documents_count"] == 1
    assert data["open_deadlines_count"] == 2
    assert data["overdue_count"] == 1
    assert data["due_soon_count"] == 0
    assert data["tags"] == ["impots"]
    _assert_security_headers(resp.headers)


def test_security_helpers_direct_unit_boundaries() -> None:
    allowed_hosts = frozenset({f"127.0.0.1:{TEST_PORT}"})
    assert is_valid_host_header(None, allowed_hosts) is False
    assert is_valid_host_header("", allowed_hosts) is False
    assert is_valid_host_header("evil.com", allowed_hosts) is False
    assert is_valid_host_header("127.0.0.1:9999", allowed_hosts) is False
    assert is_valid_host_header(f" 127.0.0.1:{TEST_PORT} ", allowed_hosts) is True

    allowed_origins = frozenset({TEST_BASE_URL})
    assert is_valid_origin_header(None, allowed_origins) is False
    assert is_valid_origin_header("", allowed_origins) is False
    assert is_valid_origin_header("http://evil.com", allowed_origins) is False
    assert is_valid_origin_header(TEST_BASE_URL, allowed_origins) is True

    auth = WebAuthState()
    assert auth.consume_launch_token(None) is False
    assert auth.consume_launch_token("") is False
    assert auth.consume_launch_token("wrong") is False
    assert auth.consume_launch_token(auth.launch_token) is True
    assert auth.consume_launch_token(auth.launch_token) is False

    assert auth.verify_session_cookie(None) is False
    assert auth.verify_session_cookie("") is False
    assert auth.verify_session_cookie("wrong") is False
    assert auth.verify_session_cookie(auth.session_token) is True

    assert auth.verify_csrf_token(None) is False
    assert auth.verify_csrf_token("") is False
    assert auth.verify_csrf_token("wrong") is False
    assert auth.verify_csrf_token(auth.csrf_token) is True


def test_static_app_js_has_zero_innerhtml() -> None:
    app_js = Path("src/vaultdesk/web/static/app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in app_js
    assert "outerHTML" not in app_js
    assert "insertAdjacentHTML" not in app_js
    assert "document.write" not in app_js
    assert "window.confirm" not in app_js
    assert ".style." not in app_js

    index_html = Path("src/vaultdesk/web/static/index.html").read_text(encoding="utf-8")
    assert "style=" not in index_html.lower()
    assert "onclick=" not in index_html.lower()
    assert "onload=" not in index_html.lower()
    assert "onerror=" not in index_html.lower()
    assert "https://" not in index_html.lower()
    assert "http://" not in index_html.lower()


def test_safe_ascii_attachment_filename() -> None:
    assert safe_ascii_attachment_filename("../../etc/passwd") == "passwd"
    assert safe_ascii_attachment_filename('facture "é"\r\n.pdf').isascii()
    assert '"' not in safe_ascii_attachment_filename('a"b.pdf')
    assert safe_ascii_attachment_filename("...") == "document.bin"
    assert safe_ascii_attachment_filename("a..b.pdf") == "a_b.pdf"

    # Exact max_len boundary and over-length truncation preserving extension
    exact = "a" * 16 + ".pdf"
    assert len(exact) == 20
    assert safe_ascii_attachment_filename(exact, max_len=20) == exact
    over = "a" * 17 + ".pdf"
    truncated = safe_ascii_attachment_filename(over, max_len=20)
    assert len(truncated) == 20
    assert truncated.endswith(".pdf")
    assert safe_ascii_attachment_filename("a" * 25, max_len=10) == "a" * 10
    assert safe_ascii_attachment_filename("a." + "x" * 20, max_len=10) == ("a." + "x" * 20)[:10]
    assert len("ab.123456789") > 10
    assert safe_ascii_attachment_filename("ab.123456789", max_len=10) == "ab.1234567"


def test_export_deadlines_ics_auth_filtering_and_rfc5545_compliance(web_ctx) -> None:
    store, auth_state, client = web_ctx

    # Unauthenticated request rejected
    assert client.get("/api/export/deadlines.ics").status_code == 401

    headers = _authenticate(client, auth_state)

    store.add_document(
        raw_bytes=b"invoice-with-deadlines",
        filename="contrat.txt",
        mime_type="text/plain",
        extracted_text="contrat",
        tags=["energie"],
        deadlines=[
            (
                "2026-12-20",
                "Facture; EDF, 2026\\lot\nSuite\r\nInjection:FAKE",
                "payment",
                "A payer avant le 2026-12-20; ref, 123",
            ),
            ("2026-11-01", "Echeance terminee", "renewal", "2026-11-01"),
        ],
    )
    deadlines = store.list_deadlines(include_done=True)
    done_item = next(d for d in deadlines if d.label == "Echeance terminee")
    assert store.mark_deadline_done(done_item.id) is True

    resp = client.get("/api/export/deadlines.ics")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "text/calendar; charset=utf-8"
    assert resp.headers["content-disposition"] == 'attachment; filename="vaultdesk-deadlines.ics"'
    _assert_security_headers(resp.headers)

    ics_text = resp.text
    assert "\n" not in ics_text.replace("\r\n", "")
    assert ics_text.startswith("BEGIN:VCALENDAR\r\n")
    assert ics_text.endswith("END:VCALENDAR\r\n")
    assert ics_text.count("BEGIN:VEVENT\r\n") == 1
    assert "Echeance terminee" not in ics_text
    assert "DTSTART;VALUE=DATE:20261220\r\n" in ics_text
    assert "DTEND;VALUE=DATE:20261221\r\n" in ics_text

    # Unfold lines per RFC 5545 to verify escaped text without raw CRLF injection
    unfolded = ics_text.replace("\r\n ", "")
    assert r"SUMMARY:Facture\; EDF\, 2026\\lot\nSuite\nInjection:FAKE" in unfolded
    assert "\r\nInjection:FAKE" not in ics_text
    for line in ics_text.split("\r\n"):
        assert len(line.encode("utf-8")) <= 75

    # Mark remaining deadline done -> valid empty calendar
    active_item = next(d for d in deadlines if d.id != done_item.id)
    assert client.post(f"/api/deadlines/{active_item.id}/done", headers=headers).status_code == 200
    resp_empty = client.get("/api/export/deadlines.ics")
    assert resp_empty.status_code == 200
    assert resp_empty.text.count("BEGIN:VEVENT") == 0
    assert "BEGIN:VCALENDAR\r\n" in resp_empty.text
    assert "END:VCALENDAR\r\n" in resp_empty.text


def test_ledger_summary_exact_cent_category_breakdown(web_ctx) -> None:
    store, auth_state, client = web_ctx

    assert client.get("/api/ledger/summary").status_code == 401
    _authenticate(client, auth_state)

    store.add_ledger_entry("2026-10-01", "EDF", -8450, "EUR", category="energie")
    store.add_ledger_entry("2026-10-05", "Engie", -1550, "EUR", category="energie")
    store.add_ledger_entry("2026-10-10", "EDF Remb", 2000, "EUR", category="energie")
    store.add_ledger_entry("2026-10-12", "Client ACME", 250000, "EUR", category="revenus")
    store.add_ledger_entry("2026-10-15", "Cloud Host", -4999, "USD", category="infra")

    r_summary = client.get("/api/ledger/summary")
    assert r_summary.status_code == 200
    _assert_security_headers(r_summary.headers)
    data = r_summary.json()

    assert data["totals"]["EUR"]["cents"] == 242000
    assert data["totals"]["USD"]["cents"] == -4999
    assert data["currency_totals"]["EUR"] == {
        "income_cents": 252000,
        "income_formatted": "2520.00 EUR",
        "expenses_cents": 10000,
        "expenses_formatted": "100.00 EUR",
        "net_cents": 242000,
        "net_formatted": "2420.00 EUR",
    }

    by_key = {(c["currency"], c["category"]): c for c in data["categories"]}
    assert by_key[("EUR", "energie")] == {
        "currency": "EUR",
        "category": "energie",
        "income_cents": 2000,
        "income_formatted": "20.00 EUR",
        "expenses_cents": 10000,
        "expenses_formatted": "100.00 EUR",
        "net_cents": -8000,
        "net_formatted": "-80.00 EUR",
        "entry_count": 3,
    }
    assert by_key[("EUR", "revenus")]["income_cents"] == 250000
    assert by_key[("EUR", "revenus")]["expenses_cents"] == 0
    assert by_key[("USD", "infra")]["expenses_cents"] == 4999

    # Filtered by currency
    r_usd = client.get("/api/ledger/summary", params={"currency": "usd"})
    assert r_usd.status_code == 200
    assert [c["currency"] for c in r_usd.json()["categories"]] == ["USD"]
    assert list(r_usd.json()["totals"].keys()) == ["USD"]

    # Enriched /api/ledger also carries categories & currency_totals
    r_ledger = client.get("/api/ledger")
    assert r_ledger.status_code == 200
    assert len(r_ledger.json()["categories"]) == 3
    assert "EUR" in r_ledger.json()["currency_totals"]


def test_session_lock_invalidates_cookie_and_csrf_token(web_ctx) -> None:
    _, auth_state, client = web_ctx

    # Unauthenticated lock rejected
    assert client.post("/api/session/lock", headers={"Origin": TEST_BASE_URL}).status_code == 401

    headers = _authenticate(client, auth_state)
    old_session_token = auth_state.session_token
    old_csrf_token = auth_state.csrf_token

    # Missing CSRF rejected
    r_no_csrf = client.post("/api/session/lock", headers={"Origin": TEST_BASE_URL})
    assert r_no_csrf.status_code == 403

    # Valid lock succeeds
    r_lock = client.post("/api/session/lock", headers=headers)
    assert r_lock.status_code == 200
    assert r_lock.json() == {"locked": True}
    _assert_security_headers(r_lock.headers)

    assert auth_state.locked is True
    assert auth_state.verify_session_cookie(old_session_token) is False
    assert auth_state.verify_csrf_token(old_csrf_token) is False

    # Subsequent API and root requests fail with 401 (even if manually replaying old cookie/CSRF)
    client.cookies.set(auth_state.cookie_name, old_session_token)
    assert client.get("/api/overview").status_code == 401
    r_root = client.get("/")
    assert r_root.status_code == 401
    assert "verrouillé" in r_root.text
    assert client.post("/api/verify", headers=headers).status_code == 401


def test_ledger_currency_filter_and_validation(web_ctx) -> None:
    store, auth_state, client = web_ctx
    _authenticate(client, auth_state)

    store.add_ledger_entry("2026-10-01", "Prestation", 5000, "EUR", category="client")
    store.add_ledger_entry("2026-10-02", "Cloud", -2500, "USD", category="infra")

    r_eur = client.get("/api/ledger", params={"currency": "eur"})
    assert r_eur.status_code == 200
    assert list(r_eur.json()["currency_totals"].keys()) == ["EUR"]

    r_bad_ledger = client.get("/api/ledger", params={"currency": "INVALID"})
    assert r_bad_ledger.status_code == 422

    r_bad_summary = client.get("/api/ledger/summary", params={"currency": "EU1"})
    assert r_bad_summary.status_code == 422


def test_patch_document_metadata_csrf_validation_and_fts5_update(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    r_up = client.post(
        "/api/documents/upload",
        headers=headers,
        files={
            "file": ("brouillon_note.md", b"# Note EDF\nEcheance 2026-12-20\n", "text/markdown")
        },
        data={"tags": "draft, energie"},
    )
    assert r_up.status_code == 201
    doc_id = r_up.json()["document"]["id"]

    # Unauthenticated & CSRF checks
    assert (
        client.patch(
            f"/api/documents/{doc_id}",
            headers={"Origin": TEST_BASE_URL},
            json={"title": "Renamed.md"},
        ).status_code
        == 403
    )

    # Missing document -> 404
    r_missing = client.patch(
        "/api/documents/99999",
        headers=headers,
        json={"title": "Renamed.md"},
    )
    assert r_missing.status_code == 404

    # Invalid payloads -> 422
    for bad_payload in (
        {},
        {"title": ""},
        {"title": "   "},
        {"title": "x" * 201},
        {"title": "../evil.md"},
        {"tags": ["a" * 41]},
        {"tags": [f"t{i}" for i in range(21)]},
        {"unknown": "field"},
    ):
        r_bad = client.patch(f"/api/documents/{doc_id}", headers=headers, json=bad_payload)
        assert r_bad.status_code == 422, (
            f"Expected 422 for {bad_payload!r}, got {r_bad.status_code}"
        )

    # Valid PATCH updates title, deduplicates tags, and refreshes FTS5 index
    r_ok = client.patch(
        f"/api/documents/{doc_id}",
        headers=headers,
        json={"title": "Facture Finale EDF.md", "tags": ["energie", "paye", "energie"]},
    )
    assert r_ok.status_code == 200
    _assert_security_headers(r_ok.headers)
    updated = r_ok.json()["document"]
    assert updated["filename"] == "Facture Finale EDF.md"
    assert updated["tags"] == ["energie", "paye"]

    assert client.get("/api/documents", params={"q": "brouillon_note"}).json()["documents"] == []
    assert client.get("/api/documents", params={"q": "draft"}).json()["documents"] == []
    hits = client.get("/api/documents", params={"q": "Finale"}).json()["documents"]
    assert len(hits) == 1
    assert hits[0]["id"] == doc_id
    assert client.get("/api/documents", params={"q": "paye"}).json()["documents"][0]["id"] == doc_id


def test_export_encrypted_backup_endpoint(web_ctx, tmp_path: Path) -> None:
    store, auth_state, client = web_ctx

    assert client.get("/api/export/backup.tar.gz").status_code == 401

    headers = _authenticate(client, auth_state)
    client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("secret_invoice.txt", b"SUPER_SECRET_BACKUP_CONTENT", "text/plain")},
        data={"tags": "backup"},
    )

    resp = client.get("/api/export/backup.tar.gz")
    assert resp.status_code == 200
    _assert_security_headers(resp.headers)
    assert resp.headers["content-type"].startswith("application/gzip")
    expected_date = datetime.now(UTC).strftime("%Y%m%d")
    assert (
        resp.headers["content-disposition"]
        == f'attachment; filename="vaultdesk-backup-{expected_date}.tar.gz"'
    )
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert b"SUPER_SECRET_BACKUP_CONTENT" not in resp.content

    archive_file = tmp_path / "downloaded.tar.gz"
    archive_file.write_bytes(resp.content)
    verified = verify_encrypted_backup(archive_file)
    assert verified["ok"] is True
    assert verified["file_count"] >= 4
    assert store.verify().ok is True


def test_patch_and_json_endpoints_content_type_size_cap_and_control_chars(web_ctx) -> None:
    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    r_up = client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("doc.txt", b"hello document", "text/plain")},
        data={"tags": "initial"},
    )
    assert r_up.status_code == 201
    doc_id = r_up.json()["document"]["id"]

    # Wrong Content-Type -> 415
    r_wrong_ct = client.patch(
        f"/api/documents/{doc_id}",
        headers={**headers, "Content-Type": "text/plain"},
        content=b'{"title": "New.txt"}',
    )
    assert r_wrong_ct.status_code == 415

    r_ledger_wrong_ct = client.post(
        "/api/ledger",
        headers={**headers, "Content-Type": "text/plain"},
        content=b'{"entry_date": "2026-11-01", "payee": "X", "amount": "10.00", "currency": "EUR"}',
    )
    assert r_ledger_wrong_ct.status_code == 415

    # Oversized JSON body (> 64 KiB) -> 413
    oversized_body = json.dumps({"title": "a" * (65 * 1024)}).encode("utf-8")
    r_huge = client.patch(
        f"/api/documents/{doc_id}",
        headers={**headers, "Content-Type": "application/json"},
        content=oversized_body,
    )
    assert r_huge.status_code == 413

    # Non-list tags / non-string tag items -> 422 (never splits bare string into chars)
    for bad_tags in ("abc", [123], {"a": "b"}):
        r_bad_tags = client.patch(
            f"/api/documents/{doc_id}",
            headers=headers,
            json={"tags": bad_tags},
        )
        assert r_bad_tags.status_code == 422

    # Control chars and Bidi overrides in title or tags -> 422
    for bad_str in ("bad\x00name", "bad\x1b[31mname", "bad\u202ename"):
        assert (
            client.patch(
                f"/api/documents/{doc_id}",
                headers=headers,
                json={"title": bad_str},
            ).status_code
            == 422
        )
        assert (
            client.patch(
                f"/api/documents/{doc_id}",
                headers=headers,
                json={"tags": [bad_str]},
            ).status_code
            == 422
        )


def test_web_sec_fetch_site_extra_headers_and_corrupt_blob_download_409(web_ctx) -> None:
    store, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)

    # Extra defense-in-depth headers present
    r_ov = client.get("/api/overview")
    assert r_ov.status_code == 200
    assert r_ov.headers.get("cross-origin-resource-policy") == "same-origin"
    assert "camera=()" in r_ov.headers.get("permissions-policy", "")

    # Case-insensitive Host header helper accepts uppercase hostname
    assert is_valid_host_header("LOCALHOST:41234", frozenset({"localhost:41234"})) is True

    # Cross-site and non-same-origin Sec-Fetch-Site blocked on mutating request
    for bad_fetch_site in ("cross-site", "same-site", "none"):
        r_cross = client.post(
            "/api/verify",
            headers={**headers, "Sec-Fetch-Site": bad_fetch_site},
        )
        assert r_cross.status_code == 403
        assert "Cross-site" in r_cross.json()["error"]

    r_same_origin = client.post(
        "/api/verify",
        headers={**headers, "Sec-Fetch-Site": "same-origin"},
    )
    assert r_same_origin.status_code == 200

    # Corrupt encrypted blob on disk -> download returns 409 Conflict (not 500)
    r_up = client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("note.txt", b"secret note body", "text/plain")},
    )
    assert r_up.status_code == 201
    doc_id = r_up.json()["document"]["id"]
    doc = store.get_document(doc_id)
    assert doc is not None
    blob_path = store.vault_dir / "blobs" / f"{doc.blob_id}.blob"
    raw = bytearray(blob_path.read_bytes())
    raw[-1] ^= 0xFF
    blob_path.write_bytes(bytes(raw))

    r_dl = client.get(f"/api/documents/{doc_id}/download")
    assert r_dl.status_code == 409


def test_export_backup_streaming_cleanup_and_sanitized_500(
    web_ctx,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tempfile

    import vaultdesk.web.server as server_mod

    _, auth_state, client = web_ctx
    headers = _authenticate(client, auth_state)
    client.post(
        "/api/documents/upload",
        headers=headers,
        files={"file": ("stream_doc.txt", b"streamed-backup-payload", "text/plain")},
    )

    created_dirs: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def _tracking_mkdtemp(*args, **kwargs) -> str:
        path = real_mkdtemp(*args, **kwargs)
        created_dirs.append(Path(path))
        return path

    monkeypatch.setattr(server_mod.tempfile, "mkdtemp", _tracking_mkdtemp)

    # 1. Successful export streams via FileResponse (with Content-Length) and cleans up temp dir
    resp = client.get("/api/export/backup.tar.gz")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/gzip")
    assert int(resp.headers["content-length"]) == len(resp.content)
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-content-type-options"] == "nosniff"
    _assert_security_headers(resp.headers)
    web_dirs = [p for p in created_dirs if p.name.startswith("vaultdesk-web-backup-")]
    assert len(web_dirs) == 1
    assert all(not p.exists() for p in created_dirs)

    archive_file = tmp_path / "streamed.tar.gz"
    archive_file.write_bytes(resp.content)
    assert verify_encrypted_backup(archive_file)["ok"] is True

    # 2. Failure during backup creation returns sanitized 500 without leaking exception text
    def _failing_backup(*_args, **_kwargs):
        raise OSError("/secret/internal/path/boom-token-999")

    monkeypatch.setattr(server_mod, "create_encrypted_backup", _failing_backup)
    r_err = client.get("/api/export/backup.tar.gz")
    assert r_err.status_code == 500
    assert r_err.json() == {"error": "Failed to create encrypted backup"}
    assert "boom-token-999" not in r_err.text
    assert "/secret/internal/path" not in r_err.text
    _assert_security_headers(r_err.headers)
    web_dirs_after = [p for p in created_dirs if p.name.startswith("vaultdesk-web-backup-")]
    assert len(web_dirs_after) == 2
    assert all(not p.exists() for p in created_dirs)
