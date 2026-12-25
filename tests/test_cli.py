"""End-to-end offline tests for VaultDesk Fast CLI (F06)."""

from __future__ import annotations

import csv
import importlib
import io
import json
import shutil
import subprocess
import sys
import time
import types
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from vaultdesk.cli import main
from vaultdesk.store import VaultStore

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "hostile"
TEST_PASSPHRASE = "correct-horse-battery-staple-cli-test"


@pytest.fixture()
def vault_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create an isolated vault directory path with passphrase in env."""
    vault_dir = tmp_path / "vault"
    monkeypatch.setenv("VAULTDESK_PASSPHRASE", TEST_PASSPHRASE)
    monkeypatch.delenv("VAULTDESK_DIR", raising=False)
    monkeypatch.delenv("VAULTDESK_NEW_PASSPHRASE", raising=False)
    return vault_dir


def _run_json(
    argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, dict[str, Any]]:
    rc = main(argv)
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert isinstance(data, dict)
    return rc, data


def test_passphrase_cli_flag_is_rejected(
    vault_env: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc1 = main(["--vault", str(vault_env), "--passphrase", "secret", "init", "--fast-kdf"])
    err1 = capsys.readouterr().err
    assert rc1 == 2
    assert "error:" in err1

    rc2 = main(["--vault", str(vault_env), "init", "--fast-kdf", "--passphrase", "secret"])
    err2 = capsys.readouterr().err
    assert rc2 == 2
    assert "unrecognized arguments: --passphrase" in err2


def test_init_and_duplicate_init(
    vault_env: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc, payload = _run_json(["--vault", str(vault_env), "--json", "init", "--fast-kdf"], capsys)
    assert rc == 0
    assert payload["ok"] is True
    assert payload["generation"] == 1
    assert (vault_env / "vault.key.json").is_file()

    # Re-initializing an existing vault returns exit code 1
    rc2, payload2 = _run_json(["--vault", str(vault_env), "--json", "init", "--fast-kdf"], capsys)
    assert rc2 == 1
    assert payload2["ok"] is False
    assert "already initialized" in str(payload2["error"]).lower()


def test_init_via_passphrase_stdin_and_vaultdesk_dir_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault_dir = tmp_path / "env_vault"
    monkeypatch.delenv("VAULTDESK_PASSPHRASE", raising=False)
    monkeypatch.setenv("VAULTDESK_DIR", str(vault_dir))
    monkeypatch.setattr(sys, "stdin", io.StringIO("stdin-secret-passphrase\n"))

    rc = main(["--passphrase-stdin", "init", "--fast-kdf"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Initialized vault" in captured.out
    assert (vault_dir / "vault.key.json").is_file()


def test_missing_passphrase_noninteractive_fails_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("VAULTDESK_PASSPHRASE", raising=False)
    fake_stdin = io.StringIO("")
    monkeypatch.setattr(sys, "stdin", fake_stdin)

    rc, payload = _run_json(
        ["--vault", str(tmp_path / "v"), "--json", "init", "--fast-kdf"],
        capsys,
    )
    assert rc == 1
    assert payload["ok"] is False
    assert "passphrase" in str(payload["error"]).lower()


def test_ingest_pdf_csv_markdown_and_duplicate_rejection(
    vault_env: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    capsys.readouterr()

    # 1. Real PDF fixture (sandboxed pdftotext)
    pdf_path = FIXTURES_DIR / "valid_invoice.pdf"
    rc, pdf_res = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "ingest",
            str(pdf_path),
            "--tag",
            "invoice",
            "--tag",
            "2026",
            "--currency",
            "EUR",
        ],
        capsys,
    )
    assert rc == 0
    assert pdf_res["ok"] is True
    assert pdf_res["safe_filename"] == "valid_invoice.pdf"
    assert pdf_res["mime_type"] == "application/pdf"
    assert pdf_res["tags"] == ["invoice", "2026"]
    assert isinstance(pdf_res["doc_id"], int)

    # Duplicate PDF rejected with non-zero exit code & clear message
    rc_dup, dup_res = _run_json(
        ["--vault", str(vault_env), "--json", "ingest", str(pdf_path)],
        capsys,
    )
    assert rc_dup == 1
    assert dup_res["ok"] is False
    assert "duplicate" in str(dup_res["error"]).lower()

    # 2. CSV fixture with formula injection rows (valid rows imported, bad rows warned)
    csv_path = FIXTURES_DIR / "formula_injection.csv"
    rc_csv, csv_res = _run_json(
        ["--vault", str(vault_env), "--json", "ingest", str(csv_path), "--tag", "bank"],
        capsys,
    )
    assert rc_csv == 0
    assert csv_res["ok"] is True
    assert csv_res["mime_type"] == "text/csv"
    assert int(str(csv_res["transactions_added"])) >= 3
    assert isinstance(csv_res["warnings"], list)
    assert len(csv_res["warnings"]) > 0

    # 3. Markdown fixture with XSS payload & deadline
    md_path = FIXTURES_DIR / "xss_note.md"
    rc_md, md_res = _run_json(
        ["--vault", str(vault_env), "--json", "ingest", str(md_path), "--tag", "notes"],
        capsys,
    )
    assert rc_md == 0
    assert md_res["ok"] is True
    assert md_res["mime_type"] == "text/markdown"
    assert md_res["invoice_total_cents"] == 42000
    assert md_res["invoice_currency"] == "EUR"
    assert md_res["deadlines_count"] == 1

    # 4. Missing file fails cleanly
    rc_missing = main(["--vault", str(vault_env), "ingest", str(vault_env / "nope.pdf")])
    captured = capsys.readouterr()
    assert rc_missing == 1
    assert "File not found" in captured.err


def test_search_normal_and_hostile_fts5_queries(
    vault_env: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    assert (
        main(
            [
                "--vault",
                str(vault_env),
                "ingest",
                str(FIXTURES_DIR / "xss_note.md"),
                "--tag",
                "rappel",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Normal search with tag filter
    rc, res = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "search",
            "rappel",
            "--tag",
            "rappel",
            "--limit",
            "5",
        ],
        capsys,
    )
    assert rc == 0
    assert res["ok"] is True
    assert res["count"] == 1
    results = res["results"]
    assert isinstance(results, list)
    assert results[0]["filename"] == "xss_note.md"

    # Hostile FTS5 syntax injection attempts never crash
    for hostile in (
        'NEAR(a b) OR "unclosed',
        "filename:secret* NOT ^drop",
        '"" () * : - +',
    ):
        rc_h, res_h = _run_json(
            ["--vault", str(vault_env), "--json", "search", hostile],
            capsys,
        )
        assert rc_h == 0
        assert res_h["ok"] is True

    # Invalid --limit returns exit code 2
    rc_bad = main(["--vault", str(vault_env), "search", "rappel", "--limit", "0"])
    capsys.readouterr()
    assert rc_bad == 2


def test_due_and_notify_send_safety(
    vault_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    capsys.readouterr()

    today = datetime.now(UTC).date()
    overdue_date = (today - timedelta(days=3)).isoformat()
    due_soon_date = (today + timedelta(days=2)).isoformat()
    upcoming_date = (today + timedelta(days=45)).isoformat()
    done_overdue_date = (today - timedelta(days=5)).isoformat()

    with VaultStore.open_vault(vault_env, TEST_PASSPHRASE) as store:
        store.add_document(
            b"deadline doc",
            "deadlines.txt",
            "text/plain",
            "deadline doc",
            deadlines=[
                (overdue_date, "-u critical $(whoami); rm -rf /", "payment", "overdue excerpt"),
                (due_soon_date, "Insurance renewal", "renewal", "due soon excerpt"),
                (upcoming_date, "Annual check", "deadline", "upcoming excerpt"),
                (done_overdue_date, "Already paid bill", "payment", "done excerpt"),
            ],
        )
        all_dl = store.list_deadlines(include_done=True)
        done_item = next(d for d in all_dl if d.label == "Already paid bill")
        assert store.mark_deadline_done(done_item.id)

    # Without --all, done deadline is excluded
    rc, res = _run_json(["--vault", str(vault_env), "--json", "due"], capsys)
    assert rc == 0
    assert res["count"] == 3

    # With --all, done deadline is included
    rc_all, res_all = _run_json(["--vault", str(vault_env), "--json", "due", "--all"], capsys)
    assert rc_all == 0
    assert res_all["count"] == 4

    # With --notify, only overdue and due_soon open deadlines invoke notify-send with `--`
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/notify-send")
    monkeypatch.setattr(subprocess, "run", fake_run)

    rc_n, res_n = _run_json(["--vault", str(vault_env), "--json", "due", "--notify"], capsys)
    assert rc_n == 0
    assert res_n["notified"] == 2
    assert res_n["warnings"] == []
    assert len(calls) == 2

    for cmd, kwargs in calls:
        assert cmd[0] == "/usr/bin/notify-send"
        assert cmd[1] == "--"
        assert len(cmd) == 4
        assert kwargs.get("shell") is False
        assert kwargs.get("check") is False

    # Verify hostile payload stayed as plain positional arg after `--`
    assert any("$(whoami); rm -rf /" in cmd[3] for cmd, _ in calls)

    # Missing notify-send degrades gracefully with warning
    monkeypatch.setattr(shutil, "which", lambda name: None)
    rc_missing, res_missing = _run_json(
        ["--vault", str(vault_env), "--json", "due", "--notify"],
        capsys,
    )
    assert rc_missing == 0
    assert res_missing["notified"] == 0
    assert len(res_missing["warnings"]) == 1


def test_ledger_add_list_and_export_csv_formula_neutralization(
    vault_env: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    capsys.readouterr()

    # Add EUR entry with French decimal format
    rc1, add1 = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "ledger",
            "add",
            "--date",
            "2026-05-10",
            "--payee",
            "=CMD|' /C calc'!A0",
            "--amount",
            "-42,50",
            "--currency",
            "EUR",
            "--category",
            "hosting",
            "--memo",
            "+SUM(A1:A5)",
            "--ref",
            "INV-1",
        ],
        capsys,
    )
    assert rc1 == 0
    assert add1["created"] is True
    assert add1["entry"]["amount_cents"] == -4250

    # Add second EUR entry and a USD entry
    rc2, add2 = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "ledger",
            "add",
            "--date",
            "2026-05-11",
            "--payee",
            "Client Alpha",
            "--amount",
            "100.00",
            "--currency",
            "EUR",
        ],
        capsys,
    )
    assert rc2 == 0
    assert add2["created"] is True

    rc3, add3 = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "ledger",
            "add",
            "--date",
            "2026-05-12",
            "--payee",
            "US Vendor",
            "--amount",
            "$19.99",
        ],
        capsys,
    )
    assert rc3 == 0
    assert add3["entry"]["amount_cents"] == 1999
    assert add3["entry"]["currency"] == "USD"

    # List ledger with totals
    rc_list, ledger_res = _run_json(["--vault", str(vault_env), "--json", "ledger"], capsys)
    assert rc_list == 0
    assert ledger_res["count"] == 3
    totals = ledger_res["totals"]
    assert totals["EUR"]["cents"] == 5750
    assert totals["EUR"]["formatted"] == "57.50 EUR"
    assert totals["USD"]["cents"] == 1999
    assert totals["USD"]["formatted"] == "19.99 USD"

    # Filter by currency
    rc_eur, eur_res = _run_json(
        ["--vault", str(vault_env), "--json", "ledger", "--currency", "EUR"],
        capsys,
    )
    assert rc_eur == 0
    assert eur_res["count"] == 2
    assert set(eur_res["totals"].keys()) == {"EUR"}

    # Export CSV to stdout
    rc_exp = main(["--vault", str(vault_env), "export", "--format", "csv"])
    captured = capsys.readouterr()
    assert rc_exp == 0
    rows = list(csv.DictReader(io.StringIO(captured.out)))
    assert len(rows) == 3
    hostile_row = next(r for r in rows if "CMD" in r["payee"])
    assert hostile_row["payee"].startswith("'=CMD")
    assert hostile_row["memo"].startswith("'+SUM")

    # Export CSV atomically to file
    out_csv = tmp_path / "export" / "ledger.csv"
    rc_file, file_res = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "export",
            "--format",
            "csv",
            "--output",
            str(out_csv),
        ],
        capsys,
    )
    assert rc_file == 0
    assert file_res["ok"] is True
    assert out_csv.is_file()
    assert "'=CMD" in out_csv.read_text(encoding="utf-8")


def test_verify_clean_and_tampered_blob(
    vault_env: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    assert main(["--vault", str(vault_env), "ingest", str(FIXTURES_DIR / "xss_note.md")]) == 0
    capsys.readouterr()

    # Clean verify
    rc_ok, report = _run_json(["--vault", str(vault_env), "--json", "verify"], capsys)
    assert rc_ok == 0
    assert report["ok"] is True
    assert report["documents_checked"] == 1
    assert report["blobs_checked"] == 1
    assert report["uncommitted_tail"] == 0
    assert report["errors"] == []

    # Tamper with encrypted blob on disk -> verify MUST return exit code 1
    blobs = list((vault_env / "blobs").glob("*.blob"))
    assert len(blobs) == 1
    blob_bytes = bytearray(blobs[0].read_bytes())
    blob_bytes[-1] ^= 0xFF
    blobs[0].write_bytes(bytes(blob_bytes))

    rc_fail, fail_report = _run_json(["--vault", str(vault_env), "--json", "verify"], capsys)
    assert rc_fail == 1
    assert fail_report["ok"] is False
    assert isinstance(fail_report["errors"], list)
    assert len(fail_report["errors"]) == 1


def test_rotate_passphrase(
    vault_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    capsys.readouterr()

    new_pass = "rotated-super-secret-passphrase-2026"
    monkeypatch.setenv("VAULTDESK_NEW_PASSPHRASE", new_pass)

    rc, res = _run_json(
        ["--vault", str(vault_env), "--json", "rotate-passphrase", "--fast-kdf"],
        capsys,
    )
    assert rc == 0
    assert res["ok"] is True

    # Old passphrase now fails
    rc_old, err_old = _run_json(["--vault", str(vault_env), "--json", "verify"], capsys)
    assert rc_old == 1
    assert err_old["ok"] is False

    # New passphrase succeeds
    monkeypatch.setenv("VAULTDESK_PASSPHRASE", new_pass)
    rc_new, ok_new = _run_json(["--vault", str(vault_env), "--json", "verify"], capsys)
    assert rc_new == 0
    assert ok_new["ok"] is True


def test_serve_lazy_import_and_invocation(
    vault_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Verify real vaultdesk.web.server is lazily imported and invoked with exact kwargs
    class _FakeServerModule(types.ModuleType):
        run_server: MagicMock

    mock_run_server = MagicMock()
    fake_module = _FakeServerModule("vaultdesk.web.server")
    fake_module.run_server = mock_run_server
    monkeypatch.setitem(sys.modules, "vaultdesk.web.server", fake_module)

    rc = main(["--vault", str(vault_env), "serve", "--port", "9123", "--open"])
    assert rc == 0
    mock_run_server.assert_called_once_with(
        vault_env,
        TEST_PASSPHRASE,
        host="127.0.0.1",
        port=9123,
        open_browser=True,
    )


def test_cli_help_startup_time_and_no_web_import() -> None:
    start = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "vaultdesk.cli.main", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed = time.perf_counter() - start
    assert proc.returncode == 0
    assert "vaultdesk" in proc.stdout.lower()
    # Generous CI/laptop threshold while ensuring no heavy web stack is loaded
    assert elapsed < 1.5

    # Verify vaultdesk.web.server is not imported on --help
    check_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; from vaultdesk.cli.main import main; "
                "assert main(['--help']) == 0; "
                "assert 'vaultdesk.web.server' not in sys.modules; "
                "assert 'starlette' not in sys.modules; "
                "assert 'uvicorn' not in sys.modules"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc.returncode == 0, check_proc.stderr


def test_ingest_rejects_oversized_file_before_reading_and_batches_transactions(
    vault_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    capsys.readouterr()

    # 1. Oversized file rejected via stat() before reading into RAM
    cli_main_mod = importlib.import_module("vaultdesk.cli.main")
    big_file = tmp_path / "huge.txt"
    big_file.write_bytes(b"X" * 2048)
    monkeypatch.setattr(cli_main_mod, "DEFAULT_MAX_INGEST_BYTES", 1024)

    rc_big, big_res = _run_json(
        ["--vault", str(vault_env), "--json", "ingest", str(big_file)],
        capsys,
    )
    assert rc_big == 1
    assert big_res["ok"] is False
    assert "exceeds limit" in str(big_res["error"]).lower()

    # 2. Batch transaction ingest seals only once for all parsed transactions
    monkeypatch.setattr(cli_main_mod, "DEFAULT_MAX_INGEST_BYTES", 25 * 1024 * 1024)
    csv_file = tmp_path / "statement.csv"
    csv_file.write_text(
        "date,payee,amount,currency,ref\n"
        "2026-06-01,Shop A,-10.00,EUR,R1\n"
        "2026-06-02,Shop B,-20.00,EUR,R2\n"
        "2026-06-03,Shop C,-30.00,EUR,R3\n"
        "2026-06-04,Shop D,-40.00,EUR,R4\n"
        "2026-06-05,Shop E,-50.00,EUR,R5\n",
        encoding="utf-8",
    )

    rc_csv, csv_res = _run_json(
        ["--vault", str(vault_env), "--json", "ingest", str(csv_file)],
        capsys,
    )
    assert rc_csv == 0
    assert csv_res["ok"] is True
    assert csv_res["transactions_added"] == 5
    assert csv_res["transactions_skipped"] == 0

    # Generation: 1 (init) + 1 (add_document) + 1 (add_ledger_entries_batch) == 3
    with VaultStore.open_vault(vault_env, TEST_PASSPHRASE) as store:
        assert store.generation == 3
        assert len(store.list_ledger()) == 5


def test_backup_and_verify_backup_cli(
    vault_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--vault",
                str(vault_env),
                "ingest",
                str(FIXTURES_DIR / "xss_note.md"),
                "--tag",
                "notes",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Backup and verify-backup work even without passphrase in env
    monkeypatch.delenv("VAULTDESK_PASSPHRASE", raising=False)
    backup_file = tmp_path / "portable-backup.tar.gz"

    rc_bak, bak_res = _run_json(
        ["--vault", str(vault_env), "--json", "backup", "--output", str(backup_file)],
        capsys,
    )
    assert rc_bak == 0
    assert bak_res["ok"] is True
    assert bak_res["output"] == str(backup_file)
    assert int(bak_res["file_count"]) >= 4
    assert backup_file.is_file()

    rc_ver, ver_res = _run_json(
        ["--json", "verify-backup", str(backup_file)],
        capsys,
    )
    assert rc_ver == 0
    assert ver_res["ok"] is True
    assert ver_res["archive_sha256"] == bak_res["sha256"]
    assert ver_res["errors"] == []

    # Plaintext CLI output mode also works
    rc_plain = main(["verify-backup", str(backup_file)])
    plain_out = capsys.readouterr().out
    assert rc_plain == 0
    assert "Backup verification: OK" in plain_out

    # Corrupted archive fails cleanly with exit code 1
    bad_archive = tmp_path / "corrupted.tar.gz"
    bad_archive.write_bytes(b"not-a-valid-tar-gz")
    rc_bad, bad_res = _run_json(["--json", "verify-backup", str(bad_archive)], capsys)
    assert rc_bad == 1
    assert bad_res["ok"] is False
    assert len(bad_res["errors"]) == 1


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["--version"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "0.3.0" in out


def test_restore_backup_cli_round_trip_and_errors(
    vault_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vault", str(vault_env), "init", "--fast-kdf"]) == 0
    assert (
        main(
            [
                "--vault",
                str(vault_env),
                "ingest",
                str(FIXTURES_DIR / "xss_note.md"),
                "--tag",
                "restore-test",
            ]
        )
        == 0
    )
    capsys.readouterr()

    backup_file = tmp_path / "restore-src.tar.gz"
    monkeypatch.delenv("VAULTDESK_PASSPHRASE", raising=False)
    rc_bak, bak_res = _run_json(
        ["--vault", str(vault_env), "--json", "backup", "--output", str(backup_file)],
        capsys,
    )
    assert rc_bak == 0
    assert bak_res["ok"] is True

    # Restore via JSON mode without passphrase
    restored_dir = tmp_path / "restored-vault"
    rc_res, res_payload = _run_json(
        ["--json", "restore-backup", str(backup_file), "--target", str(restored_dir)],
        capsys,
    )
    assert rc_res == 0
    assert res_payload["ok"] is True
    assert res_payload["target"] == str(restored_dir)
    assert res_payload["archive_sha256"] == bak_res["sha256"]
    assert not (restored_dir / "backup-manifest.json").exists()

    # Plaintext output mode into an existing empty directory
    empty_target = tmp_path / "empty-target"
    empty_target.mkdir()
    rc_plain = main(["restore-backup", str(backup_file), "--target", str(empty_target)])
    plain_out = capsys.readouterr().out
    assert rc_plain == 0
    assert "Restored encrypted backup:" in plain_out

    # Restored vault passes full cryptographic verify and FTS5 search
    monkeypatch.setenv("VAULTDESK_PASSPHRASE", TEST_PASSPHRASE)
    rc_ver, ver_payload = _run_json(["--vault", str(restored_dir), "--json", "verify"], capsys)
    assert rc_ver == 0
    assert ver_payload["ok"] is True
    assert ver_payload["documents_checked"] == 1
    assert ver_payload["blobs_checked"] == 1

    rc_search, search_payload = _run_json(
        ["--vault", str(restored_dir), "--json", "search", "rappel"],
        capsys,
    )
    assert rc_search == 0
    assert search_payload["count"] == 1

    # Non-empty target fails cleanly with exit code 1
    rc_nonempty, nonempty_err = _run_json(
        ["--json", "restore-backup", str(backup_file), "--target", str(restored_dir)],
        capsys,
    )
    assert rc_nonempty == 1
    assert nonempty_err["ok"] is False
    assert "not empty" in str(nonempty_err["error"]).lower()

    # Corrupted archive fails cleanly without creating target
    bad_arc = tmp_path / "tampered.tar.gz"
    bad_arc.write_bytes(b"corrupted-archive")
    untouched_target = tmp_path / "untouched-target"
    rc_bad, bad_err = _run_json(
        ["--json", "restore-backup", str(bad_arc), "--target", str(untouched_target)],
        capsys,
    )
    assert rc_bad == 1
    assert bad_err["ok"] is False
    assert not untouched_target.exists()


def test_cli_edit_doc_stats_and_delete_doc_round_trip(
    vault_env: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. init -> ingest
    rc_init, init_res = _run_json(
        ["--vault", str(vault_env), "--json", "init", "--fast-kdf"],
        capsys,
    )
    assert rc_init == 0
    assert init_res["ok"] is True

    rc_ing, ing_res = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "ingest",
            str(FIXTURES_DIR / "xss_note.md"),
            "--tag",
            "initial",
        ],
        capsys,
    )
    assert rc_ing == 0
    doc_id = int(ing_res["doc_id"])
    doc_size = int(ing_res["size_bytes"])

    # 2. edit-doc validation failures (no fields / invalid doc_id / unknown doc_id)
    rc_nofields, nofields_err = _run_json(
        ["--vault", str(vault_env), "--json", "edit-doc", str(doc_id)],
        capsys,
    )
    assert rc_nofields == 2
    assert nofields_err["ok"] is False

    rc_missing, missing_err = _run_json(
        ["--vault", str(vault_env), "--json", "edit-doc", "9999", "--title", "Missing.md"],
        capsys,
    )
    assert rc_missing == 1
    assert missing_err["ok"] is False

    # 3. edit-doc updates title, tags, amount (via Decimal/parse_money), and currency
    rc_edit, edit_res = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "edit-doc",
            str(doc_id),
            "--title",
            "Updated Invoice 2026.md",
            "--tags",
            "finance, 2026, finance",
            "--amount",
            "42,50 EUR",
        ],
        capsys,
    )
    assert rc_edit == 0
    assert edit_res["ok"] is True
    assert edit_res["doc_id"] == doc_id
    assert edit_res["filename"] == "Updated Invoice 2026.md"
    assert edit_res["tags"] == ["finance", "2026"]
    assert edit_res["amount_cents"] == 4250
    assert edit_res["currency"] == "EUR"

    # Plaintext edit-doc output mode (clearing tags)
    rc_edit_plain = main(
        ["--vault", str(vault_env), "edit-doc", str(doc_id), "--tags", "", "--currency", "USD"]
    )
    edit_plain_out = capsys.readouterr().out
    assert rc_edit_plain == 0
    assert f"Updated document #{doc_id}" in edit_plain_out
    assert "(none)" in edit_plain_out

    # FTS5 reflects updated title
    rc_search, search_res = _run_json(
        ["--vault", str(vault_env), "--json", "search", "Updated"],
        capsys,
    )
    assert rc_search == 0
    assert [r["doc_id"] for r in search_res["results"]] == [doc_id]

    # Add a ledger entry so stats reports transaction count & totals accurately
    rc_led, _ = _run_json(
        [
            "--vault",
            str(vault_env),
            "--json",
            "ledger",
            "add",
            "--date",
            "2026-12-01",
            "--payee",
            "Utility Co",
            "--amount",
            "-19.99",
            "--currency",
            "EUR",
        ],
        capsys,
    )
    assert rc_led == 0

    # 4. stats (JSON & plaintext)
    rc_stats, stats_res = _run_json(["--vault", str(vault_env), "--json", "stats"], capsys)
    assert rc_stats == 0
    assert stats_res["ok"] is True
    assert stats_res["document_count"] == 1
    assert stats_res["total_bytes"] == doc_size
    assert stats_res["transaction_count"] == 1
    assert stats_res["ledger_totals"]["EUR"]["cents"] == -1999
    assert int(stats_res["audit_entries"]) >= 4
    assert stats_res["uncommitted_audit_tail"] == 0

    rc_stats_plain = main(["--vault", str(vault_env), "stats"])
    stats_plain_out = capsys.readouterr().out
    assert rc_stats_plain == 0
    assert "Vault statistics" in stats_plain_out
    assert "Documents: 1" in stats_plain_out
    assert "Transactions: 1" in stats_plain_out

    # 5. delete-doc refuses without --yes (exit code 2) and leaves doc intact
    rc_deny, deny_err = _run_json(
        ["--vault", str(vault_env), "--json", "delete-doc", str(doc_id)],
        capsys,
    )
    assert rc_deny == 2
    assert deny_err["ok"] is False
    assert "--yes" in str(deny_err["error"])

    # delete-doc with --yes deletes document & blob
    rc_del, del_res = _run_json(
        ["--vault", str(vault_env), "--json", "delete-doc", str(doc_id), "--yes"],
        capsys,
    )
    assert rc_del == 0
    assert del_res == {"ok": True, "deleted": True, "doc_id": doc_id}

    # Deleting a missing document returns exit code 1
    rc_del_missing, del_missing_err = _run_json(
        ["--vault", str(vault_env), "--json", "delete-doc", str(doc_id), "--yes"],
        capsys,
    )
    assert rc_del_missing == 1
    assert del_missing_err["ok"] is False

    # stats reflects deletion
    rc_stats_after, stats_after = _run_json(["--vault", str(vault_env), "--json", "stats"], capsys)
    assert rc_stats_after == 0
    assert stats_after["document_count"] == 0
    assert stats_after["total_bytes"] == 0
