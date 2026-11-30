#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_BROWSER="${AGENT_BROWSER:-$HOME/.local/bin/agent-browser}"
TMP_DIR="${TMPDIR:-/tmp}/vaultdesk-e2e-$$"
VAULT_DIR="$TMP_DIR/vault"
FIXTURE_MD="$TMP_DIR/facture-edf-xss.md"
SERVER_LOG="$TMP_DIR/server.log"
SESSION="vaultdesk-e2e-$$"
E2E_PASS="e2e-test-passphrase"
SERVER_PID=""

if [[ ! -x "$AGENT_BROWSER" ]]; then
  echo "ERROR: agent-browser not found at $AGENT_BROWSER" >&2
  exit 1
fi

cleanup() {
  local exit_code=$?
  set +e
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  "$AGENT_BROWSER" --session "$SESSION" close >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
  exit "$exit_code"
}
trap cleanup EXIT INT TERM

mkdir -p "$TMP_DIR"

cat >"$FIXTURE_MD" <<'EOF'
# Facture EDF 2026
Total TTC: 148,90 EUR
A payer avant le 2026-12-20
XSS probe: <script>window.__xss=true</script>
EOF

echo "[e2e] Initializing temporary encrypted vault in $VAULT_DIR..."
E2E_PASS="$E2E_PASS" uv run --directory "$ROOT_DIR" python - "$VAULT_DIR" <<'PY'
import os
import sys
from pathlib import Path
from vaultdesk.crypto import KdfParams
from vaultdesk.store import VaultStore

vault_dir = Path(sys.argv[1])
store = VaultStore.init_vault(
    vault_dir,
    os.environ["E2E_PASS"],
    kdf_params=KdfParams.fast_for_tests(),
)
store.add_ledger_entry(
    entry_date="2026-11-01",
    payee="EDF Energie",
    amount_cents=-14890,
    currency="EUR",
    category="energie",
    memo="Facture novembre",
)
store.close()
PY

echo "[e2e] Starting VaultDesk local web server on 127.0.0.1:0..."
E2E_PASS="$E2E_PASS" uv run --directory "$ROOT_DIR" python - "$VAULT_DIR" >"$SERVER_LOG" 2>&1 <<'PY' &
import os
import sys
from pathlib import Path
from vaultdesk.web import run_server

run_server(
    Path(sys.argv[1]),
    os.environ["E2E_PASS"],
    host="127.0.0.1",
    port=0,
    open_browser=False,
)
PY
SERVER_PID=$!

LAUNCH_URL=""
for _ in $(seq 1 50); do
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: VaultDesk server exited prematurely:" >&2
    cat "$SERVER_LOG" >&2
    exit 1
  fi
  if grep -q "VaultDesk ready: " "$SERVER_LOG" 2>/dev/null; then
    LAUNCH_URL="$(sed -n 's/^VaultDesk ready: //p' "$SERVER_LOG" | head -n 1)"
    break
  fi
  sleep 0.1
done

if [[ -z "$LAUNCH_URL" ]]; then
  echo "ERROR: Timed out waiting for VaultDesk launch URL:" >&2
  cat "$SERVER_LOG" >&2
  exit 1
fi

ab() {
  "$AGENT_BROWSER" --session "$SESSION" --allowed-domains "127.0.0.1,localhost" "$@"
}

ab_eval() {
  ab eval "$1" | sed '/^--- .*AGENT_BROWSER_PAGE_CONTENT/d' | tr -d '\r' | sed 's/^"//; s/"$//'
}

echo "[e2e] Opening one-time launch URL in real browser..."
ab set viewport 1280 800 >/dev/null
ab open "$LAUNCH_URL" >/dev/null
ab wait 500 >/dev/null

CURRENT_URL="$(ab get url)"
if [[ "$CURRENT_URL" != http://127.0.0.1:*/ ]]; then
  echo "ERROR: Expected redirect to /, got: $CURRENT_URL" >&2
  exit 1
fi

echo "[e2e] Verifying theme toggle (dark <-> light)..."
ab click "#btn-theme" >/dev/null
ab wait 200 >/dev/null
THEME_AFTER="$(ab_eval "document.documentElement.dataset.theme")"
if [[ "$THEME_AFTER" != "light" ]]; then
  echo "ERROR: Expected theme 'light' after toggle, got: $THEME_AFTER" >&2
  exit 1
fi
ab click "#btn-theme" >/dev/null
ab wait 200 >/dev/null

echo "[e2e] Uploading Markdown fixture with XSS payload & deadline..."
ab upload "#upload-file" "$FIXTURE_MD" >/dev/null
ab fill "#upload-tags" "energie, xss-check" >/dev/null
ab click "#btn-upload" >/dev/null
ab wait 700 >/dev/null

XSS_STATE="$(ab_eval "String(typeof window.__xss)")"
if [[ "$XSS_STATE" != "undefined" ]]; then
  echo "ERROR: XSS payload executed! window.__xss type=$XSS_STATE" >&2
  exit 1
fi

PREVIEW_TEXT="$(ab_eval "document.getElementById('preview-text').textContent")"
if [[ "$PREVIEW_TEXT" != *"<script>window.__xss=true</script>"* ]]; then
  echo "ERROR: Expected literal inert XSS text in preview, got: $PREVIEW_TEXT" >&2
  exit 1
fi

echo "[e2e] Verifying live FTS5 search..."
ab fill "#search-input" "EDF" >/dev/null
ab wait 500 >/dev/null
DOC_COUNT="$(ab_eval "document.querySelectorAll('#documents-list .doc-item').length")"
if [[ "$DOC_COUNT" != "1" ]]; then
  echo "ERROR: Expected 1 search result for 'EDF', got: $DOC_COUNT" >&2
  exit 1
fi

echo "[e2e] Verifying Deadlines tab & .ics export..."
ab click "#tab-deadlines" >/dev/null
ab wait 400 >/dev/null
DL_COUNT="$(ab_eval "document.querySelectorAll('#deadlines-list .deadline-card').length")"
if [[ "$DL_COUNT" != "1" ]]; then
  echo "ERROR: Expected 1 rendered deadline card, got: $DL_COUNT" >&2
  exit 1
fi
ICS_HREF="$(ab_eval "document.getElementById('btn-export-ics').getAttribute('href')")"
if [[ "$ICS_HREF" != "/api/export/deadlines.ics" ]]; then
  echo "ERROR: Unexpected .ics export href: $ICS_HREF" >&2
  exit 1
fi

echo "[e2e] Verifying Ledger tab & pure CSS <progress> category breakdown..."
ab click "#tab-ledger" >/dev/null
ab wait 400 >/dev/null
LEDGER_ROWS="$(ab_eval "document.querySelectorAll('#ledger-tbody tr').length")"
if [[ "$LEDGER_ROWS" != "1" ]]; then
  echo "ERROR: Expected 1 rendered ledger row, got: $LEDGER_ROWS" >&2
  exit 1
fi
PROG_COUNT="$(ab_eval "document.querySelectorAll('#ledger-categories-list progress.category-progress').length")"
if [[ "$PROG_COUNT" -lt 1 ]]; then
  echo "ERROR: Expected >= 1 category progress bar, got: $PROG_COUNT" >&2
  exit 1
fi

echo "[e2e] Checking desktop (1280x800) and mobile (390x844) layout overflow..."
ab click "#tab-documents" >/dev/null
ab wait 300 >/dev/null

ab set viewport 1280 800 >/dev/null
ab wait 200 >/dev/null
DESKTOP_OK="$(ab_eval "document.documentElement.scrollWidth <= window.innerWidth + 1")"
if [[ "$DESKTOP_OK" != "true" ]]; then
  echo "ERROR: Desktop horizontal overflow detected!" >&2
  exit 1
fi

ab set viewport 390 844 >/dev/null
ab wait 200 >/dev/null
MOBILE_OK="$(ab_eval "document.documentElement.scrollWidth <= window.innerWidth + 1")"
if [[ "$MOBILE_OK" != "true" ]]; then
  echo "ERROR: Mobile horizontal overflow detected!" >&2
  exit 1
fi

echo "[e2e] Verifying native <dialog role=\"alertdialog\"> document delete..."
ab set viewport 1280 800 >/dev/null
ab click "#documents-list .doc-item" >/dev/null
ab wait 300 >/dev/null
ab click "#preview-delete" >/dev/null
ab wait 200 >/dev/null
DIALOG_OPEN="$(ab_eval "String(document.getElementById('confirm-dialog').open)")"
if [[ "$DIALOG_OPEN" != "true" ]]; then
  echo "ERROR: Expected confirm-dialog to be open, got: $DIALOG_OPEN" >&2
  exit 1
fi
ab click "#confirm-dialog-confirm" >/dev/null
ab wait 400 >/dev/null
REMAINING_DOCS="$(ab_eval "document.querySelectorAll('#documents-list .doc-item').length")"
if [[ "$REMAINING_DOCS" != "0" ]]; then
  echo "ERROR: Expected 0 documents after confirm delete, got: $REMAINING_DOCS" >&2
  exit 1
fi

echo "[e2e] Checking browser console & page errors before session lock..."
PAGE_ERRORS="$(ab errors || true)"
if [[ -n "${PAGE_ERRORS// /}" ]] && [[ "$PAGE_ERRORS" != "[]" ]] && [[ "$PAGE_ERRORS" != *"No errors"* ]]; then
  echo "ERROR: Browser reported page errors:" >&2
  echo "$PAGE_ERRORS" >&2
  exit 1
fi

echo "[e2e] Verifying session lock button..."
ab click "#btn-lock" >/dev/null
ab wait 400 >/dev/null
LOCKED_TEXT="$(ab_eval "document.body.textContent")"
if [[ "$LOCKED_TEXT" != *"verrouillé"* ]]; then
  echo "ERROR: Expected locked screen after clicking Verrouiller, got: $LOCKED_TEXT" >&2
  exit 1
fi

echo "[e2e] PASS: VaultDesk browser E2E QA succeeded (auth, upload, XSS immunity, FTS5, deadlines, ledger, desktop+mobile, 0 errors)."
