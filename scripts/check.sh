#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/5] ruff check..."
ruff check src tests

echo "[2/5] ruff format check..."
ruff format --check src tests

echo "[3/5] ty check..."
ty check --python-platform linux src tests
ty check --python-platform win32 src tests

echo "[4/5] pytest..."
uv run pytest -v

echo "[5/5] gitleaks..."
gitleaks git --no-banner --redact --log-opts="--no-textconv --all" .
gitleaks dir --no-banner --redact .
