#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/3] ruff check..."
ruff check src tests

echo "[2/3] ty check..."
ty check src tests

echo "[3/3] pytest..."
uv run pytest -v
