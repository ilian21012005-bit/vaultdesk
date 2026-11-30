## Summary
Describe the change and why it is needed.

## Verification Checklist
- [ ] `./scripts/check.sh` passes (`ruff check`, `ty check`, `uv run pytest -v`)
- [ ] `uv lock --check` passes (if dependencies/metadata changed)
- [ ] `./scripts/e2e_browser_qa.sh` passes (if Web UI/API changed)
- [ ] No secrets, PII, or plaintext fixtures committed
- [ ] Preserves zero-plaintext-on-disk, exact integer-cent `Money`, and strict CSP invariants
