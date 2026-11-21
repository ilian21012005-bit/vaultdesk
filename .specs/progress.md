# VaultDesk Progress Log

- 2026-11-21 | INIT | Spec frozen after Context7/web research + cross-family deliberation (Claude Sonnet 5.5 + Gemini 4 Neon + GPT-OSS-120B + Codex GPT-6 Luna + Claude Opus 5.5 critique). Next: F01.
- 2026-11-21 | F01 | Bootstrapped uv venv (Python 3.14, cryptography 50.0.2, starlette 1.10, uvicorn 0.54), AGENTS.md, scripts/check.sh (ruff+ty+pytest PASS). Next: F02+F03.
- 2026-11-21 | F02+F03 | Implemented domain core (Money int-cents, FTS5 sanitizer, CSV neutralizer, deadline extractor) & crypto engine (Argon2id DEK wrap, HKDF subkeys, AES-256-GCM). 155 tests PASS (0.32s); AST mutation probe: 100.0% (25/25 crypto, 30/30 domain). Next: F04+F05.
- 2026-11-21 | F04+F05 | Implemented sealed SQLite FTS5 store + encrypted blobs + HMAC audit chain (80% mutation) & sandboxed bwrap+prlimit+pdftotext ingest + CSV/OFX/MD + 7 Red-Team fixtures (88% mutation). 186 tests PASS (0.52s); 168 core tests verified inside sandbox-run.sh (bwrap+seccomp). Next: F06+F07+F08.
- 2026-11-21 | F06+F07+F08 | Implemented fast CLI (0.136s startup, 80% mutation), hardened Starlette 127.0.0.1 Web API (per-launch cookie, exact Host/Origin port check, in-RAM CSRF, CSP), dark responsive UI (0 innerHTML), and real agent-browser E2E QA (PASS desktop+mobile, 0 XSS, 0 errors). Next: F09 Gate Qualité.
