# Repository guide for coding agents

## Project layout

- `backend/` — FastAPI backend (`app/`), tests (`tests/`), requirements.
  - `app/api/core_routes.py`, `app/api/module_routes.py` — HTTP routes.
  - `app/policy/scope.py` — the single source of truth for scope / URL policy. Never bypass it.
  - `app/auto_analyzer/engine.py` — 11-stage analyzer.
  - `app/evidence_importers/importers.py` — inert parsers.
  - `app/services/` — payloads, tools, network, forensics, recon, evidence.
  - `app/reports/engine.py` — all report formats.
  - `app/ai/providers.py` — AI providers and secret storage.
- `desktop/main/` — Electron main + preload (TypeScript, compiled to `dist-electron/`).
- `desktop/renderer/src/` — React UI (pages, components, store, lib).
- `scripts/` — fixture/icon generators, `dev-backend.mjs`, `build_backend.py`, `make_manifest.py`.
- `docs/` — user and maintainer documentation.
- `.github/workflows/` — `ci.yml`, `windows-build.yml`, `release.yml`.

## Commands

```bash
cd backend && python -m pytest tests -q
npm run typecheck && npm run lint && npm test
npm run build               # renderer + electron main
python scripts/build_backend.py
npm run dist                # electron-builder (needs dist-backend/zeniq-backend.exe)
python scripts/make_manifest.py
```

## Rules that must not be broken

1. **Defensive-only boundary.** Do not add active scanning, brute forcing, port probing, fuzzing, exploit execution, credential attacks or automatic target expansion. This is a product invariant, not a preference.
2. **Scope enforcement lives in the backend** (`policy/scope.py`), not only in the UI.
3. **Imported data is inert and untrusted.** Parsers must never evaluate code, resolve network resources, or mark imported alerts verified.
4. **No plaintext secrets** in DB/logs/chats/commits. Redaction helpers must run before persistence/display/AI calls.
5. **Honest status.** Never claim a build, test, push, CI run or signature that was not actually observed.
6. **Backend binds to 127.0.0.1 only.** Auth token required on all routes except `/api/system/health`.
7. Keep docs in sync with features and limitations.
