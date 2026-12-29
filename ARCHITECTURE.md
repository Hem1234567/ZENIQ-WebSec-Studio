# Architecture

## Overview

```
+--------------------------------------------------------------+
|  Electron 33 desktop shell (Windows x64)                     |
|  - main process (dist-electron/main.js)                      |
|    * picks a free loopback port, generates a per-launch      |
|      random token, spawns zeniq-backend.exe                  |
|    * exposes narrow IPC (backend info, file/folder dialogs)  |
|  - preload (contextBridge, contextIsolation + sandbox)       |
|  - renderer: React 18 + Vite + Tailwind + Zustand + HashRouter|
+----------------------------+---------------------------------+
                             | HTTP /api  (X-ZENIQ-Token)
                             | WebSocket /ws?token=  (job events)
+----------------------------v---------------------------------+
|  FastAPI backend (PyInstaller onefile exe, 127.0.0.1 only)   |
|  api/core_routes.py     system, projects, evidence, tools,   |
|                         settings, audit, jobs, search         |
|  api/module_routes.py   analyzer, recon, content, http,      |
|                         vulnerabilities, browser, payloads,  |
|                         ctf, forensics, network, ai, reports |
|  jobs/manager.py        job queue, stages, events, cancel    |
|  auto_analyzer/engine.py 11-stage pipeline + profiles        |
|  policy/scope.py        scope validation and URL policy      |
|  evidence_importers/    inert parsers (ZAP, Nikto, Nmap,     |
|                         FFUF, Gobuster, HAR, raw HTTP, ...)  |
|  services/              payloads, tools, network, forensics, |
|                         recon, evidence, reports engine      |
|  ai/providers.py        Ollama + OpenAI-compatible, secrets  |
|  database/              SQLAlchemy models, SQLite database  |
+----------------------------+---------------------------------+
                             |
              %LOCALAPPDATA%\ZENIQ-WebSec-Studio (or portable ZENIQ-Data)
              zeniq.db, evidence/, reports/, exports/, logs/,
              ai_key.bin, local_token
```

## Auto Web Analyzer pipeline (11 stages)

0. **Policy validation** — URL scheme, scope, authorization reference, operator confirmation, loopback-only fixture mode.
1. **Scope & authorization record** — persisted scope revision (immutable record of approved origin, exclusions, limits).
2. **Planning** — deterministic plan (profile stages, checks, warnings); no network I/O.
3. **Read-only target observations** — IP/DNS answers, single ordinary GET per approved origin, redirect hop checks, TLS certificate, header sanitisation. Bounded by `max_requests`, `timeout_s`, `max_response_bytes`, `max_redirects`.
4. **Network evidence import** — imported Nmap XML / host lists summarised.
5. **Content inventory correlation** — imported endpoint inventories grouped by status.
6. **Application inspection** — passive review of retrieved HTML, headers, cookies, forms, comments, scripts.
7. **Passive security review** — deterministic checks (security headers, cookie flags, TLS, mixed content, exposed comments etc.) producing findings with confidence and validation state.
8. **Defensive verification (local source)** — static review of user-supplied source folder: hardcoded secret patterns, risky APIs, debug flags, dependency manifests. Files are never executed. Secrets are stored as Evidence items with redaction where applicable.
9. **Finding correlation & deduplication** — merges imported alerts and passive findings into Corroborated / Observed / Imported-Unverified / Rejected states with evidence links.
10. **AI explanation** — only when a provider is configured and consent rules allow; explanation-only, sanitized summary.

Every stage writes a `JobStage` row, `Coverage` checks (including skipped/unsupported reasons), sanitized events and findings. Reports are generated from persisted rows only.

## Safety model

- All network I/O passes `policy/scope.py`: allowed origin = target origin only; redirects and DNS answers never expand scope; private/loopback/link-local addresses are denied except loopback in fixture mode (and local HTTP fixtures).
- Active scanning, directory brute force, port probing, fuzzing, authentication attempts and exploit execution do not exist in the codebase.
- Evidence files are stored under the data folder with SHA-256 integrity; parsed as inert data.
- Secrets in headers, cookies, HAR bodies and URLs are redacted before storage/display/AI.
- Backend lifecycle: jobs queue with bounded concurrency (`ZENIQ_MAX_JOBS`, default 3), cooperative cancellation, interrupted job recovery on startup, graceful shutdown.

## Database (SQLite, 30 tables)

Projects, targets, assessment profiles, jobs, job stages, job events, coverage checks, vulnerabilities, finding-evidence links, evidence, imported reports, reports, recon observations, content inventory entries, HTTP history, browser sessions, CTF challenges, investigation notes/timeline, forensic cases, scan results, tools, AI providers, settings, audit log, and related join records. Schema is created automatically at startup.
