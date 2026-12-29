# ZENIQ WebSec Studio

Integrated Windows desktop workstation for **defensive** web security assessment, CTF study, digital forensics and passive network analysis. Offline-first, local-only and provider-agnostic. Runs on Windows 10/11 x64 without Kali, WSL, Docker, a Linux VM, a paid API or a mandatory account.

> **Execution boundary:** ZENIQ is built for read-only observations and local analysis of evidence you supply. It contains **no** active vulnerability scanner, directory brute force, port probing or exploit execution. User consent cannot enable prohibited operations.

## Key features

| Module | What it does |
| --- | --- |
| **Auto Web Analyzer** | First-class 11-stage assessment pipeline with 4 profiles (quick, standard, comprehensive, custom), deterministic plan preview, scope enforcement, live stage console, findings with validation states, coverage matrix, evidence register and report export. |
| **Reconnaissance** | Single approved URL: ordinary DNS records, one ordinary HTTP retrieval, TLS certificate details and technology indicators. |
| **Content Inventory** | Import-only FFUF/Gobuster/sitemap/endpoint reports with filtering and JSON export. Nothing is requested or tested. |
| **HTTP Inspector** | Import HAR or raw HTTP records (Burp/ZAP exports), review redacted headers/bodies/cookies, add notes, and send requests only to loopback fixtures. |
| **Vulnerability Lab** | Findings register with OWASP Top 10:2021 / CWE mapping, import of ZAP JSON and Nikto text as unverified records, analyst review workflow. |
| **Browser Inspector** | Isolated offline HTML fixture inspection (forms, links, scripts, iframes, meta, comments); optional Playwright headless rendering. |
| **Payload Laboratory** | Offline encoding/decoding, hashing and text transforms, batch mode and hash type identifier. No payload delivery. |
| **CTF Assistant** | Challenge board, file attachment, notes/hypotheses, timeline, flag-candidate search and analyst confirmation. |
| **Digital Forensics** | Evidence hashes, strings, hex view, image metadata, file comparison, log analysis (auth/syslog, JSON, CSV, EVTX via optional python-evtx), optional YARA, and cases with chain-of-custody timeline. |
| **Network Analysis** | PCAP analysis (built-in classic PCAP parser, TShark optional) and imported host inventories (Nmap XML / host lists). Passive only. |
| **AI Assistant** | Explanation-only copilot for Ollama (local) or optional OpenAI-compatible endpoints. Secrets are redacted; cloud providers always receive redacted input. |
| **Reports** | Assessment, recon, vulnerability, project, CTF, forensics and network reports in HTML, PDF, JSON, CSV and Markdown. |
| **Tool Manager / Project Manager / Settings** | External tool path registration and health checks, project workspaces with export/import, encrypted provider keys, backup/restore, audit log. |

## Architecture (short)

- **Desktop shell:** Electron 33 (contextIsolation, sandbox, CSP, HashRouter) + React 18 + TypeScript + Vite + Tailwind + Zustand.
- **Backend:** Python 3.10 + FastAPI + SQLAlchemy + SQLite, bound to `127.0.0.1`, token-protected (`X-ZENIQ-Token`), packaged as `zeniq-backend.exe` with PyInstaller.
- **Data:** `%LOCALAPPDATA%\ZENIQ-WebSec-Studio` (or `ZENIQ-Data` next to the portable EXE). See [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md).

## Artifacts

`npm run dist` (after `npm run build:backend`) produces:

- `release/ZENIQ-WebSec-Studio-Setup.exe` (NSIS installer, x64)
- `release/ZENIQ-WebSec-Studio-Portable.exe` (portable EXE, x64)
- `release/SHA256SUMS.txt`
- `release/build-manifest.json`

The binaries are **unsigned** unless code-signing secrets (`CSC_LINK`, `CSC_KEY_PASSWORD`) are configured in GitHub Actions. See [docs/WINDOWS-INSTALL.md](docs/WINDOWS-INSTALL.md) for the SmartScreen note.

## Development

Requirements: Windows 10/11, Python 3.10+, Node.js 20+ (tested with 24), Git.

```bash
python -m pip install -r backend/requirements-dev.txt
npm ci
npm run dev:backend        # FastAPI on http://127.0.0.1:8765 (browser dev, no auth)
npm run dev                # Vite on http://127.0.0.1:5173
npm start                  # Electron + Python backend (dev mode)
```

Checks:

```bash
cd backend && python -m pytest tests -q   # backend tests
npm run typecheck                          # renderer + electron typecheck
npm run lint                               # ESLint
npm test                                   # Vitest + RTL
npm run build:backend                      # PyInstaller onefile exe -> dist-backend/
npm run dist                               # installer + portable -> release/
python scripts/make_manifest.py            # SHA256SUMS.txt + build-manifest.json
```

Full instructions: [docs/BUILD.md](docs/BUILD.md), [docs/CI-CD.md](docs/CI-CD.md), [docs/USER-MANUAL.md](docs/USER-MANUAL.md), [docs/TOOL-COMPATIBILITY.md](docs/TOOL-COMPATIBILITY.md).

## Limitations (honest status)

- ZENIQ does not download or install external tools automatically. Install them yourself and register the path in Tool Manager. SQLMap and WhatWeb are documentation-only (no automated execution/import).
- Built-in PCAP parsing supports classic PCAP; PCAPNG needs TShark installed. EVTX needs the optional `python-evtx` package. Playwright headless rendering is optional and not bundled.
- Windows 10/11 physical desktop behaviour, code signing and SmartScreen reputation are not verified in the build environment. See [ROADMAP.md](ROADMAP.md) for the current verification record.
- AI output is explanation-only and may be wrong; it never changes scope, runs tools or confirms findings.

## License

MIT. See [SECURITY.md](SECURITY.md) for responsible-use terms.
