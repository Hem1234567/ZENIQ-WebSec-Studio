# Changelog

All notable changes to ZENIQ WebSec Studio are documented here.

## [1.0.0] - 2026-12-29

### Added

- **Auto Web Analyzer**: 11-stage defensive assessment pipeline with quick/standard/comprehensive/custom profiles, deterministic plan preview, scope enforcement, live stage console (WebSocket + polling catch-up), findings with validation states, coverage matrix, evidence register, report export.
- **Reconnaissance**: ordinary DNS, single read-only page retrieval, TLS details, tech indicators, sanitized evidence.
- **Content Inventory**: import-only FFUF/Gobuster/sitemap/endpoint inventory with filters and JSON export.
- **HTTP Inspector**: HAR/raw HTTP evidence import, redacted request/response viewer, notes, loopback-only fixture sender.
- **Vulnerability Lab**: central findings register, ZAP JSON + Nikto text import, OWASP Top 10:2021 / CWE mapping, analyst review and validation states.
- **Browser Inspector**: offline local fixture static inspection + optional Playwright rendering.
- **Payload Laboratory**: offline transforms, batch mode, hash identifier.
- **CTF Assistant**: challenges, files, notes/hypotheses, timeline, flag-candidate search and confirmation.
- **Digital Forensics**: hashes, strings, hex view, image metadata, comparison, log analysis (auth/syslog, JSON, CSV, EVTX optional), optional YARA, cases with chain-of-custody timeline and JSON export.
- **Network Analysis**: passive PCAP analysis (built-in classic PCAP parser, TShark optional), imported host inventories, ordinary DNS lookup.
- **AI Assistant**: Ollama and OpenAI-compatible providers with encrypted keys, streaming chat, explanation-only evidence analysis with redaction.
- **Reports**: assessment, recon, vulnerability, project, CTF, forensics and network reports in HTML/PDF/JSON/CSV/Markdown.
- **Platform**: Electron 33 shell with hardened webPreferences, FastAPI backend packaged with PyInstaller, SQLite storage, project manager, tool manager, settings with backup/restore, audit log, search, dashboard.
- **Build & CI**: PyInstaller backend build script, electron-builder NSIS + portable targets, manifest/checksum script, GitHub Actions `ci.yml`, `windows-build.yml`, `release.yml`.
- **Docs**: README, ARCHITECTURE, SECURITY, ROADMAP, AGENTS, CHANGELOG and `docs/` guides.

### Verification record

See [ROADMAP.md](ROADMAP.md) for what was verified locally, in CI and what remains to be verified on a Windows 10/11 desktop.

- Local verification: 62 backend pytest passed; 20 Vitest tests passed; typecheck, ESLint and production build passed; PyInstaller backend built and smoke-tested; electron-builder produced `ZENIQ-WebSec-Studio-Setup.exe` and `ZENIQ-WebSec-Studio-Portable.exe` plus `SHA256SUMS.txt` and `build-manifest.json`; packaged unpacked app started its bundled backend successfully.
- GitHub publication: repository <https://github.com/Hem1234567/ZENIQ-WebSec-Studio>, branch `main`, tag `v1.0.0` at commit `d0e1128`.
- GitHub Actions: `CI` passed on `d0e1128` (run <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52528076711>); `Windows Build` passed (<https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52528348842>); `Release` passed (<https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52528348901>).
- GitHub Release: <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/releases/tag/v1.0.0> with unsigned `ZENIQ-WebSec-Studio-Setup.exe` (SHA-256 `bf943e5663704732d6e11cfc1c728fc220ed8ee982b0c115fe8bb4809ee2b6d3`), `ZENIQ-WebSec-Studio-Portable.exe` (SHA-256 `0b8ccf3a51e39256741f441729ec3abf53a5404af2f03cf6b008ae019659e3ff`), `SHA256SUMS.txt`, `build-manifest.json`, `latest.yml` and `.blockmap`. The Setup asset hash was verified after download.
- CI-built executables were not run on a physical Windows 10/11 desktop here, and the GUI was not visually reviewed.
