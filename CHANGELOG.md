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

See [ROADMAP.md](ROADMAP.md) for what was verified locally and what remains to be verified on a Windows 10/11 desktop. GitHub publication details (repository, commit, CI run, release links) will be recorded here when the push/CI step completes.
