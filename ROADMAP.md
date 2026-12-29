# Roadmap and verification status

## Current status (v1.0.0)

### Verified in the build environment (Windows, Git Bash)

| Item | Result |
| --- | --- |
| Backend pytest suite (`cd backend && python -m pytest tests -q`) | 62 passed (1 non-blocking Starlette deprecation warning) |
| Renderer + Electron typecheck (`npm run typecheck`) | Pass |
| ESLint (`npm run lint`) | Pass |
| Vitest + React Testing Library (`npm test`) | 20 passed (3 files) |
| Renderer + Electron main build (`npm run build`) | Pass |
| Frozen backend (`dist-backend/zeniq-backend.exe`) | Built with PyInstaller; health smoke test run locally |
| Installer and portable EXE (`release/`) | Built with electron-builder (see `release/build-manifest.json` for hashes) |

### Not verifiable in the build environment — must be checked on a Windows 10/11 desktop

- Launching `ZENIQ-WebSec-Studio-Setup.exe` and `ZENIQ-WebSec-Studio-Portable.exe` on a clean physical Windows 10/11 x64 machine (install, shortcuts, first-run backend start, uninstall).
- Visual review of the Electron window on Windows (DPI scaling, WebView rendering).
- Code signing: artifacts are unsigned unless `CSC_LINK` / `CSC_KEY_PASSWORD` are configured in GitHub Actions. SmartScreen may show "Unknown publisher" until reputation is established.
- Optional external tools: TShark (PCAPNG), `python-evtx` (EVTX), Playwright Chromium, `yara` on PATH, Npcap capture. All are optional and documented as limitations.

### Known limitations (intentional or accepted)

1. **No auto-download/automatic installation of external tools.** Tools are installed manually by the user and their path registered in Tool Manager. This is a documented product decision; automatic installer downloads were not implemented.
2. **Import-only honesty for external scanners.** ZAP/Burp/Nmap/FFUF/Gobuster/Nikto are executed by the analyst outside ZENIQ; ZENIQ only imports their reports and marks imported alerts as unverified. SQLMap and WhatWeb are documentation-only.
3. **Built-in PCAP parser supports classic PCAP only.** PCAPNG requires TShark. Capture analysis is passive (no live capture).
4. **EVTX** requires the optional `python-evtx` package; otherwise the log analyzer reports that limitation clearly.
5. **Playwright browser rendering** is optional and not bundled; without it the Browser Inspector uses static HTML inspection.
6. **Redaction is best-effort.** Secrets in unusual encodings may not be detected.
7. **AI is explanation-only.** Local Ollama is preferred; cloud endpoints are optional and always receive redacted text. AI quality depends on the provider/model.

## Future work

- Additional passive checks in the Auto Analyzer (approved, bounded and scope-enforced only).
- Importers for more inert report formats with clear format provenance.
- Signed builds through a configured code-signing certificate in CI.
- Optional guided tool installation (download links only, no silent installs) with explicit user action.
- Richer CTF write-up export templates.
- Localization beyond English.

## GitHub publication status

Track the exact publish state, commit hash, CI run and artifact links in `CHANGELOG.md` once publishing is attempted/completed.
