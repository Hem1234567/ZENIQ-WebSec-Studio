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
| Frozen backend (`dist-backend/zeniq-backend.exe`) | Built with PyInstaller (74.5 MB); smoke test passed: `/api/system/health` 200, unauthenticated `/api/system/info` 401, authenticated `/api/system/info` and `/api/browser/fixtures` 200 |
| Installer and portable EXE (`release/`) | Built with electron-builder: `ZENIQ-WebSec-Studio-Setup.exe` (157,487,545 bytes) and `ZENIQ-WebSec-Studio-Portable.exe` (157,230,938 bytes); unsigned; hashes in `release/SHA256SUMS.txt` and `release/build-manifest.json` |
| Packaged app smoke test (`release/win-unpacked/ZENIQ WebSec Studio.exe`) | Started with an isolated `ZENIQ_DATA_DIR`; bundled backend started on 127.0.0.1:8765, wrote `logs/backend.log` and created `zeniq.db`; processes terminated cleanly afterwards. Cold start took ~25-30 s in this environment (PyInstaller onefile extraction). The GUI window was not visually reviewed. |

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

- Remote: `origin` -> `https://github.com/Hem1234567/ZENIQ-WebSec-Studio.git`, branch `main`.
- Repository: <https://github.com/Hem1234567/ZENIQ-WebSec-Studio>.
- First release commit `4e12d40` failed `CI` (backend job) because `resources/fixtures/logs/sample-security.log` was excluded by the `*.log` and `logs/` ignore rules. Fixed in commit `d0e1128` (fixture tracked, `.gitignore` exceptions added).
- Tag `v1.0.0` points at commit `d0e1128`.

### Observed GitHub Actions runs

| Workflow | Commit / tag | Result | Link |
| --- | --- | --- | --- |
| CI (run 1) | `4e12d40` | failure: backend job failed on missing log fixture; frontend job passed | <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52527432980> |
| CI (run 2) | `d0e1128` | success: Backend tests (Python 3.10, Windows) and Frontend checks (Node 20, Windows) passed | <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52528076711> |
| Windows Build | tag `v1.0.0` (`d0e1128`) | success: pytest, frontend checks, PyInstaller backend, frozen backend smoke test, electron-builder packaging, checksums and artifact upload passed | <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52528348842> |
| Release | tag `v1.0.0` (`d0e1128`) | success: tests, build, packaging and GitHub Release published | <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/actions/runs/52528348901> |

### CI-built Windows artifacts

- Workflow artifact `zeniq-websec-studio-windows-x64` (Actions run 52528348842): Setup EXE, Portable EXE, `SHA256SUMS.txt`, `build-manifest.json`, blockmap, `latest.yml` and `dist-backend/zeniq-backend.exe` (retention 30 days).
- GitHub Release: <https://github.com/Hem1234567/ZENIQ-WebSec-Studio/releases/tag/v1.0.0>
  - `ZENIQ-WebSec-Studio-Setup.exe` (111,726,658 bytes), SHA-256 `bf943e5663704732d6e11cfc1c728fc220ed8ee982b0c115fe8bb4809ee2b6d3`
  - `ZENIQ-WebSec-Studio-Portable.exe` (111,470,061 bytes), SHA-256 `0b8ccf3a51e39256741f441729ec3abf53a5404af2f03cf6b008ae019659e3ff`
  - `dist-backend/zeniq-backend.exe` (from the artifact bundle; 27,688,278 bytes), SHA-256 `6eefb2ef874ed578b7e70577afd452d483fbc5bcf2c36ef8a85f6819950df6c4`
  - `SHA256SUMS.txt`, `build-manifest.json`, `latest.yml`, `ZENIQ-WebSec-Studio-Setup.exe.blockmap`
- The CI-built Setup asset was downloaded and its SHA-256 matched `SHA256SUMS.txt`.
- CI artifacts are unsigned (`signing.signed = false`, no `CSC_LINK` secret) and were produced on a GitHub `windows-latest` runner. They were not executed on a physical Windows 10/11 desktop here, and the GUI was not visually reviewed.
- The local build in `release/` (157 MB class, commit `4e12d40`) is older and differs from the CI release assets; use the release assets for distribution.
