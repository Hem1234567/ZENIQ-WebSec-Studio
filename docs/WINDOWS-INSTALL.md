# Windows Installation Guide

## Requirements

- Windows 10 or Windows 11, x64
- ~1.5 GB free disk space (application + evidence and report storage)
- No administrator rights required for the per-user installer, portable EXE or default data folder
- No Python, Node.js, WSL, Docker or Kali installation is needed for the packaged application

## Option A - Installer

1. Download `ZENIQ-WebSec-Studio-Setup.exe`.
2. Verify the SHA-256 against `SHA256SUMS.txt` (PowerShell: `Get-FileHash .\ZENIQ-WebSec-Studio-Setup.exe -Algorithm SHA256`).
3. Run the installer. It installs per user, lets you choose the folder, and creates Desktop and Start Menu shortcuts.
4. Start **ZENIQ WebSec Studio** from the shortcut. The app starts its local backend automatically on `127.0.0.1` with a random free port and a per-launch access token.
5. Uninstall via **Settings > Apps** (or the Start Menu). Your data folder is kept by default (`deleteAppDataOnUninstall: false`).

## Option B - Portable EXE

1. Place `ZENIQ-WebSec-Studio-Portable.exe` in a writable folder.
2. Run it. Data is stored in `<folder-of-exe>\ZENIQ-Data` when the portable runtime sets `PORTABLE_EXECUTABLE_DIR` / `ZENIQ_PORTABLE_DIR`; otherwise it falls back to `%LOCALAPPDATA%\ZENIQ-WebSec-Studio`.
3. Close the app before moving the EXE or its data folder.

## Windows SmartScreen / code signing

The published binaries are **unsigned** unless the project configured code-signing secrets. Windows may show "Windows protected your PC" (SmartScreen) on first launch:

- Click **More info** -> **Run anyway** if you trust the source and the checksum matches.
- SmartScreen reputation builds over time after signing or download volume.

## First run

- A default project is created. Rename or replace it in **Project Manager**.
- The dashboard shows backend, database and active job status and which optional tools are missing.
- Data folder: `%LOCALAPPDATA%\ZENIQ-WebSec-Studio` (`zeniq.db`, `evidence/`, `reports/`, `exports/`, `logs/`).

## Firewall and network

- The backend listens on `127.0.0.1` only. If Windows Firewall prompts, the app does not need inbound network access.
- Outbound connections happen only for (a) explicit read-only target lookups you start in Recon / Auto Analyzer, (b) optional AI provider calls you configure, (c) optional DNS lookups you start.

## Troubleshooting

- **Backend did not start:** open `%LOCALAPPDATA%\ZENIQ-WebSec-Studio\logs\backend.log`. Antivirus tools sometimes quarantine PyInstaller onefile executables; allow `zeniq-backend.exe` inside the installed resources folder.
- **Port conflict:** Electron automatically picks a free port when 8765 is busy.
- **Repair:** reinstall over the existing installation; your data folder is preserved.
- **Reset:** close the app, back up the data folder, then remove `zeniq.db` to start fresh. Evidence files are not deleted automatically.
