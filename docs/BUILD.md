# Build Guide (Windows x64)

## Prerequisites

- Windows 10/11 x64
- Python 3.10.x (with pip)
- Node.js 20 LTS or newer (tested with Node 24)
- Git (optional, for cloning)
- Internet access for the first dependency install and Electron download

## 1. Install dependencies

```bash
python -m pip install -r backend/requirements-dev.txt
npm ci
```

If your environment blocks npm install scripts, install the Electron binary manually once:

```bash
node node_modules/electron/install.js
```

## 2. Run the tests

```bash
cd backend
python -m pytest tests -q
cd ..
npm run typecheck
npm run lint
npm test
```

## 3. Build the frozen backend

```bash
python scripts/build_backend.py
```

Output: `dist-backend/zeniq-backend.exe` (PyInstaller onefile). It reads `ZENIQ_PORT`, `ZENIQ_AUTH_TOKEN`, `ZENIQ_DATA_DIR` and `ZENIQ_PORTABLE_DIR` from the environment.

## 4. Build the desktop app

```bash
npm run build          # typecheck + Vite renderer + Electron main (tsc)
```

## 5. Package installer and portable EXE

```bash
npm run dist
```

or, if you already built the renderer:

```bash
npx electron-builder --win --x64 --publish never
```

Outputs in `release/`:

- `ZENIQ-WebSec-Studio-Setup.exe` — NSIS installer (per-user, changeable directory, desktop + start menu shortcuts)
- `ZENIQ-WebSec-Studio-Portable.exe` — portable single EXE
- `.blockmap` and `latest.yml` (auto-update metadata files; auto-update is not enabled)

## 6. Checksums and build manifest

```bash
python scripts/make_manifest.py
```

Writes `release/SHA256SUMS.txt` and `release/build-manifest.json` (version, commit, build host, signing status, artifact SHA-256 and sizes).

## Code signing (optional)

Set repository secrets `CSC_LINK` (path/base64 of a `.pfx`) and `CSC_KEY_PASSWORD` for GitHub Actions. Without them, builds are unsigned and Windows SmartScreen may warn on first run.

## Notes

- The Electron main expects `dist-backend/zeniq-backend.exe` and `resources/fixtures`; both are bundled via `extraResources` in `package.json`.
- To run the development app with Electron source + Python backend: `npm start`.
- Browser-only development: `npm run dev:backend` (port 8765, `ZENIQ_DEV_NO_AUTH=1`) and `npm run dev` (Vite port 5173, proxies `/api` and `/ws`).
