# CI/CD

Three GitHub Actions workflows live in `.github/workflows/` and run on `windows-latest`.

## `ci.yml`

Triggers: push to `main`, pull requests to `main`, manual dispatch.

- **backend** job: Python 3.10, `pip install -r backend/requirements-dev.txt`, `python -m pytest tests -q` in `backend/`.
- **frontend** job: Node 20, `npm ci`, `npm run typecheck`, `npm run lint`, `npm test`, `npm run build`.

## `windows-build.yml`

Triggers: push of tags `v*`, manual dispatch.

Steps: backend tests -> frontend checks -> `python scripts/build_backend.py` -> smoke test of `zeniq-backend.exe` (starts it with a random port and token on the runner, calls `/api/system/health` and `/api/system/info`) -> `npm run build` -> `electron-builder --win --x64 --publish never` -> `python scripts/make_manifest.py` -> upload artifacts `zeniq-websec-studio-windows-x64`:

- `release/ZENIQ-WebSec-Studio-Setup.exe`
- `release/ZENIQ-WebSec-Studio-Portable.exe`
- `release/SHA256SUMS.txt`
- `release/build-manifest.json`
- `release/*.blockmap`, `release/latest.yml`
- `dist-backend/zeniq-backend.exe`

## `release.yml`

Triggers: push of tags `v*`, or manual dispatch with an explicit tag input. Same build steps, then publishes a GitHub Release using `softprops/action-gh-release@v2` with the installer, portable EXE, checksums, manifest and update metadata attached.

## Secrets

| Secret | Purpose |
| --- | --- |
| `CSC_LINK` | Optional code-signing certificate (base64 `.pfx` or path) |
| `CSC_KEY_PASSWORD` | Optional certificate password |

No secret is required for an unsigned build. `CSC_IDENTITY_AUTO_DISCOVERY` is set to `false` so electron-builder never tries to auto-discover a local certificate on the runner.

## Releasing a version

```bash
git tag v1.0.0
git push origin v1.0.0
```

The tag push starts `windows-build.yml` and `release.yml`. Check the Actions tab for results and the Releases page for asset links.

## Local equivalent

```bash
cd backend && python -m pytest tests -q && cd ..
npm run typecheck && npm run lint && npm test
python scripts/build_backend.py
npm run build
npx electron-builder --win --x64 --publish never
python scripts/make_manifest.py
```
