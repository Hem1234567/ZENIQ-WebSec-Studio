"""Write release/SHA256SUMS.txt and release/build-manifest.json for CI and local builds.

Usage: python scripts/make_manifest.py
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "release"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    if not RELEASE.is_dir():
        print("release/ does not exist. Run 'npm run dist' first.", file=sys.stderr)
        return 1
    package = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    files = [
        RELEASE / "ZENIQ-WebSec-Studio-Setup.exe",
        RELEASE / "ZENIQ-WebSec-Studio-Portable.exe",
        ROOT / "dist-backend" / "zeniq-backend.exe",
    ]
    present = [p for p in files if p.is_file()]
    if not present:
        print("No build artifacts found in release/.", file=sys.stderr)
        return 1

    lines = []
    artifacts = []
    for p in present:
        digest = sha256_file(p)
        rel = p.relative_to(ROOT).as_posix()
        lines.append(f"{digest}  {rel}")
        artifacts.append({"path": rel, "size": p.stat().st_size, "sha256": digest})

    (RELEASE / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    git_commit = os.environ.get("GITHUB_SHA", "")
    if not git_commit:
        try:
            git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True).strip()
        except Exception:  # noqa: BLE001
            git_commit = ""

    manifest = {
        "name": package.get("productName", "ZENIQ WebSec Studio"),
        "version": package.get("version", "1.0.0"),
        "build_time_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": git_commit,
        "build_host": f"{platform.system()} {platform.release()} {platform.machine()}",
        "python": platform.python_version(),
        "electron": package.get("devDependencies", {}).get("electron", ""),
        "signing": {
            "signed": bool(os.environ.get("CSC_LINK")),
            "note": "Unsigned build unless a code-signing certificate (CSC_LINK / CSC_KEY_PASSWORD) is configured in CI secrets.",
        },
        "artifacts": artifacts,
        "checksums_file": "release/SHA256SUMS.txt",
        "limitations": [
            "Windows 10/11 x64 build; not executed on a physical Windows desktop in this build environment.",
            "Installer and portable executables are unsigned unless signing secrets are provided.",
        ],
    }
    (RELEASE / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Wrote release/SHA256SUMS.txt and release/build-manifest.json")
    for a in artifacts:
        print(f"  {a['sha256']}  {a['path']}  ({a['size']} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
