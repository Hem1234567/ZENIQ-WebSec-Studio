"""Build dist-backend/zeniq-backend.exe with PyInstaller.

Usage:  python scripts/build_backend.py
Output: dist-backend/zeniq-backend.exe
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
DIST = ROOT / "dist-backend"
WORK = ROOT / "build" / "backend-work"
SPEC = ROOT / "build" / "pyinstaller"


def main() -> int:
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is not installed. Run: python -m pip install pyinstaller", file=sys.stderr)
        return 1

    entry = BACKEND / "pyinstaller_entry.py"
    if not entry.is_file():
        print(f"Missing entry point: {entry}", file=sys.stderr)
        return 1

    DIST.mkdir(parents=True, exist_ok=True)
    SPEC.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)

    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--console",
        "--name", "zeniq-backend",
        "--distpath", str(DIST),
        "--workpath", str(WORK),
        "--specpath", str(SPEC),
        "--paths", str(BACKEND),
        "--hidden-import", "uvicorn.logging",
        "--hidden-import", "uvicorn.loops.auto",
        "--hidden-import", "uvicorn.loops.asyncio",
        "--hidden-import", "uvicorn.protocols.http.auto",
        "--hidden-import", "uvicorn.protocols.http.h11_impl",
        "--hidden-import", "uvicorn.protocols.websockets.auto",
        "--hidden-import", "uvicorn.protocols.websockets.websockets_impl",
        "--hidden-import", "uvicorn.protocols.websockets.wsproto_impl",
        "--hidden-import", "uvicorn.lifespan.on",
        "--hidden-import", "uvicorn.lifespan.off",
        "--hidden-import", "websockets.legacy.server",
        "--hidden-import", "websockets.legacy.auth",
        "--hidden-import", "dns.asyncresolver",
        "--hidden-import", "dns.resolver",
        "--hidden-import", "dns.rdatatype",
        "--hidden-import", "dns.reversename",
        "--collect-submodules", "uvicorn",
        "--collect-submodules", "dns",
        "--collect-submodules", "sqlalchemy.dialects.sqlite",
        "--collect-data", "reportlab",
        "--collect-data", "certifi",
        "--exclude-module", "tkinter",
        "--exclude-module", "pytest",
        "--exclude-module", "matplotlib",
        "--exclude-module", "numpy",
        str(entry),
    ]
    print("Running:", " ".join(args))
    result = subprocess.run(args, cwd=str(ROOT))
    if result.returncode != 0:
        print("PyInstaller failed.", file=sys.stderr)
        return result.returncode

    exe = DIST / "zeniq-backend.exe"
    if not exe.is_file():
        print(f"Build finished but {exe} was not produced.", file=sys.stderr)
        return 1
    size_mb = exe.stat().st_size / (1024 * 1024)
    print(f"Built {exe} ({size_mb:.1f} MB)")
    # Keep the dist folder clean: onefile build produces only the exe.
    leftover = DIST / "zeniq-backend"
    if leftover.is_dir():
        shutil.rmtree(leftover, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
