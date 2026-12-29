"""PyInstaller entry point for the frozen ZENIQ backend (zeniq-backend.exe).

The backend reads ZENIQ_PORT, ZENIQ_AUTH_TOKEN, ZENIQ_DATA_DIR and
ZENIQ_PORTABLE_DIR from the environment (set by the Electron main process).
"""
from __future__ import annotations

import multiprocessing
import os
import sys


def main() -> None:
    multiprocessing.freeze_support()
    # Make sure the package next to this entry point is importable in dev runs.
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    from app.main import run

    run()


if __name__ == "__main__":
    main()
