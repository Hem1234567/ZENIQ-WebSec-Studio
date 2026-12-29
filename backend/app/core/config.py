"""Central configuration and path handling for the ZENIQ backend."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

APP_NAME = "ZENIQ WebSec Studio"
APP_SHORT = "ZENIQ"
VERSION = "1.0.0"

DEFAULT_PORT = 8765


def data_dir() -> Path:
    override = os.environ.get("ZENIQ_DATA_DIR")
    if override:
        p = Path(override)
    elif os.environ.get("ZENIQ_PORTABLE_DIR"):
        p = Path(os.environ["ZENIQ_PORTABLE_DIR"]) / "ZENIQ-Data"
    else:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
        p = Path(base) / "ZENIQ-WebSec-Studio"
    p.mkdir(parents=True, exist_ok=True)
    return p


def evidence_dir() -> Path:
    p = data_dir() / "evidence"
    p.mkdir(parents=True, exist_ok=True)
    return p


def reports_dir() -> Path:
    p = data_dir() / "reports"
    p.mkdir(parents=True, exist_ok=True)
    return p


def fixtures_dir() -> Path:
    """Bundled isolated local fixtures used by tests and demos."""
    import sys

    here = Path(__file__).resolve().parents[3]
    frozen = getattr(sys, "frozen", False)
    exe_dir = Path(sys.executable).resolve().parent if frozen else here
    for candidate in (
        exe_dir.parent / "fixtures",
        exe_dir.parent / "resources" / "fixtures",
        Path(getattr(sys, "_MEIPASS", here)) / "resources" / "fixtures",
        here / "resources" / "fixtures",
        here.parent / "resources" / "fixtures",
    ):
        if candidate.exists():
            return candidate
    p = data_dir() / "fixtures"
    p.mkdir(parents=True, exist_ok=True)
    return p


def db_path() -> Path:
    return data_dir() / "zeniq.db"


def exports_dir() -> Path:
    p = data_dir() / "exports"
    p.mkdir(parents=True, exist_ok=True)
    return p


def backend_port() -> int:
    try:
        return int(os.environ.get("ZENIQ_PORT", DEFAULT_PORT))
    except ValueError:
        return DEFAULT_PORT


def auth_token() -> str:
    """Local access token. Env override wins; otherwise persisted in the data dir."""
    env = os.environ.get("ZENIQ_AUTH_TOKEN")
    if env:
        return env
    token_file = data_dir() / "local_token"
    if token_file.exists():
        value = token_file.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = secrets.token_urlsafe(32)
    token_file.write_text(value, encoding="utf-8")
    return value


def dev_no_auth() -> bool:
    """Only for explicit local browser development (never set by Electron)."""
    return os.environ.get("ZENIQ_DEV_NO_AUTH") == "1"


def max_evidence_bytes() -> int:
    try:
        return int(os.environ.get("ZENIQ_MAX_EVIDENCE_MB", "200")) * 1024 * 1024
    except ValueError:
        return 200 * 1024 * 1024
