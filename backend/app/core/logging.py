"""Logging setup and secret redaction helpers."""
from __future__ import annotations

import logging
import re
from typing import Any

SECRET_KEYS = re.compile(
    r"(pass(word)?|secret|token|api[_-]?key|authorization|cookie|set-cookie|session|credential)",
    re.IGNORECASE,
)
BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+")
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b")


def redact_value(value: Any, key: str = "") -> Any:
    if key and SECRET_KEYS.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, key) for v in value]
    if isinstance(value, str):
        value = BEARER.sub(r"\1[REDACTED]", value)
        value = JWT.sub("[REDACTED_JWT]", value)
        return value
    return value


def redact_text(text: str) -> str:
    text = BEARER.sub(r"\1[REDACTED]", text)
    text = JWT.sub("[REDACTED_JWT]", text)
    return text


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if SECRET_KEYS.search(k):
            if k.lower() == "set-cookie":
                # keep attribute names for passive review, drop values
                out[k] = re.sub(r"=[^;]*", "=[REDACTED]", v)
            else:
                out[k] = "[REDACTED]"
        else:
            out[k] = redact_text(str(v))
    return out


def setup_logging() -> None:
    import os
    from pathlib import Path

    from . import config

    handlers: list[logging.Handler] = [logging.StreamHandler()]
    try:
        log_file = Path(os.environ.get("ZENIQ_LOG_FILE") or (config.data_dir() / "logs" / "backend.log"))
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    except OSError:
        pass
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )
    logging.getLogger("zeniq").setLevel(logging.INFO)
