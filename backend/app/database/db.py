"""SQLite engine, sessions, initialization, backup and restore."""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from ..core import config
from .models import Base

_engine = None
_SessionLocal = None

SCHEMA_VERSION = 1


def _make_engine(db_file: str | None = None):
    path = db_file or str(config.db_path())
    engine = create_engine(
        f"sqlite:///{path}",
        connect_args={"check_same_thread": False, "timeout": 30},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_conn, _record):  # pragma: no cover - pragma glue
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()

    return engine


def get_engine():
    global _engine
    if _engine is None:
        _engine = _make_engine()
    return _engine


def SessionLocal():
    global _SessionLocal
    if _SessionLocal is None:
        _SessionLocal = sessionmaker(bind=get_engine(), expire_on_commit=False, future=True)
    return _SessionLocal()


def reset_engine() -> None:
    """Used by tests when the data directory changes."""
    global _engine, _SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionLocal = None


def init_db() -> None:
    engine = get_engine()
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT)"))
        existing = conn.execute(text("SELECT value FROM schema_meta WHERE key='version'")).fetchone()
        if existing is None:
            conn.execute(
                text("INSERT INTO schema_meta(key, value) VALUES('version', :v)"),
                {"v": str(SCHEMA_VERSION)},
            )


def get_db() -> Generator:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def backup_db(dest: str) -> str:
    """Consistent online backup using SQLite's backup API."""
    src = sqlite3.connect(str(config.db_path()))
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return dest


def restore_db(src: str) -> None:
    """Replace the live database with a backup. Caller must handle process state."""
    src_conn = sqlite3.connect(src)
    try:
        dst = sqlite3.connect(str(config.db_path()))
        try:
            src_conn.backup(dst)
        finally:
            dst.close()
    finally:
        src_conn.close()
    reset_engine()
    init_db()


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
