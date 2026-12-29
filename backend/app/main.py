"""ZENIQ WebSec Studio backend entry point.

Binds to loopback only. All /api routes except /api/system/health require the
local access token (X-ZENIQ-Token header) that Electron receives at startup.
"""
from __future__ import annotations

import asyncio
import os
import sys
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from .api import core_routes, module_routes
from .api.deps import check_token, require_auth
from .core import config
from .core.logging import setup_logging
from .database import db as dbmod
from .database.models import AssessmentProfile, AuditLog, Project, Tool
from .jobs.manager import manager, recover_interrupted
from .services import tools as toolsvc

setup_logging()

APP_DESCRIPTION = (
    "ZENIQ WebSec Studio backend: defensive web security assessment, Auto Web Analyzer, "
    "CTF study, digital forensics and passive network analysis. Loopback only."
)


def _seed(db) -> None:
    if db.query(AssessmentProfile).count() == 0:
        from .auto_analyzer.engine import PROFILES

        for key, cfg in PROFILES.items():
            db.add(AssessmentProfile(key=key, name=cfg["name"], description=cfg["description"], stages=cfg["stages"]))
    if db.query(Project).count() == 0 and db.query(AssessmentProfile).count() >= 0:
        existing = db.query(Project).first()
        if existing is None:
            db.add(Project(name="Default Project", description="Default workspace project. Rename or replace it.", category="General"))
    if db.query(Tool).count() == 0:
        toolsvc._seed_registry(db)
    db.add(AuditLog(action="backend.startup", detail={"version": config.VERSION, "data_dir": str(config.data_dir())}))
    db.commit()


def _startup_tools() -> None:
    db = dbmod.SessionLocal()
    try:
        toolsvc.sync_and_check_all(db)
    except Exception as exc:  # noqa: BLE001
        import logging

        logging.getLogger("zeniq").warning("Tool health sync failed: %s", exc)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    dbmod.init_db()
    db = dbmod.SessionLocal()
    try:
        _seed(db)
    finally:
        db.close()
    interrupted = recover_interrupted()
    if interrupted:
        import logging

        logging.getLogger("zeniq").info("Marked %s interrupted job(s) after restart.", interrupted)
    # Run optional tool health checks off the startup path
    asyncio.get_running_loop().run_in_executor(None, _startup_tools)
    yield
    await manager.shutdown()
    dbmod.reset_engine()


app = FastAPI(title=config.APP_NAME, version=config.VERSION, description=APP_DESCRIPTION, lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^(https?://(localhost|127\.0\.0\.1)(:\d+)?|file://|null)$",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(core_routes.router, prefix="/api")
app.include_router(module_routes.router, prefix="/api")


@app.get("/api/system/health")
def public_health() -> dict[str, Any]:
    """Unauthenticated liveness endpoint. It exposes no data."""
    return {"status": "ok", "app": config.APP_NAME, "version": config.VERSION, "auth_required": not config.dev_no_auth()}


@app.websocket("/ws")
async def websocket_events(ws: WebSocket) -> None:
    token = ws.query_params.get("token")
    if not check_token(token):
        await ws.close(code=4401)
        return
    await ws.accept()
    queue = manager.subscribe()
    try:
        await ws.send_json({"type": "hello", "version": config.VERSION, "active_jobs": manager.active_count()})
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=15.0)
                await ws.send_json({"type": "job_event", **event})
            except asyncio.TimeoutError:
                await ws.send_json({"type": "ping"})
    except (WebSocketDisconnect, RuntimeError, Exception):  # noqa: BLE001
        pass
    finally:
        manager.unsubscribe(queue)


def run() -> None:
    import uvicorn

    port = int(os.environ.get("ZENIQ_PORT", config.DEFAULT_PORT))
    # Pass the app object directly so frozen (PyInstaller) builds do not need import strings.
    # log_config=None keeps our root handlers so uvicorn output also reaches the backend log file.
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info", log_config=None, ws_ping_interval=20, ws_ping_timeout=20)


if __name__ == "__main__":
    run()
