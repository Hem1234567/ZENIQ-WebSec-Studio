"""Core API routes: health, dashboard, projects, evidence, tools, settings, jobs."""
from __future__ import annotations

import asyncio
import ctypes
import os
import platform
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..core import config
from ..database import db as dbmod
from ..database.db import get_db
from ..database.models import (
    AIProvider,
    ApplicationSetting,
    AuditLog,
    CTFChallenge,
    CheckCoverage,
    Evidence,
    FindingEvidenceLink,
    ForensicCase,
    JobEvent,
    JobStage,
    Project,
    Report,
    ScanJob,
    ScanResult,
    Target,
    Tool,
    Vulnerability,
)
from ..jobs.manager import manager, recover_interrupted
from ..services import tools as toolsvc
from ..services import evidence as evsvc
from .deps import (
    coverage_to_dict,
    evidence_to_dict,
    finding_to_dict,
    job_to_dict,
    project_to_dict,
    report_to_dict,
    require_auth,
    stage_to_dict,
)
from .schemas import BackupRestoreIn, EvidencePathIn, EvidenceUploadMeta, ProjectIn, SettingsUpdate, TargetIn

router = APIRouter(dependencies=[Depends(require_auth)])

DEFAULT_SETTINGS: dict[str, Any] = {
    "general": {
        "language": "en", "theme": "dark", "startup_behavior": "dashboard", "notifications": True,
        "default_export_dir": "", "default_profile": "standard", "default_project_id": None,
    },
    "appearance": {"accent": "#36B9F5", "font_size": 14, "density": "comfortable"},
    "backend": {"port": config.backend_port(), "startup_timeout": 30},
    "tools": {"max_concurrent_jobs": 3},
    "ai": {"privacy_mode": True, "redact": True, "local_only": False},
    "security": {
        "scope_defaults": {"max_requests": 5, "timeout_s": 10.0, "max_response_bytes": 524288, "max_redirects": 3},
        "ordinary_retrieval_consent": False, "fixture_mode": False, "import_only_policy": True,
        "evidence_max_mb": int(config.max_evidence_bytes() // (1024 * 1024)), "audit_logging": True,
    },
    "storage": {"data_dir": str(config.data_dir())},
}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _memory_info() -> dict[str, Any]:
    try:
        import psutil  # type: ignore

        vm = psutil.virtual_memory()
        proc = psutil.Process(os.getpid())
        return {"total_mb": round(vm.total / 1048576, 1), "available_mb": round(vm.available / 1048576, 1),
                "used_percent": vm.percent, "process_mb": round(proc.memory_info().rss / 1048576, 1),
                "cpu_percent": psutil.cpu_percent(interval=None)}
    except Exception:  # noqa: BLE001 - optional dependency
        pass
    out: dict[str, Any] = {"total_mb": None, "available_mb": None, "used_percent": None, "process_mb": None, "cpu_percent": None}
    if sys.platform == "win32":
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                out["total_mb"] = round(stat.ullTotalPhys / 1048576, 1)
                out["available_mb"] = round(stat.ullAvailPhys / 1048576, 1)
                out["used_percent"] = float(stat.dwMemoryLoad)

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                out["process_mb"] = round(pmc.WorkingSetSize / 1048576, 1)
        except Exception:  # noqa: BLE001
            pass
    return out


# ---------------------------------------------------------------------------
# Health and system
# ---------------------------------------------------------------------------

@router.get("/system/info")
def system_health(db: Session = Depends(get_db)) -> dict[str, Any]:
    db_ok = True
    try:
        db.execute(func.count(Project.id).select())
    except Exception:  # noqa: BLE001
        db_ok = False
    tools = db.query(Tool).all()
    return {
        "status": "ok" if db_ok else "degraded",
        "app": config.APP_NAME,
        "version": config.VERSION,
        "auth_required": not config.dev_no_auth(),
        "data_dir": str(config.data_dir()),
        "db_ok": db_ok,
        "db_path": str(config.db_path()),
        "active_jobs": manager.active_count(),
        "tools_installed": sum(1 for t in tools if t.installed),
        "tools_total": len(tools),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "started_interrupted_jobs": db.query(ScanJob).filter(ScanJob.status == "interrupted").count(),
    }


@router.get("/system/status")
def system_status(db: Session = Depends(get_db)) -> dict[str, Any]:
    mem = _memory_info()
    tools = db.query(Tool).all()
    return {
        "backend": "connected",
        "db": "connected" if db else "unknown",
        "active_jobs": manager.active_count(),
        "max_concurrent_jobs": manager.semaphore_limit or 3,
        "tools_installed": sum(1 for t in tools if t.installed),
        "tools_total": len(tools),
        "tools_missing": [t.name for t in tools if not t.installed and t.integration in ("executable", "optional")],
        "memory": mem,
        "version": config.VERSION,
        "data_dir": str(config.data_dir()),
    }


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db)) -> dict[str, Any]:
    jobs = db.query(ScanJob).all()
    status_counts: dict[str, int] = {}
    for j in jobs:
        status_counts[j.status] = status_counts.get(j.status, 0) + 1
    findings = db.query(Vulnerability).all()
    sev_counts: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0, "Unknown": 0}
    state_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        state_counts[f.validation_state] = state_counts.get(f.validation_state, 0) + 1
    tools = db.query(Tool).all()

    # Activity for the last 14 days
    today = _now().date()
    days = [(today - timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    activity = {d: {"date": d, "total": 0, "completed": 0, "failed": 0} for d in days}
    for j in jobs:
        if j.created_at and j.created_at.date().isoformat() in activity:
            row = activity[j.created_at.date().isoformat()]
            row["total"] += 1
            if j.status in ("completed", "completed_with_warnings"):
                row["completed"] += 1
            elif j.status in ("failed", "interrupted"):
                row["failed"] += 1

    cov_counts: dict[str, int] = {}
    for c in db.query(CheckCoverage).all():
        cov_counts[c.status] = cov_counts.get(c.status, 0) + 1

    completed = status_counts.get("completed", 0) + status_counts.get("completed_with_warnings", 0)
    attempted = completed + status_counts.get("failed", 0) + status_counts.get("cancelled", 0)
    active_jobs = [job_to_dict(j) for j in jobs if j.status in ("queued", "running", "paused")]
    return {
        "stats": {
            "total_jobs": len(jobs),
            "completed_jobs": status_counts.get("completed", 0),
            "completed_with_warnings": status_counts.get("completed_with_warnings", 0),
            "failed_jobs": status_counts.get("failed", 0),
            "cancelled_jobs": status_counts.get("cancelled", 0),
            "running_jobs": status_counts.get("running", 0) + status_counts.get("queued", 0),
            "interrupted_jobs": status_counts.get("interrupted", 0),
            "total_findings": len(findings),
            "severity": sev_counts,
            "finding_states": state_counts,
            "tools_installed": sum(1 for t in tools if t.installed),
            "tools_total": len(tools),
            "evidence_count": db.query(Evidence).count(),
            "project_count": db.query(Project).count(),
            "completion_rate": round(completed / attempted * 100, 1) if attempted else None,
            "coverage": cov_counts,
            "last_job_coverage": _last_job_coverage(db),
        },
        "activity": list(activity.values()),
        "active_jobs": active_jobs,
        "recent_projects": [project_to_dict(p) for p in db.query(Project).order_by(Project.updated_at.desc()).limit(5)],
        "recent_targets": [
            {"id": t.id, "url": t.url, "project_id": t.project_id, "created_at": t.created_at.isoformat() if t.created_at else None}
            for t in db.query(Target).order_by(Target.id.desc()).limit(5)
        ] or [{"id": None, "url": j.target, "project_id": j.project_id, "created_at": j.created_at.isoformat() if j.created_at else None} for j in jobs[:5]],
        "recent_challenges": [
            {"id": c.id, "name": c.name, "category": c.category, "status": c.status}
            for c in db.query(CTFChallenge).order_by(CTFChallenge.id.desc()).limit(5)
        ],
        "recent_cases": [
            {"id": c.id, "name": c.name, "case_number": c.case_number, "status": c.status}
            for c in db.query(ForensicCase).order_by(ForensicCase.id.desc()).limit(5)
        ],
        "recent_reports": [report_to_dict(r) for r in db.query(Report).order_by(Report.id.desc()).limit(5)],
        "recent_activity": [
            {"id": a.id, "ts": a.ts.isoformat() if a.ts else None, "action": a.action, "target": a.target}
            for a in db.query(AuditLog).order_by(AuditLog.id.desc()).limit(12)
        ],
        "tool_health": [
            {"name": t.name, "category": t.category, "integration": t.integration, "installed": t.installed, "version": t.version, "last_error": t.last_error}
            for t in tools
        ],
    }


def _last_job_coverage(db: Session) -> dict[str, Any] | None:
    job = db.query(ScanJob).filter(ScanJob.module == "auto_analyzer").order_by(ScanJob.created_at.desc()).first()
    if job is None:
        return None
    rows = db.query(CheckCoverage).filter(CheckCoverage.job_id == job.id).all()
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1
    return {"job_id": job.id, "target": job.target, "status": job.status, "counts": counts, "total": len(rows)}


# ---------------------------------------------------------------------------
# Projects and targets
# ---------------------------------------------------------------------------

@router.get("/projects")
def list_projects(db: Session = Depends(get_db), q: str = "") -> list[dict[str, Any]]:
    query = db.query(Project)
    if q:
        query = query.filter(Project.name.ilike(f"%{q}%"))
    out = []
    for p in query.order_by(Project.updated_at.desc()).all():
        d = project_to_dict(p)
        d["finding_count"] = db.query(Vulnerability).filter(Vulnerability.project_id == p.id).count()
        d["evidence_count"] = db.query(Evidence).filter(Evidence.project_id == p.id).count()
        d["job_count"] = db.query(ScanJob).filter(ScanJob.project_id == p.id).count()
        d["target_count"] = db.query(Target).filter(Target.project_id == p.id).count()
        out.append(d)
    return out


@router.post("/projects", status_code=201)
def create_project(body: ProjectIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    p = Project(name=body.name.strip(), description=body.description, category=body.category or "General")
    db.add(p)
    db.flush()
    db.add(AuditLog(action="project.create", target=str(p.id), detail={"name": p.name}))
    db.commit()
    return project_to_dict(p)


@router.get("/projects/{project_id}")
def get_project(project_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    p = db.get(Project, project_id)
    if p is None:
        raise HTTPException(404, "Project not found.")
    out = project_to_dict(p)
    out["targets"] = [{"id": t.id, "url": t.url, "host": t.host, "notes": t.notes, "created_at": t.created_at.isoformat() if t.created_at else None}
                      for t in db.query(Target).filter(Target.project_id == project_id).order_by(Target.id.desc()).all()]
    out["findings"] = [finding_to_dict(f) for f in db.query(Vulnerability).filter(Vulnerability.project_id == project_id).order_by(Vulnerability.id.desc()).limit(200)]
    out["evidence"] = [evidence_to_dict(e) for e in db.query(Evidence).filter(Evidence.project_id == project_id).order_by(Evidence.id.desc()).limit(200)]
    out["jobs"] = [job_to_dict(j) for j in db.query(ScanJob).filter(ScanJob.project_id == project_id).order_by(ScanJob.created_at.desc()).limit(50)]
    out["reports"] = [report_to_dict(r) for r in db.query(Report).filter(Report.project_id == project_id).order_by(Report.id.desc()).limit(50)]
    return out


@router.put("/projects/{project_id}")
def update_project(project_id: int, body: ProjectIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    p = db.get(Project, project_id)
    if p is None:
        raise HTTPException(404, "Project not found.")
    p.name, p.description, p.category = body.name.strip(), body.description, body.category or "General"
    db.add(AuditLog(action="project.update", target=str(p.id)))
    db.commit()
    return project_to_dict(p)


@router.delete("/projects/{project_id}")
def delete_project(project_id: int, db: Session = Depends(get_db), confirm: bool = Query(False)) -> dict[str, Any]:
    p = db.get(Project, project_id)
    if p is None:
        raise HTTPException(404, "Project not found.")
    if not confirm:
        raise HTTPException(400, "Deletion requires confirm=true. Evidence files are preserved.")
    db.query(Target).filter(Target.project_id == project_id).delete()
    db.query(Vulnerability).filter(Vulnerability.project_id == project_id).delete()
    db.query(Evidence).filter(Evidence.project_id == project_id).update({"project_id": None})
    db.query(ScanJob).filter(ScanJob.project_id == project_id).update({"project_id": None})
    db.query(Report).filter(Report.project_id == project_id).update({"project_id": None})
    db.delete(p)
    db.add(AuditLog(action="project.delete", target=str(project_id)))
    db.commit()
    return {"deleted": True}


@router.get("/projects/{project_id}/export")
def export_project(project_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    p = db.get(Project, project_id)
    if p is None:
        raise HTTPException(404, "Project not found.")
    data = {
        "format": "zeniq-project-v1",
        "exported_at": _now().isoformat(),
        "project": project_to_dict(p),
        "targets": [{"url": t.url, "host": t.host, "notes": t.notes} for t in db.query(Target).filter(Target.project_id == project_id)],
        "findings": [finding_to_dict(f) for f in db.query(Vulnerability).filter(Vulnerability.project_id == project_id)],
        "evidence": [evidence_to_dict(e) for e in db.query(Evidence).filter(Evidence.project_id == project_id)],
        "reports": [report_to_dict(r) for r in db.query(Report).filter(Report.project_id == project_id)],
        "jobs": [job_to_dict(j) for j in db.query(ScanJob).filter(ScanJob.project_id == project_id)],
    }
    dest = config.exports_dir() / f"project-{project_id}-{_now().strftime('%Y%m%d-%H%M%S')}.json"
    dest.write_text(__import__("json").dumps(data, indent=2, default=str), encoding="utf-8")
    db.add(AuditLog(action="project.export", target=str(project_id), detail={"path": str(dest)}))
    db.commit()
    return {"path": str(dest), "filename": dest.name, "data": data}


@router.post("/projects/import", status_code=201)
def import_project(body: dict[str, Any] = Body(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    if body.get("format") != "zeniq-project-v1" or not isinstance(body.get("project"), dict):
        raise HTTPException(422, "Unsupported project bundle format.")
    src = body["project"]
    p = Project(name=f"{src.get('name', 'Imported project')} (imported)", description=src.get("description", ""), category=src.get("category", "General"))
    db.add(p)
    db.flush()
    for t in body.get("targets", []):
        if isinstance(t, dict) and t.get("url"):
            db.add(Target(project_id=p.id, url=str(t["url"])[:2000], host=str(t.get("host", ""))[:300], notes=str(t.get("notes", ""))))
    for f in body.get("findings", [])[:1000]:
        if isinstance(f, dict) and f.get("title"):
            db.add(Vulnerability(project_id=p.id, title=str(f["title"])[:400], category=str(f.get("category", "")), severity=str(f.get("severity", "Unknown")),
                                 confidence=str(f.get("confidence", "Low")), affected=str(f.get("affected", ""))[:2000], parameter=str(f.get("parameter", "")),
                                 source=f"imported project: {str(f.get('source', ''))[:120]}", description=str(f.get("description", "")),
                                 remediation=str(f.get("remediation", "")), references=f.get("references") or [], cwe=str(f.get("cwe", "")),
                                 owasp=str(f.get("owasp", "")), validation_state="Imported/Unverified"))
    db.add(AuditLog(action="project.import", target=str(p.id)))
    db.commit()
    return project_to_dict(p)


@router.post("/projects/{project_id}/targets", status_code=201)
def add_target(project_id: int, body: TargetIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    if db.get(Project, project_id) is None:
        raise HTTPException(404, "Project not found.")
    from urllib.parse import urlsplit

    t = Target(project_id=project_id, url=body.url.strip()[:2000], host=(urlsplit(body.url).hostname or "").lower(), notes=body.notes)
    db.add(t)
    db.commit()
    return {"id": t.id, "project_id": t.project_id, "url": t.url, "host": t.host, "notes": t.notes, "created_at": t.created_at.isoformat() if t.created_at else None}


@router.delete("/targets/{target_id}")
def delete_target(target_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    t = db.get(Target, target_id)
    if t is None:
        raise HTTPException(404, "Target not found.")
    db.delete(t)
    db.commit()
    return {"deleted": True}


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@router.post("/evidence/upload", status_code=201)
async def upload_evidence(
    file: UploadFile = File(...),
    project_id: str | None = Form(None),
    case_id: str | None = Form(None),
    challenge_id: str | None = Form(None),
    category: str = Form("General"),
    notes: str = Form(""),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    data = await file.read()
    if len(data) > config.max_evidence_bytes():
        raise HTTPException(413, "File exceeds the configured evidence size limit.")
    if not data and not file.filename:
        raise HTTPException(422, "Empty upload.")

    def work() -> Evidence:
        d = dbmod.SessionLocal()
        try:
            ev = evsvc.add_evidence(
                d, filename=file.filename or "evidence.bin", content=data,
                project_id=int(project_id) if project_id else None,
                case_id=int(case_id) if case_id else None,
                challenge_id=int(challenge_id) if challenge_id else None,
                category=category or "General", source="user_upload", notes=notes,
            )
            return ev
        finally:
            d.close()

    ev = await asyncio.to_thread(work)
    return evidence_to_dict(ev)


@router.post("/evidence/import-path", status_code=201)
def import_evidence_path(body: EvidencePathIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    p = Path(body.path)
    if not p.is_file():
        raise HTTPException(404, "Source file not found.")
    try:
        ev = evsvc.add_evidence(
            db, filename=p.name, source_path=str(p), project_id=body.project_id, case_id=body.case_id,
            challenge_id=body.challenge_id, category=body.category or "General", source="user_path_import", notes=body.notes,
        )
    except ValueError as exc:
        raise HTTPException(413, str(exc)) from exc
    return evidence_to_dict(ev)


@router.get("/evidence")
def list_evidence(
    project_id: int | None = None, case_id: int | None = None, challenge_id: int | None = None,
    q: str = "", db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    query = db.query(Evidence)
    if project_id is not None:
        query = query.filter(Evidence.project_id == project_id)
    if case_id is not None:
        query = query.filter(Evidence.case_id == case_id)
    if challenge_id is not None:
        query = query.filter(Evidence.challenge_id == challenge_id)
    if q:
        query = query.filter(Evidence.filename.ilike(f"%{q}%"))
    return [evidence_to_dict(e) for e in query.order_by(Evidence.id.desc()).limit(500)]


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ev = db.get(Evidence, evidence_id)
    if ev is None:
        raise HTTPException(404, "Evidence not found.")
    out = evidence_to_dict(ev)
    out["integrity"] = evsvc.verify_integrity(ev)
    return out


@router.post("/evidence/{evidence_id}/analyze")
async def analyze_evidence(evidence_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ev = db.get(Evidence, evidence_id)
    if ev is None:
        raise HTTPException(404, "Evidence not found.")

    def work() -> dict[str, Any]:
        result = forensics_analyze(ev)
        d = dbmod.SessionLocal()
        try:
            d.add(ScanResult(job_id=None, project_id=ev.project_id, kind="file_analysis", data={"evidence_id": ev.id, **result}))
            d.commit()
        finally:
            d.close()
        return result

    try:
        return await asyncio.to_thread(work)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(422, f"Analysis failed: {type(exc).__name__}: {exc}") from exc


def forensics_analyze(ev: Evidence) -> dict[str, Any]:
    from ..services import forensics

    return forensics.analyze_file(ev.stored_path, original_name=ev.filename)


@router.get("/evidence/{evidence_id}/integrity")
def evidence_integrity(evidence_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    ev = db.get(Evidence, evidence_id)
    if ev is None:
        raise HTTPException(404, "Evidence not found.")
    return evsvc.verify_integrity(ev)


@router.get("/evidence/{evidence_id}/preview")
def evidence_preview(evidence_id: int, db: Session = Depends(get_db), limit: int = Query(20000, ge=100, le=200000)) -> dict[str, Any]:
    ev = db.get(Evidence, evidence_id)
    if ev is None:
        raise HTTPException(404, "Evidence not found.")
    p = Path(ev.stored_path)
    if not p.is_file():
        raise HTTPException(404, "Stored evidence file is missing.")
    raw = p.read_bytes()[: limit + 1]
    is_text = b"\x00" not in raw[:4096]
    return {
        "evidence_id": ev.id, "filename": ev.filename, "is_text": is_text,
        "truncated": len(raw) > limit,
        "text": raw[:limit].decode("utf-8", "replace") if is_text else "",
        "hex": __import__("app.services.forensics", fromlist=["x"])._to_hexdump_bytes(raw[:256]) if not is_text else "",
    }


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@router.get("/tools")
def list_tools(db: Session = Depends(get_db), refresh: bool = Query(False)) -> list[dict[str, Any]]:
    if refresh:
        return toolsvc.sync_and_check_all(db)
    toolsvc._seed_registry(db)
    return [toolsvc.serialize_tool(t) for t in db.query(Tool).order_by(Tool.id).all()]


@router.post("/tools/refresh")
def refresh_tools(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return toolsvc.sync_and_check_all(db)


@router.post("/tools/{name}/path")
def set_tool_path(name: str, body: dict[str, str] = Body(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    path = (body.get("path") or "").strip()
    if not path or not Path(path).is_file():
        raise HTTPException(422, "Executable path does not exist.")
    try:
        return toolsvc.set_tool_path(db, name, path)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc


@router.get("/tools/{name}/health")
def tool_health(name: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    tool = toolsvc.find_tool(db, name)
    if tool is None:
        raise HTTPException(404, "Unknown tool.")
    health = toolsvc.check_health(db, tool)
    return toolsvc.serialize_tool(tool, health)


# ---------------------------------------------------------------------------
# Settings, backup, audit
# ---------------------------------------------------------------------------

def _stored_settings(db: Session) -> dict[str, Any]:
    out = {}
    for row in db.query(ApplicationSetting).all():
        out[row.key] = row.value
    return out


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
    merged = {k: dict(v) for k, v in DEFAULT_SETTINGS.items()}
    for k, v in _stored_settings(db).items():
        if k in merged and isinstance(v, dict):
            merged[k].update(v)
        else:
            merged[k] = v
    return merged


@router.put("/settings")
def update_settings(body: SettingsUpdate, db: Session = Depends(get_db)) -> dict[str, Any]:
    for key, value in body.settings.items():
        if key not in DEFAULT_SETTINGS and key != "custom":
            continue
        if key != "custom" and not isinstance(value, dict):
            raise HTTPException(422, f"Setting section '{key}' must be an object.")
        row = db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first()
        merged_val = dict(DEFAULT_SETTINGS.get(key, {}))
        if row is not None and isinstance(row.value, dict):
            merged_val.update(row.value)
        if isinstance(value, dict):
            merged_val.update(value)
        else:
            merged_val = value
        if row is None:
            db.add(ApplicationSetting(key=key, value=merged_val))
        else:
            row.value = merged_val
    db.add(AuditLog(action="settings.update", target="settings", detail={"keys": list(body.settings.keys())}))
    db.commit()
    return get_settings(db)


@router.post("/settings/backup")
def backup_database(db: Session = Depends(get_db)) -> dict[str, Any]:
    dest = config.exports_dir() / f"zeniq-backup-{_now().strftime('%Y%m%d-%H%M%S')}.db"
    dbmod.backup_db(str(dest))
    db.add(AuditLog(action="settings.backup", detail={"path": str(dest)}))
    db.commit()
    return {"path": str(dest), "filename": dest.name, "size": dest.stat().st_size}


@router.post("/settings/restore")
def restore_database(body: BackupRestoreIn, db: Session = Depends(get_db)) -> dict[str, Any]:
    src = Path(body.path)
    if not src.is_file():
        raise HTTPException(404, "Backup file not found.")
    try:
        conn = sqlite3.connect(str(src))
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise HTTPException(422, f"Backup file is not a valid SQLite database: {exc}") from exc
    if "projects" not in tables:
        raise HTTPException(422, "Backup file is not a ZENIQ database.")
    if manager.active_count() > 0:
        raise HTTPException(409, "Cancel active jobs before restoring a backup.")
    safety = config.exports_dir() / f"pre-restore-{_now().strftime('%Y%m%d-%H%M%S')}.db"
    dbmod.backup_db(str(safety))
    dbmod.restore_db(str(src))
    return {"restored": True, "safety_backup": str(safety)}


@router.get("/audit")
def list_audit(db: Session = Depends(get_db), limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    return [
        {"id": a.id, "ts": a.ts.isoformat() if a.ts else None, "actor": a.actor, "action": a.action, "target": a.target, "detail": a.detail or {}}
        for a in db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    ]


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

@router.get("/jobs")
def list_jobs(db: Session = Depends(get_db), module: str = "", status: str = "", limit: int = Query(50, ge=1, le=200)) -> list[dict[str, Any]]:
    q = db.query(ScanJob)
    if module:
        q = q.filter(ScanJob.module == module)
    if status:
        q = q.filter(ScanJob.status == status)
    return [job_to_dict(j) for j in q.order_by(ScanJob.created_at.desc()).limit(limit).all()]


@router.get("/jobs/{job_id}")
def get_job(job_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    out = job_to_dict(job)
    out["stages"] = [stage_to_dict(s) for s in db.query(JobStage).filter(JobStage.job_id == job_id).order_by(JobStage.stage_no).all()]
    out["events"] = [
        {"seq": e.seq, "stage": e.stage, "event_type": e.event_type, "status": e.status, "progress": e.progress,
         "message": e.message, "ts": e.ts.isoformat() if e.ts else None}
        for e in db.query(JobEvent).filter(JobEvent.job_id == job_id).order_by(JobEvent.seq.asc()).limit(500).all()
    ]
    out["active"] = job_id in manager.contexts
    return out


@router.get("/jobs/{job_id}/events")
def job_events(job_id: str, after_seq: int = 0, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.query(JobEvent).filter(JobEvent.job_id == job_id, JobEvent.seq > after_seq).order_by(JobEvent.seq.asc()).limit(1000).all()
    return [{"seq": e.seq, "stage": e.stage, "event_type": e.event_type, "status": e.status, "progress": e.progress,
             "message": e.message, "ts": e.ts.isoformat() if e.ts else None} for e in rows]


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    if job_id not in manager.contexts or job.status in ("completed", "completed_with_warnings", "failed", "cancelled", "interrupted"):
        raise HTTPException(409, f"Job is not active (status: {job.status}).")
    ok = manager.cancel(job_id)
    return {"cancelled": ok, "job_id": job_id}


@router.post("/jobs/emergency-stop")
def emergency_stop() -> dict[str, Any]:
    count = manager.emergency_stop()
    return {"cancelled_jobs": count}


@router.get("/jobs/{job_id}/output")
def job_output(job_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    job = db.get(ScanJob, job_id)
    if job is None:
        raise HTTPException(404, "Job not found.")
    return {"job_id": job_id, "status": job.status, "output": job.output or ""}


# ---------------------------------------------------------------------------
# Global search
# ---------------------------------------------------------------------------

@router.get("/search")
def global_search(q: str = Query(..., min_length=2), db: Session = Depends(get_db)) -> dict[str, Any]:
    like = f"%{q}%"
    return {
        "projects": [{"id": p.id, "name": p.name} for p in db.query(Project).filter(Project.name.ilike(like)).limit(10)],
        "findings": [{"id": f.id, "title": f.title, "severity": f.severity, "job_id": f.job_id}
                     for f in db.query(Vulnerability).filter(Vulnerability.title.ilike(like)).limit(10)],
        "evidence": [{"id": e.id, "filename": e.filename} for e in db.query(Evidence).filter(Evidence.filename.ilike(like)).limit(10)],
        "challenges": [{"id": c.id, "name": c.name} for c in db.query(CTFChallenge).filter(CTFChallenge.name.ilike(like)).limit(10)],
        "cases": [{"id": c.id, "name": c.name, "case_number": c.case_number} for c in db.query(ForensicCase).filter(ForensicCase.name.ilike(like)).limit(10)],
    }


# ---------------------------------------------------------------------------
# Jobs recovery helper (called at startup)
# ---------------------------------------------------------------------------

def startup_recovery() -> int:
    return recover_interrupted()
