"""Shared API dependencies and serializers."""
from __future__ import annotations

import secrets
from typing import Any

from fastapi import Header, HTTPException

from ..core import config
from ..database.models import (
    CheckCoverage,
    Evidence,
    ImportedReport,
    JobStage,
    Project,
    Report,
    ScanJob,
    Vulnerability,
)


def require_auth(x_zeniq_token: str | None = Header(default=None, alias="X-ZENIQ-Token")) -> None:
    if config.dev_no_auth():
        return
    expected = config.auth_token()
    if not x_zeniq_token or not secrets.compare_digest(x_zeniq_token, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing local access token.")


def check_token(token: str | None) -> bool:
    if config.dev_no_auth():
        return True
    return bool(token) and secrets.compare_digest(token, config.auth_token())


def job_to_dict(job: ScanJob) -> dict[str, Any]:
    return {
        "id": job.id, "project_id": job.project_id, "module": job.module, "job_kind": job.job_kind, "tool": job.tool,
        "target": job.target, "profile": job.profile, "status": job.status, "progress": job.progress,
        "error": job.error, "exit_code": job.exit_code,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "ended_at": job.ended_at.isoformat() if job.ended_at else None,
    }


def stage_to_dict(s: JobStage) -> dict[str, Any]:
    return {
        "id": s.id, "stage_no": s.stage_no, "key": s.key, "name": s.name, "status": s.status,
        "progress": s.progress, "message": s.message,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "ended_at": s.ended_at.isoformat() if s.ended_at else None,
        "data": s.data or {},
    }


def coverage_to_dict(c: CheckCoverage) -> dict[str, Any]:
    return {"check_key": c.check_key, "name": c.name, "stage": c.stage, "status": c.status, "reason": c.reason, "detail": c.detail or {}}


def finding_to_dict(f: Vulnerability, links: list | None = None) -> dict[str, Any]:
    out = {
        "id": f.id, "project_id": f.project_id, "job_id": f.job_id, "title": f.title, "category": f.category,
        "severity": f.severity, "confidence": f.confidence, "affected": f.affected, "parameter": f.parameter,
        "source": f.source, "description": f.description, "remediation": f.remediation, "references": f.references or [],
        "cwe": f.cwe, "owasp": f.owasp, "validation_state": f.validation_state,
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }
    if links is not None:
        out["evidence_links"] = [
            {"evidence_id": l.evidence_id, "evidence_ref": l.evidence_ref, "note": l.note} for l in links
        ]
    return out


def project_to_dict(p: Project) -> dict[str, Any]:
    return {
        "id": p.id, "name": p.name, "description": p.description, "category": p.category,
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


def evidence_to_dict(ev: Evidence) -> dict[str, Any]:
    return {
        "id": ev.id, "filename": ev.filename, "stored_path": ev.stored_path, "source_path": ev.source_path,
        "sha256": ev.sha256, "size": ev.size, "mime": ev.mime, "category": ev.category, "source": ev.source,
        "notes": ev.notes, "project_id": ev.project_id, "case_id": ev.case_id, "challenge_id": ev.challenge_id,
        "job_id": ev.job_id, "created_at": ev.created_at.isoformat() if ev.created_at else None,
    }


def report_to_dict(r: Report) -> dict[str, Any]:
    return {
        "id": r.id, "project_id": r.project_id, "job_id": r.job_id, "case_id": r.case_id, "challenge_id": r.challenge_id,
        "kind": r.kind, "fmt": r.fmt, "title": r.title, "filename": r.filename, "path": r.path,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


def imported_report_to_dict(r: ImportedReport) -> dict[str, Any]:
    return {"id": r.id, "filename": r.filename, "format": r.format, "sha256": r.sha256, "summary": r.summary or {},
            "imported_at": r.imported_at.isoformat() if r.imported_at else None}
