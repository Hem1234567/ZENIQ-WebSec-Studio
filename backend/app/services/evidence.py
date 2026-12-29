"""Central evidence store: imports, hashing, derived artifacts."""
from __future__ import annotations

import mimetypes
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ..core import config
from ..database.models import AuditLog, Evidence, EvidenceHash, ForensicCase, InvestigationTimeline
from . import forensics


def add_evidence(
    db: Session,
    *,
    filename: str,
    content: bytes | None = None,
    source_path: str | None = None,
    project_id: int | None = None,
    case_id: int | None = None,
    challenge_id: int | None = None,
    job_id: str | None = None,
    category: str = "General",
    source: str = "user_import",
    notes: str = "",
) -> Evidence:
    """Store a read-only copy of evidence with its hashes. Originals are never modified."""
    if source_path is not None:
        p = Path(source_path)
        if not p.is_file():
            raise FileNotFoundError("Evidence file not found.")
        if p.stat().st_size > config.max_evidence_bytes():
            raise ValueError("Evidence file exceeds the configured size limit.")
        safe = forensics.safe_filename(p.name)
        dest = config.evidence_dir() / f"{uuid.uuid4().hex[:12]}_{safe}"
        dest.write_bytes(p.read_bytes())
        filename = filename or p.name
        content_sha_source = dest
    elif content is not None:
        if len(content) > config.max_evidence_bytes():
            raise ValueError("Evidence content exceeds the configured size limit.")
        safe = forensics.safe_filename(filename or "evidence.bin")
        dest = config.evidence_dir() / f"{uuid.uuid4().hex[:12]}_{safe}"
        dest.write_bytes(content)
        content_sha_source = dest
    else:
        raise ValueError("Either content or source_path is required.")
    sha = forensics.sha256_file(content_sha_source)
    hashes = forensics.compute_hashes(content_sha_source)
    ev = Evidence(
        project_id=project_id,
        case_id=case_id,
        challenge_id=challenge_id,
        job_id=job_id,
        filename=filename or dest.name,
        stored_path=str(dest.resolve()),
        source_path=str(Path(source_path).resolve()) if source_path else "",
        sha256=sha,
        size=dest.stat().st_size,
        mime=mimetypes.guess_type(filename or dest.name)[0] or "application/octet-stream",
        category=category or "General",
        source=source,
        notes=notes,
    )
    db.add(ev)
    db.flush()
    for algo in ("md5", "sha1", "sha256", "sha512"):
        db.add(EvidenceHash(evidence_id=ev.id, algo=algo, value=hashes[algo]))
    db.add(AuditLog(action="evidence.import", target=ev.filename, detail={"evidence_id": ev.id, "sha256": sha, "source": source, "job_id": job_id}))
    if case_id:
        db.add(InvestigationTimeline(case_id=case_id, event="Evidence imported", detail=f"{ev.filename} (SHA-256 {sha[:16]}...)"))
    if challenge_id:
        db.add(InvestigationTimeline(challenge_id=challenge_id, event="Challenge file added", detail=f"{ev.filename} (SHA-256 {sha[:16]}...)"))
    db.commit()
    return ev


def serialize_evidence(ev: Evidence) -> dict[str, Any]:
    return {
        "id": ev.id,
        "filename": ev.filename,
        "stored_path": ev.stored_path,
        "source_path": ev.source_path,
        "sha256": ev.sha256,
        "size": ev.size,
        "mime": ev.mime,
        "category": ev.category,
        "source": ev.source,
        "notes": ev.notes,
        "project_id": ev.project_id,
        "case_id": ev.case_id,
        "challenge_id": ev.challenge_id,
        "job_id": ev.job_id,
        "created_at": ev.created_at.isoformat() if ev.created_at else None,
    }


def read_evidence_text(ev: Evidence, max_bytes: int = 5 * 1024 * 1024) -> tuple[str, bool]:
    """Return (text, is_text). Binary files return an empty string with is_text False."""
    p = Path(ev.stored_path)
    if not p.is_file():
        return "", False
    data = p.read_bytes()[: max_bytes + 1]
    if b"\x00" in data[:4096]:
        return "", False
    return data[:max_bytes].decode("utf-8", "replace"), True


def verify_integrity(ev: Evidence) -> dict[str, Any]:
    p = Path(ev.stored_path)
    if not p.is_file():
        return {"intact": False, "reason": "Stored evidence file is missing."}
    current = forensics.sha256_file(p)
    return {"intact": current == ev.sha256, "stored_sha256": ev.sha256, "current_sha256": current}


def new_case_number() -> str:
    return "CASE-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4].upper()
