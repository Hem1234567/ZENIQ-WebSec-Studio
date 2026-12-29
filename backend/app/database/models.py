"""SQLAlchemy models for all ZENIQ persistent tables."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Project(Base):
    __tablename__ = "projects"
    id = Column(Integer, primary_key=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="")
    category = Column(String(80), default="General")
    created_at = Column(DateTime, default=_now)
    updated_at = Column(DateTime, default=_now, onupdate=_now)


class Target(Base):
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    url = Column(String(2000), nullable=False)
    host = Column(String(300), default="")
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=_now)


class ScopeRule(Base):
    __tablename__ = "scope_rules"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    scope_revision_id = Column(Integer, ForeignKey("scope_revisions.id", ondelete="SET NULL"), nullable=True)
    kind = Column(String(20), default="allow")  # allow | deny
    pattern = Column(String(500), nullable=False)
    created_at = Column(DateTime, default=_now)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id = Column(String(40), primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    module = Column(String(60), default="auto_analyzer")
    job_kind = Column(String(60), default="assessment")
    tool = Column(String(120), default="auto_analyzer")
    target = Column(String(2000), default="")
    profile = Column(String(40), default="quick")
    params = Column(JSON, default=dict)
    status = Column(String(40), default="queued", index=True)
    progress = Column(Float, default=0.0)
    output = Column(Text, default="")
    error = Column(Text, default="")
    exit_code = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=_now)
    started_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)


class ScanResult(Base):
    __tablename__ = "scan_results"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    project_id = Column(Integer, nullable=True)
    kind = Column(String(60), default="observation")
    data = Column(JSON, default=dict)
    created_at = Column(DateTime, default=_now)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    job_id = Column(String(40), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=True, index=True)
    title = Column(String(400), nullable=False)
    category = Column(String(120), default="")
    severity = Column(String(20), default="Unknown", index=True)
    confidence = Column(String(20), default="Low")
    affected = Column(String(2000), default="")
    parameter = Column(String(300), default="")
    source = Column(String(160), default="")
    description = Column(Text, default="")
    remediation = Column(Text, default="")
    references = Column(JSON, default=list)
    cwe = Column(String(60), default="")
    owasp = Column(String(120), default="")
    validation_state = Column(String(40), default="Observed")
    created_at = Column(DateTime, default=_now)


class Tool(Base):
    __tablename__ = "tools"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), unique=True, nullable=False)
    category = Column(String(80), default="")
    description = Column(Text, default="")
    executable_path = Column(String(1000), default="")
    installed = Column(Boolean, default=False)
    version = Column(String(120), default="")
    integration = Column(String(60), default="builtin")  # builtin | executable | import_only | optional
    license = Column(String(120), default="")
    source_url = Column(String(500), default="")
    docs_url = Column(String(500), default="")
    runtime = Column(String(200), default="")
    last_checked = Column(DateTime, nullable=True)
    last_error = Column(Text, default="")
    metadata_json = Column(JSON, default=dict)


class ToolConfiguration(Base):
    __tablename__ = "tool_configurations"
    id = Column(Integer, primary_key=True)
    tool_name = Column(String(120), index=True)
    key = Column(String(120))
    value = Column(Text, default="")
    updated_at = Column(DateTime, default=_now, onupdate=_now)


class CTFChallenge(Base):
    __tablename__ = "ctf_challenges"
    id = Column(Integer, primary_key=True)
    name = Column(String(300), nullable=False)
    description = Column(Text, default="")
    category = Column(String(80), default="Miscellaneous")
    difficulty = Column(String(40), default="Medium")
    target = Column(String(1000), default="")
    scope = Column(Text, default="")
    status = Column(String(40), default="Open")
    notes = Column(Text, default="")
    tags = Column(String(400), default="")
    flag_regex = Column(String(400), default="")
    created_at = Column(DateTime, default=_now)
    updated_at = Column(DateTime, default=_now, onupdate=_now)


class ForensicCase(Base):
    __tablename__ = "forensic_cases"
    id = Column(Integer, primary_key=True)
    case_number = Column(String(80), unique=True)
    name = Column(String(300), nullable=False)
    description = Column(Text, default="")
    analyst = Column(String(200), default="")
    status = Column(String(40), default="Open")
    created_at = Column(DateTime, default=_now)


class Evidence(Base):
    __tablename__ = "evidence"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    case_id = Column(Integer, ForeignKey("forensic_cases.id", ondelete="SET NULL"), nullable=True, index=True)
    challenge_id = Column(Integer, ForeignKey("ctf_challenges.id", ondelete="SET NULL"), nullable=True, index=True)
    job_id = Column(String(40), nullable=True, index=True)
    filename = Column(String(500), nullable=False)
    stored_path = Column(String(1500), nullable=False)
    source_path = Column(String(1500), default="")
    sha256 = Column(String(64), default="")
    size = Column(Integer, default=0)
    mime = Column(String(160), default="application/octet-stream")
    category = Column(String(80), default="General")
    source = Column(String(200), default="user_import")
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=_now)


class EvidenceHash(Base):
    __tablename__ = "evidence_hashes"
    id = Column(Integer, primary_key=True)
    evidence_id = Column(Integer, ForeignKey("evidence.id", ondelete="CASCADE"), index=True)
    algo = Column(String(20), nullable=False)
    value = Column(String(200), nullable=False)
    created_at = Column(DateTime, default=_now)


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=True, index=True)
    case_id = Column(Integer, nullable=True, index=True)
    challenge_id = Column(Integer, nullable=True, index=True)
    title = Column(String(300), default="")
    content = Column(Text, default="")
    kind = Column(String(40), default="note")  # note | hypothesis | finding
    status = Column(String(40), default="open")
    created_at = Column(DateTime, default=_now)


class InvestigationTimeline(Base):
    __tablename__ = "investigation_timeline"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=True, index=True)
    case_id = Column(Integer, nullable=True, index=True)
    challenge_id = Column(Integer, nullable=True, index=True)
    ts = Column(DateTime, default=_now)
    event = Column(String(300), default="")
    detail = Column(Text, default="")


class Report(Base):
    __tablename__ = "reports"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=True, index=True)
    job_id = Column(String(40), nullable=True, index=True)
    case_id = Column(Integer, nullable=True)
    challenge_id = Column(Integer, nullable=True)
    kind = Column(String(80), default="assessment")
    fmt = Column(String(20), default="html")
    title = Column(String(300), default="")
    filename = Column(String(400), default="")
    path = Column(String(1500), default="")
    created_at = Column(DateTime, default=_now)


class AIProvider(Base):
    __tablename__ = "ai_providers"
    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    kind = Column(String(30), default="ollama")  # ollama | openai_compatible
    base_url = Column(String(500), default="")
    model = Column(String(200), default="")
    secret_ref = Column(String(200), default="")
    enabled = Column(Boolean, default=True)
    temperature = Column(Float, default=0.2)
    max_tokens = Column(Integer, default=1024)
    timeout = Column(Integer, default=60)
    context_limit = Column(Integer, default=4096)
    created_at = Column(DateTime, default=_now)


class ApplicationSetting(Base):
    __tablename__ = "application_settings"
    id = Column(Integer, primary_key=True)
    key = Column(String(120), unique=True, nullable=False)
    value = Column(JSON, default=dict)
    updated_at = Column(DateTime, default=_now, onupdate=_now)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True)
    ts = Column(DateTime, default=_now, index=True)
    actor = Column(String(120), default="local")
    action = Column(String(120), default="")
    target = Column(String(500), default="")
    detail = Column(JSON, default=dict)


class RequestHistory(Base):
    __tablename__ = "request_history"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=True, index=True)
    method = Column(String(12), default="GET")
    url = Column(String(2000), default="")
    status = Column(Integer, nullable=True)
    req_headers = Column(JSON, default=dict)
    req_body = Column(Text, default="")
    resp_headers = Column(JSON, default=dict)
    resp_body = Column(Text, default="")
    duration_ms = Column(Float, nullable=True)
    content_type = Column(String(160), default="")
    source = Column(String(80), default="import")
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=_now)


class BrowserSession(Base):
    __tablename__ = "browser_sessions"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), nullable=True)
    fixture_path = Column(String(1000), default="")
    summary = Column(JSON, default=dict)
    created_at = Column(DateTime, default=_now)


class AssessmentProfile(Base):
    __tablename__ = "assessment_profiles"
    id = Column(Integer, primary_key=True)
    key = Column(String(40), unique=True, nullable=False)
    name = Column(String(120), nullable=False)
    description = Column(Text, default="")
    stages = Column(JSON, default=list)


class AssessmentPlan(Base):
    __tablename__ = "assessment_plans"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    plan = Column(JSON, default=dict)
    created_at = Column(DateTime, default=_now)


class JobStage(Base):
    __tablename__ = "job_stages"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    stage_no = Column(Integer, default=0)
    key = Column(String(60), default="")
    name = Column(String(160), default="")
    status = Column(String(30), default="pending")
    progress = Column(Float, default=0.0)
    message = Column(Text, default="")
    data = Column(JSON, default=dict)
    started_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)


class ScopeRevision(Base):
    __tablename__ = "scope_revisions"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=True, index=True)
    job_id = Column(String(40), nullable=True, index=True)
    revision = Column(Integer, default=1)
    scope = Column(JSON, default=dict)
    authorization_ref = Column(String(300), default="")
    operator_confirmed = Column(Boolean, default=False)
    expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_now)


class AuthorizationRecord(Base):
    __tablename__ = "authorization_records"
    id = Column(Integer, primary_key=True)
    scope_revision_id = Column(Integer, ForeignKey("scope_revisions.id", ondelete="CASCADE"), index=True)
    reference = Column(String(300), default="")
    statement = Column(Text, default="")
    confirmed_by = Column(String(160), default="")
    ownership_verified = Column(Boolean, default=False)
    confirmed_at = Column(DateTime, default=_now)


class JobEvent(Base):
    __tablename__ = "job_events"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    seq = Column(Integer, default=0)
    stage = Column(String(60), default="")
    event_type = Column(String(60), default="log")
    status = Column(String(40), default="")
    progress = Column(Float, nullable=True)
    message = Column(Text, default="")
    ts = Column(DateTime, default=_now)


class FindingEvidenceLink(Base):
    __tablename__ = "finding_evidence_links"
    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    evidence_id = Column(Integer, ForeignKey("evidence.id", ondelete="SET NULL"), nullable=True)
    evidence_ref = Column(String(500), default="")
    note = Column(Text, default="")


class ImportedReport(Base):
    __tablename__ = "imported_reports"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, nullable=True, index=True)
    job_id = Column(String(40), nullable=True, index=True)
    evidence_id = Column(Integer, nullable=True)
    filename = Column(String(500), default="")
    format = Column(String(60), default="unknown")
    sha256 = Column(String(64), default="")
    raw_path = Column(String(1500), default="")
    summary = Column(JSON, default=dict)
    imported_at = Column(DateTime, default=_now)


class CheckCoverage(Base):
    __tablename__ = "check_coverage"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    check_key = Column(String(120), default="")
    name = Column(String(300), default="")
    stage = Column(String(60), default="")
    status = Column(String(30), default="skipped")  # performed | skipped | not_applicable | unsupported | failed
    reason = Column(Text, default="")
    detail = Column(JSON, default=dict)


class RedactionRecord(Base):
    __tablename__ = "redaction_records"
    id = Column(Integer, primary_key=True)
    job_id = Column(String(40), nullable=True, index=True)
    field_path = Column(String(300), default="")
    reason = Column(String(300), default="")
    created_at = Column(DateTime, default=_now)


Index("ix_job_events_job_seq", JobEvent.job_id, JobEvent.seq)
Index("ix_findings_job_sev", Vulnerability.job_id, Vulnerability.severity)
