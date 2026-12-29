"""Pydantic request schemas for the ZENIQ API."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    category: str = "General"


class TargetIn(BaseModel):
    url: str = Field(min_length=1, max_length=2000)
    notes: str = ""


class EvidenceUploadMeta(BaseModel):
    project_id: int | None = None
    case_id: int | None = None
    challenge_id: int | None = None
    category: str = "General"
    notes: str = ""


class EvidencePathIn(BaseModel):
    path: str
    project_id: int | None = None
    case_id: int | None = None
    challenge_id: int | None = None
    category: str = "General"
    notes: str = ""


class AnalyzerRequest(BaseModel):
    project_id: int | None = None
    target_url: str
    authorization_ref: str = ""
    operator_confirmed: bool = False
    profile: Literal["quick", "standard", "comprehensive", "custom"] = "quick"
    custom_stages: list[int] = []
    evidence_ids: list[int] = []
    local_source_dir: str | None = None
    fixture_mode: bool = False
    retrieve: bool = True
    dns: bool | None = None
    limits: dict[str, Any] = {}
    exclusions: list[str] = []
    ai_provider_id: int | None = None
    ai_consent_cloud: bool = False


class ReconRequest(BaseModel):
    url: str
    project_id: int | None = None
    authorization_ref: str = ""
    operator_confirmed: bool = False
    retrieve: bool = True
    dns: bool = True
    fixture_mode: bool = False
    save_evidence: bool = False


class CollectFlagsIn(BaseModel):
    evidence_id: int | None = None


class LocalFixtureRequest(BaseModel):
    method: str = "GET"
    url: str
    headers: dict[str, str] = {}
    body: str = ""


class TransformIn(BaseModel):
    action: str
    text: str


class BatchTransformIn(BaseModel):
    action: str
    items: list[str]


class ChallengeIn(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    description: str = ""
    category: str = "Miscellaneous"
    difficulty: str = "Medium"
    target: str = ""
    scope: str = ""
    tags: str = ""
    flag_regex: str = ""
    status: str = "Open"


class NoteIn(BaseModel):
    title: str = ""
    content: str = ""
    kind: Literal["note", "hypothesis", "finding"] = "note"
    status: str = "open"


class TimelineIn(BaseModel):
    event: str
    detail: str = ""


class CaseIn(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    description: str = ""
    analyst: str = ""


class AIProviderIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    kind: Literal["ollama", "openai_compatible"] = "ollama"
    base_url: str
    model: str = ""
    api_key: str | None = None
    enabled: bool = True
    temperature: float = 0.2
    max_tokens: int = 1024
    timeout: int = 60
    context_limit: int = 4096


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"] = "user"
    content: str


class ChatRequest(BaseModel):
    provider_id: int
    messages: list[ChatMessage]
    redact: bool = True


class ExplainRequest(BaseModel):
    provider_id: int
    topic: str
    content: str
    redact: bool = True


class ReportRequest(BaseModel):
    kind: Literal["assessment", "recon", "vulnerability", "ctf", "forensics", "network", "project"] = "assessment"
    fmt: Literal["pdf", "html", "json", "csv", "markdown"] = "html"
    project_id: int | None = None
    job_id: str | None = None
    case_id: int | None = None
    challenge_id: int | None = None
    title: str = ""


class VulnPatch(BaseModel):
    validation_state: Literal["Observed", "Imported/Unverified", "Hypothesis", "Corroborated", "Analyst Verified", "Rejected", "Remediated"] | None = None
    severity: Literal["Critical", "High", "Medium", "Low", "Informational", "Unknown"] | None = None
    remediation: str | None = None
    analyst_note: str | None = None


class SettingsUpdate(BaseModel):
    settings: dict[str, Any]


class BackupRestoreIn(BaseModel):
    path: str
