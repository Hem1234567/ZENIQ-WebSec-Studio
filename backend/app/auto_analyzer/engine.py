"""Auto Web Analyzer engine: deterministic 11-stage read-only assessment.

Execution boundary: only ordinary read-only page/DNS/TLS observations inside an
approved scope, local file analysis, isolated local fixtures and parsing of
user-supplied reports. No active scanning, directory guessing, port probing or
exploit execution. AI cannot control the plan or any subprocess.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import re
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from sqlalchemy.orm import Session

from ..core.logging import redact_value
from ..database.db import SessionLocal
from ..database.models import (
    AuthorizationRecord,
    CheckCoverage,
    FindingEvidenceLink,
    ImportedReport,
    JobStage,
    ScanJob,
    ScanResult,
    ScopeRevision,
    Vulnerability,
)
from ..evidence_importers import importers
from ..jobs.manager import JobCancelled, JobContext
from ..policy import scope as policy
from ..services import forensics, recon_service
from ..services.evidence import add_evidence

STAGE_DEFS: list[tuple[int, str, str]] = [
    (1, "validation", "Target validation"),
    (2, "scope", "Scope and authorization"),
    (3, "observations", "Read-only target observations"),
    (4, "network_evidence", "Network evidence import"),
    (5, "content_inventory", "Content inventory import"),
    (6, "app_inspection", "Application inspection"),
    (7, "passive_review", "Passive security review"),
    (8, "defensive_verification", "Defensive verification (local source review)"),
    (9, "correlation", "Evidence correlation"),
    (10, "ai_explanation", "AI explanation (optional)"),
    (11, "report", "Final report"),
]

PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "name": "Quick Assessment",
        "description": "URL and scope validation, basic ordinary HTTP/TLS observations when enabled, security-header review and a short report.",
        "stages": [1, 2, 3, 7, 9, 11],
        "imports": False,
        "dns_default": False,
    },
    "standard": {
        "name": "Standard Assessment",
        "description": "Quick checks plus supplied page/DOM/HAR inspection, cookie-attribute review, metadata, imported evidence and correlation.",
        "stages": [1, 2, 3, 4, 5, 6, 7, 9, 10, 11],
        "imports": True,
        "dns_default": True,
    },
    "comprehensive": {
        "name": "Comprehensive Assessment",
        "description": "Standard checks plus local source/configuration/dependency review, all compatible imported reports, coverage matrix and remediation detail.",
        "stages": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        "imports": True,
        "dns_default": True,
    },
    "custom": {
        "name": "Custom Assessment",
        "description": "Operator-selected subset of the same read-only and local analysis tasks. It cannot exceed the safety policy.",
        "stages": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        "imports": True,
        "dns_default": True,
    },
}

CORE_STAGES = {1, 2, 11}
MAX_CONTENT_ENTRIES = 5000

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4, "Unknown": 5}

HEADER_RULES = [
    ("HDR-CSP-001", "content-security-policy", "Missing Content-Security-Policy header", "Medium", "CWE-693", "A05:2021 Security Misconfiguration",
     "No Content-Security-Policy header was observed. This weakens defence against script injection and data exfiltration.",
     "Define a restrictive Content-Security-Policy (for example default-src 'self') and test it in report-only mode first."),
    ("HDR-HSTS-001", "strict-transport-security", "Missing Strict-Transport-Security header", "Medium", "CWE-319", "A05:2021 Security Misconfiguration",
     "The HTTPS response did not set HSTS, so browsers may still use plain HTTP on later visits.",
     "Add Strict-Transport-Security with a suitable max-age after confirming all subdomains use HTTPS."),
    ("HDR-XCTO-001", "x-content-type-options", "Missing X-Content-Type-Options header", "Low", "CWE-693", "A05:2021 Security Misconfiguration",
     "The response did not set X-Content-Type-Options: nosniff. Browsers may MIME-sniff responses.",
     "Set X-Content-Type-Options: nosniff on all responses."),
    ("HDR-XFO-001", "x-frame-options", "Missing clickjacking protection header", "Medium", "CWE-1021", "A05:2021 Security Misconfiguration",
     "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
     "Set X-Frame-Options: DENY (or SAMEORIGIN) and add frame-ancestors in the Content-Security-Policy."),
    ("HDR-REF-001", "referrer-policy", "Missing Referrer-Policy header", "Low", "CWE-200", "A05:2021 Security Misconfiguration",
     "No Referrer-Policy header was observed. Referrer data may leak to third parties.",
     "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer."),
    ("HDR-PERM-001", "permissions-policy", "Missing Permissions-Policy header", "Informational", "CWE-693", "A05:2021 Security Misconfiguration",
     "No Permissions-Policy header was observed. Browser features are not restricted by policy.",
     "Define a Permissions-Policy that disables browser features the application does not need."),
]

SOURCE_RULES: list[dict[str, Any]] = [
    {"key": "SAST-EVAL", "pattern": re.compile(r"\beval\s*\("), "title": "Dynamic code evaluation (eval)",
     "severity": "High", "cwe": "CWE-95", "confidence": "Medium",
     "description": "Source code calls eval(). Dynamic code evaluation can turn untrusted input into code execution.",
     "remediation": "Replace eval with explicit parsing or a safe dispatch table."},
    {"key": "SAST-SHELL", "pattern": re.compile(r"shell\s*=\s*True|execSync\s*\(|child_process"), "title": "Command execution with shell or child_process",
     "severity": "High", "cwe": "CWE-78", "confidence": "Medium",
     "description": "Source code uses a shell or child process API. Input passed to a shell can cause command injection.",
     "remediation": "Use argument arrays without a shell and allowlist accepted arguments."},
    {"key": "SAST-INNERHTML", "pattern": re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\("), "title": "Potential DOM XSS sink",
     "severity": "Medium", "cwe": "CWE-79", "confidence": "Medium",
     "description": "Source code writes HTML through a DOM sink. Untrusted values written this way can cause cross-site scripting.",
     "remediation": "Use textContent or a trusted sanitizer and apply a strict Content-Security-Policy."},
    {"key": "SAST-SQL", "pattern": re.compile(r"(?i)(execute|query|raw)\s*\(\s*[f\"'].*(select|insert|update|delete).*(\+|%|\{|format)"), "title": "Possible SQL query string construction",
     "severity": "Medium", "cwe": "CWE-89", "confidence": "Low",
     "description": "A SQL statement appears to be built with string concatenation or formatting.",
     "remediation": "Use parameterized queries or an ORM query builder with bound parameters."},
    {"key": "SAST-DEBUG", "pattern": re.compile(r"\bdebug\s*=\s*True\b"), "title": "Debug mode enabled in source",
     "severity": "Medium", "cwe": "CWE-489", "confidence": "Medium",
     "description": "Source code enables debug mode. Debug pages can disclose stack traces, configuration and interactive consoles.",
     "remediation": "Disable debug mode in production configuration and control it by environment."},
    {"key": "SAST-TLS", "pattern": re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false"), "title": "TLS certificate verification disabled in code",
     "severity": "Medium", "cwe": "CWE-295", "confidence": "Medium",
     "description": "Source code disables TLS certificate verification. This allows machine-in-the-middle attacks.",
     "remediation": "Enable certificate verification and configure a trusted CA bundle instead."},
    {"key": "SAST-SECRET", "pattern": re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']"), "title": "Hardcoded credential indicator",
     "severity": "Medium", "cwe": "CWE-798", "confidence": "Low",
     "description": "A secret-like value is assigned in source code. Hardcoded credentials can leak through repositories and builds. The value is not stored in this report.",
     "remediation": "Move secrets to environment variables or a secret store and rotate the exposed value."},
    {"key": "SAST-PICKLE", "pattern": re.compile(r"\bpickle\.loads\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)"), "title": "Unsafe deserialization",
     "severity": "Medium", "cwe": "CWE-502", "confidence": "Medium",
     "description": "Source code deserializes data with an unsafe loader. Untrusted input can lead to code execution.",
     "remediation": "Use JSON or safe loaders such as yaml.safe_load."},
]

ADVISORIES = {
    "lodash": {"below": (4, 17, 21), "ref": "CVE-2021-23337", "note": "Command injection in lodash template before 4.17.21."},
    "axios": {"below": (0, 21, 1), "ref": "CVE-2020-28168", "note": "SSRF in axios before 0.21.1."},
}

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build", "__pycache__", ".idea", ".vscode", "coverage"}
SOURCE_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".php", ".rb", ".go", ".cs", ".html", ".htm", ".json", ".yml", ".yaml", ".ini", ".conf", ".xml", ".env", ".sh", ".ps1"}


class StageFailure(Exception):
    def __init__(self, message: str):
        super().__init__(message)


class _HTMLInspect(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.scripts: list[dict[str, str]] = []
        self.comments: list[str] = []
        self.iframes: list[str] = []
        self.meta: dict[str, str] = {}
        self._in_script = False
        self._in_title = False
        self.title = ""
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current_form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._current_form)
        elif tag in ("input", "select", "textarea") and self._current_form is not None:
            self._current_form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", tag), "autocomplete": a.get("autocomplete", "")})
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"][:500])
        elif tag == "script":
            self._in_script = True
            self.scripts.append({"src": a.get("src", ""), "type": a.get("type", "")})
        elif tag == "iframe":
            self.iframes.append(a.get("src", "")[:500])
        elif tag == "meta":
            name = (a.get("name") or a.get("property") or "").lower()
            if name:
                self.meta[name] = a.get("content", "")[:200]
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "title":
            self._in_title = False
        elif tag == "form":
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data

    def handle_comment(self, data: str) -> None:
        self.comments.append(data[:500])


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


def _version_tuple(version: str) -> tuple[int, int, int]:
    parts = [int(x) for x in re.findall(r"\d+", version or "")[:3]]
    parts += [0] * (3 - len(parts))
    return parts[0], parts[1], parts[2]


def _version_lt(version: str, below: tuple[int, ...]) -> bool:
    return _version_tuple(version) < tuple(below)[:3]


def resolve_plan(params: dict[str, Any]) -> dict[str, Any]:
    """Validate request parameters and build the deterministic plan preview.

    Raises ScopeViolation or ValueError for invalid requests. No side effects.
    """
    profile = (params.get("profile") or "quick").lower()
    if profile not in PROFILES:
        raise ValueError("Unknown assessment profile.")
    if not params.get("operator_confirmed"):
        raise ValueError("Operator authorization must be confirmed before analysis.")
    authorization_ref = (params.get("authorization_ref") or "").strip()
    if len(authorization_ref) < 3:
        raise ValueError("An authorization reference is required (at least 3 characters).")
    target = policy.validate_target_url(params.get("target_url", ""))
    fixture_mode = bool(params.get("fixture_mode"))
    if fixture_mode and not policy.host_is_local(target.host):
        raise ValueError("Fixture mode is only valid for loopback targets (localhost / 127.0.0.1 / ::1).")

    cfg = PROFILES[profile]
    if profile == "custom":
        requested = {int(x) for x in (params.get("custom_stages") or []) if str(x).isdigit()}
        allowed = {3, 4, 5, 6, 7, 8, 9, 10}
        stages = sorted({1, 2, 9, 11} | (requested & allowed))
    else:
        stages = list(cfg["stages"])

    retrieve = bool(params.get("retrieve", True))
    dns_opt = params.get("dns")
    dns_enabled = bool(cfg["dns_default"] if dns_opt is None else dns_opt)
    limits = policy.Limits(
        max_requests=(params.get("limits") or {}).get("max_requests", 5),
        timeout_s=(params.get("limits") or {}).get("timeout_s", 10.0),
        max_response_bytes=(params.get("limits") or {}).get("max_response_bytes", 512 * 1024),
        max_redirects=(params.get("limits") or {}).get("max_redirects", 3),
    ).clamped()

    planned_stages = []
    for no, key, name in STAGE_DEFS:
        enabled = no in stages
        planned = enabled
        reason = ""
        if not enabled:
            reason = f"Not included in profile '{PROFILES[profile]['name']}'."
        elif no == 3 and not retrieve:
            reason = "Ordinary retrieval is disabled (offline mode)."
        elif no == 10 and not params.get("ai_provider_id"):
            planned = False
            reason = "No AI provider selected."
        planned_stages.append({"no": no, "key": key, "name": name, "planned": planned, "reason": reason, "note": ""})

    checks = [
        {"key": "url_validation", "name": "URL syntax, scheme and port validation", "stage": "validation", "planned": True},
        {"key": "scope_authorization", "name": "Versioned scope and authorization record", "stage": "scope", "planned": True},
        {"key": "http_retrieval", "name": "Ordinary read-only page retrieval (scope enforced)", "stage": "observations", "planned": 3 in stages and retrieve,
         "reason": "" if (3 in stages and retrieve) else ("Stage not in profile." if 3 not in stages else "Offline mode: retrieval disabled.")},
        {"key": "tls_observation", "name": "TLS certificate and protocol observation", "stage": "observations", "planned": 3 in stages and retrieve and target.scheme == "https",
         "reason": "" if target.scheme == "https" else "Target is plain HTTP."},
        {"key": "dns_lookup", "name": "Ordinary DNS records for the approved hostname", "stage": "observations", "planned": 3 in stages and retrieve and dns_enabled},
        {"key": "network_inventory_import", "name": "Nmap XML network inventory import", "stage": "network_evidence", "planned": 4 in stages},
        {"key": "content_inventory_import", "name": "Content inventory report import (FFUF/Gobuster/sitemap/endpoint list)", "stage": "content_inventory", "planned": 5 in stages},
        {"key": "har_inspection", "name": "HAR / raw HTTP evidence inspection", "stage": "app_inspection", "planned": 6 in stages},
        {"key": "page_dom_inspection", "name": "Supplied HTML structure inspection", "stage": "app_inspection", "planned": 6 in stages},
        {"key": "playwright_fixture_inspection", "name": "Isolated Playwright local fixture inspection", "stage": "app_inspection", "planned": False,
         "reason": "Optional: used by the Browser Inspector on local HTML fixtures."},
        {"key": "header_review", "name": "Security header review", "stage": "passive_review", "planned": 7 in stages},
        {"key": "cookie_review", "name": "Cookie attribute review (from observed or imported evidence)", "stage": "passive_review", "planned": 7 in stages and cfg["imports"]},
        {"key": "zap_alert_import", "name": "OWASP ZAP alert import (passive correlation)", "stage": "passive_review", "planned": 7 in stages and cfg["imports"]},
        {"key": "nikto_report_import", "name": "Nikto text report import (unverified findings)", "stage": "passive_review", "planned": 7 in stages and cfg["imports"]},
        {"key": "local_source_review", "name": "Local source code static review", "stage": "defensive_verification", "planned": 8 in stages},
        {"key": "dependency_manifest_review", "name": "Local dependency manifest review", "stage": "defensive_verification", "planned": 8 in stages},
        {"key": "evidence_correlation", "name": "Deterministic evidence correlation and deduplication", "stage": "correlation", "planned": True},
        {"key": "ai_explanation", "name": "Optional AI explanation of sanitized findings", "stage": "ai_explanation", "planned": 10 in stages and bool(params.get("ai_provider_id"))},
        {"key": "final_report", "name": "Persisted assessment report", "stage": "report", "planned": True},
    ]
    warnings = []
    if not fixture_mode and policy.host_is_local(target.host):
        warnings.append("Target is a loopback address. Enable fixture mode for isolated local fixtures.")
    if params.get("ai_provider_id") and not cfg["imports"]:
        warnings.append("Quick profile skips the AI explanation stage.")
    return {
        "profile": profile,
        "profile_name": cfg["name"],
        "stages": planned_stages,
        "checks": checks,
        "target": {"url": target.url, "origin": target.origin, "host": target.host, "scheme": target.scheme, "port": target.port},
        "scope": {
            "allowed_origins": [target.origin],
            "exclusions": [e for e in (params.get("exclusions") or []) if str(e).strip()],
            "fixture_mode": fixture_mode,
            "limits": limits.__dict__,
            "authorization_ref": authorization_ref,
            "ownership_verified": False,
        },
        "imports_enabled": cfg["imports"],
        "warnings": warnings,
        "policy": policy.default_policy_text(),
    }


def _parse_evidence_cache(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cached = []
    for item in items:
        p = Path(item["stored_path"])
        entry: dict[str, Any] = {"item": item, "fmt": "unknown", "data": None, "error": "", "text": "", "binary": False}
        if not p.is_file():
            entry["error"] = "Stored evidence file is missing."
            cached.append(entry)
            continue
        raw = p.read_bytes()[:5 * 1024 * 1024]
        if b"\x00" in raw[:4096]:
            entry["binary"] = True
            detected = forensics.detect_signatures(raw[:64])
            entry["fmt"] = "binary"
            entry["data"] = {"signatures": detected}
            cached.append(entry)
            continue
        text = raw.decode("utf-8", "replace")
        entry["text"] = text
        fmt = importers.detect_format(item["filename"], text)
        entry["fmt"] = fmt
        try:
            parser = importers.PARSERS.get(fmt)
            entry["data"] = parser(text) if parser else None
        except Exception as exc:  # noqa: BLE001 - malformed evidence is recorded, not fatal
            entry["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        cached.append(entry)
    return cached


class Analyzer:
    def __init__(self, ctx: JobContext, job_id: str, params: dict[str, Any], evidence_items: list[dict[str, Any]]):
        self.ctx = ctx
        self.job_id = job_id
        self.params = params
        self.project_id = params.get("project_id")
        self.profile = (params.get("profile") or "quick").lower()
        self.plan = resolve_plan(params)
        self.planned_stages = {s["no"] for s in self.plan["stages"] if s["planned"]}
        self.evidence_items = evidence_items
        self.parsed = _parse_evidence_cache(evidence_items)
        self.target = policy.validate_target_url(params["target_url"])
        self.fixture_mode = bool(params.get("fixture_mode"))
        self.limits = policy.Limits(**self.plan["scope"]["limits"])
        self.scope: policy.Scope | None = None
        self.scope_revision_id: int | None = None
        self.candidates: list[dict[str, Any]] = []
        self.coverage: dict[str, dict[str, Any]] = {}
        self.obs: dict[str, Any] = {
            "url": "",
            "http": None,
            "headers": {},
            "set_cookies": [],
            "html": "",
            "tls": {},
            "dns": None,
            "evidence_ids": [],
            "technologies": [],
            "html_sources": [],
        }
        self.requests_made = 0
        self.data: dict[str, Any] = {}
        self.warnings: list[str] = []
        self.ai_summary = ""
        self.findings_persisted = False
        self.imports_enabled = bool(PROFILES[self.profile]["imports"])
        self.total_stages = len(STAGE_DEFS)
        self.report_info: dict[str, Any] = {}

    # -- helpers -------------------------------------------------------------
    def cov(self, key: str, name: str, stage: str, state: str, reason: str = "", **detail: Any) -> None:
        self.coverage[key] = {
            "check_key": key,
            "name": name,
            "stage": stage,
            "status": state,
            "reason": reason,
            "detail": detail,
        }

    def add_finding(self, **kw: Any) -> None:
        base = {
            "key": "", "title": "", "category": "General", "severity": "Unknown", "confidence": "Low",
            "affected": self.target.url, "parameter": "", "source": "auto_analyzer",
            "description": "", "remediation": "", "references": [], "cwe": "", "owasp": "",
            "validation_state": "Observed", "evidence_ids": list(self.obs["evidence_ids"] if self.target.url in str(kw.get("affected", self.target.url)) else []),
            "evidence_refs": [],
        }
        base.update(kw)
        self.candidates.append(base)

    # -- stage plumbing ------------------------------------------------------
    async def run(self) -> None:
        db = SessionLocal()
        try:
            stages = (
                db.query(JobStage).filter(JobStage.job_id == self.job_id).order_by(JobStage.stage_no.asc()).all()
            )
            stage_ids = [(s.id, s.stage_no, s.key) for s in stages]
        finally:
            db.close()

        handlers = {
            1: self.stage_validation,
            2: self.stage_scope,
            3: self.stage_observations,
            4: self.stage_network_evidence,
            5: self.stage_content_inventory,
            6: self.stage_app_inspection,
            7: self.stage_passive_review,
            8: self.stage_defensive_verification,
            9: self.stage_correlation,
            10: self.stage_ai_explanation,
            11: self.stage_report,
        }
        stage_names = {no: name for no, _, name in STAGE_DEFS}
        done = 0
        for sid, no, key in stage_ids:
            await self.ctx.checkpoint()
            name = stage_names.get(no, key)
            if no not in self.planned_stages:
                reason = next((s["reason"] for s in self.plan["stages"] if s["no"] == no), "Not planned.")
                await self._stage_update(sid, "skipped", reason, {}, started=True, ended=True)
                done += 1
                progress = min(99.0, done / self.total_stages * 100)
                await self.ctx.emit(stage=key, event_type="stage", status="skipped", message=f"{name}: skipped ({reason})", progress=progress)
                await self._persist_progress(progress)
                continue
            await self._stage_update(sid, "running", "", {}, started=True)
            await self.ctx.emit(stage=key, event_type="stage", status="running", message=f"{name}: started.")
            try:
                status, message, data = await handlers[no]()
            except (JobCancelled, asyncio.CancelledError):
                await self._stage_update(sid, "cancelled", "Cancelled by operator.", {}, ended=True)
                raise
            except ScopeFailure as exc:
                await self._stage_update(sid, "failed", str(exc), {}, ended=True)
                await self.ctx.emit(stage=key, event_type="stage", status="failed", message=f"{name}: failed - {exc}")
                raise StageFailure(str(exc)) from exc
            except Exception as exc:  # noqa: BLE001
                msg = f"{type(exc).__name__}: {str(exc)[:300]}"
                if no in CORE_STAGES:
                    await self._stage_update(sid, "failed", msg, {}, ended=True)
                    await self.ctx.emit(stage=key, event_type="stage", status="failed", message=f"{name}: failed - {msg}")
                    raise StageFailure(msg) from exc
                status, message, data = "failed", msg, {}
                self.warnings.append(f"{name}: {msg}")
            await self._stage_update(sid, status, message, data, ended=True)
            done += 1
            progress = min(99.0, done / self.total_stages * 100)
            await self.ctx.emit(stage=key, event_type="stage", status=status, message=f"{name}: {status} - {message}", progress=progress)
            await self._persist_progress(progress)

        if not self.findings_persisted:
            await asyncio.to_thread(self._persist_findings)
        await asyncio.to_thread(self._flush_coverage)
        self.ctx.final_status = "completed_with_warnings" if self.warnings else "completed"

    async def _stage_update(self, sid: int, status: str, message: str, data: dict[str, Any], *, started: bool = False, ended: bool = False) -> None:
        def work() -> None:
            db = SessionLocal()
            try:
                st = db.get(JobStage, sid)
                if st is None:
                    return
                st.status = status
                st.message = (message or "")[:2000]
                if data:
                    st.data = redact_value(data)
                if started and st.started_at is None:
                    st.started_at = datetime.now(timezone.utc).replace(tzinfo=None)
                if ended:
                    st.ended_at = datetime.now(timezone.utc).replace(tzinfo=None)
                    if status in ("completed", "skipped"):
                        st.progress = 100.0
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(work)

    async def _persist_progress(self, progress: float) -> None:
        def work() -> None:
            db = SessionLocal()
            try:
                job = db.get(ScanJob, self.job_id)
                if job is not None:
                    job.progress = round(progress, 2)
                    db.commit()
            finally:
                db.close()

        await asyncio.to_thread(work)

    async def _record_imports(self, entries: list[dict[str, Any]]) -> None:
        """Persist provenance rows for every imported evidence file that was parsed."""

        def work() -> None:
            db = SessionLocal()
            try:
                existing = {
                    r.evidence_id
                    for r in db.query(ImportedReport).filter(ImportedReport.job_id == self.job_id).all()
                }
                for entry in entries:
                    it = entry["item"]
                    if it["id"] in existing:
                        continue
                    existing.add(it["id"])
                    db.add(
                        ImportedReport(
                            project_id=self.project_id, job_id=self.job_id, evidence_id=it["id"],
                            filename=it["filename"], format=entry["fmt"], sha256=it["sha256"],
                            raw_path=it["stored_path"],
                            summary={"count": (entry["data"] or {}).get("count", 0), "format": entry["fmt"]},
                        )
                    )
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(work)

    # -- Stage 1 -------------------------------------------------------------
    async def stage_validation(self) -> tuple[str, str, dict[str, Any]]:
        self.target = policy.validate_target_url(self.params.get("target_url", ""))
        if self.fixture_mode and not policy.host_is_local(self.target.host):
            raise ScopeFailure("Fixture mode is only valid for loopback targets.")
        self.cov("url_validation", "URL syntax, scheme and port validation", "validation", "performed",
                 origin=self.target.origin, scheme=self.target.scheme, port=self.target.port)
        data = {"normalized_url": self.target.url, "origin": self.target.origin, "host": self.target.host,
                "scheme": self.target.scheme, "port": self.target.port, "fixture_mode": self.fixture_mode}
        return "completed", f"Validated target {self.target.origin}.", data

    # -- Stage 2 -------------------------------------------------------------
    async def stage_scope(self) -> tuple[str, str, dict[str, Any]]:
        authorization_ref = (self.params.get("authorization_ref") or "").strip()
        if not self.params.get("operator_confirmed"):
            raise ScopeFailure("Operator authorization confirmation is missing.")
        scope = policy.build_scope(
            self.project_id,
            self.target,
            fixture_mode=self.fixture_mode,
            authorization_ref=authorization_ref,
            limits=self.limits,
            exclusions=self.params.get("exclusions") or [],
            revision=1,
        )
        self.scope = scope

        def work() -> int:
            db = SessionLocal()
            try:
                rev = ScopeRevision(
                    project_id=self.project_id,
                    job_id=self.job_id,
                    revision=scope.revision,
                    scope=scope.to_dict(),
                    authorization_ref=authorization_ref,
                    operator_confirmed=True,
                    expires_at=scope.expires_at,
                )
                db.add(rev)
                db.flush()
                db.add(
                    AuthorizationRecord(
                        scope_revision_id=rev.id,
                        reference=authorization_ref,
                        statement="Operator confirmed authorization for read-only defensive assessment of the listed scope. Ownership is asserted by the operator and is not independently verified.",
                        confirmed_by="local operator",
                        ownership_verified=False,
                    )
                )
                job = db.get(ScanJob, self.job_id)
                if job is not None:
                    params = dict(job.params or {})
                    params["scope_revision_id"] = rev.id
                    job.params = params
                db.commit()
                return rev.id
            finally:
                db.close()

        self.scope_revision_id = await asyncio.to_thread(work)
        self.cov("scope_authorization", "Versioned scope and authorization record", "scope", "performed",
                 scope_revision_id=self.scope_revision_id, allowed_origins=scope.allowed_origins, fixture_mode=scope.fixture_mode)
        data = {"scope_revision_id": self.scope_revision_id, "scope": scope.to_dict(),
                "note": "Ownership is asserted by the operator and is not independently verified."}
        return "completed", f"Scope revision recorded; {len(scope.allowed_origins)} origin(s) allowed.", data

    # -- Stage 3 -------------------------------------------------------------
    async def stage_observations(self) -> tuple[str, str, dict[str, Any]]:
        retrieve = bool(self.params.get("retrieve", True))
        dns_enabled = bool(self.params.get("dns")) if self.params.get("dns") is not None else bool(PROFILES[self.profile]["dns_default"])
        if not retrieve:
            self.cov("http_retrieval", "Ordinary read-only page retrieval (scope enforced)", "observations", "skipped", "Offline mode: retrieval disabled by operator.")
            self.cov("tls_observation", "TLS certificate and protocol observation", "observations", "skipped", "Offline mode: retrieval disabled by operator.")
            self.cov("dns_lookup", "Ordinary DNS records for the approved hostname", "observations", "skipped", "Offline mode: retrieval disabled by operator.")
            return "skipped", "Ordinary retrieval is disabled. Offline evidence-only mode.", {}

        assert self.scope is not None
        result = await asyncio.to_thread(recon_service.fetch_ordinary, self.target.url, self.limits.timeout_s, self.limits.max_response_bytes, self.limits.max_redirects, self.scope)
        self.requests_made += 1
        sanitized = redact_value({
            "requested_url": result["requested_url"], "final_url": result["final_url"], "status": result["status"],
            "headers": result["headers"], "set_cookies": result.get("set_cookies", []), "title": result["title"],
            "content_type": result["content_type"], "body_size": result["body_size"], "duration_ms": result["duration_ms"],
            "redirect_chain": result["redirect_chain"], "tls": result.get("tls", {}), "http_version": result.get("http_version"),
            "retrieved": result["retrieved"], "body_excerpt": (result.get("body_excerpt") or "")[:30_000], "error": result["error"],
            "retrieved_at": _now_iso(), "source": "live_observation",
        })

        def store_obs() -> int | None:
            db = SessionLocal()
            try:
                ev = add_evidence(
                    db, filename=f"http-observation-{self.job_id}.json",
                    content=json.dumps(sanitized, indent=2, ensure_ascii=False).encode("utf-8"),
                    project_id=self.project_id, job_id=self.job_id, category="Observation",
                    source="auto_analyzer_observation",
                    notes="Sanitized ordinary HTTP/TLS observation. Secrets redacted before storage.",
                )
                db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="http_observation", data=sanitized))
                db.commit()
                return ev.id
            finally:
                db.close()

        ev_id = await asyncio.to_thread(store_obs)
        if ev_id:
            self.obs["evidence_ids"].append(ev_id)

        self.obs["url"] = result["final_url"] or self.target.url
        self.obs["http"] = sanitized
        self.obs["headers"] = result["headers"]
        self.obs["set_cookies"] = result.get("set_cookies", []) or []
        self.obs["html"] = result.get("body_excerpt") or ""
        self.obs["tls"] = result.get("tls", {}) or {}
        self.obs["technologies"] = recon_service.technology_indicators(result["headers"], self.obs["html"])
        if result["retrieved"]:
            self.cov("http_retrieval", "Ordinary read-only page retrieval (scope enforced)", "observations", "performed",
                     status=result["status"], final_url=result["final_url"], redirects=len(result["redirect_chain"]) - 1)
        else:
            self.cov("http_retrieval", "Ordinary read-only page retrieval (scope enforced)", "observations", "failed",
                     reason=result["error"] or "Retrieval failed.")
            self.warnings.append(f"Ordinary retrieval did not complete: {result['error']}")
        if self.target.scheme == "https":
            if self.obs["tls"].get("available"):
                self.cov("tls_observation", "TLS certificate and protocol observation", "observations", "performed",
                         tls_version=self.obs["tls"].get("tls_version"))
            else:
                self.cov("tls_observation", "TLS certificate and protocol observation", "observations", "failed",
                         reason=self.obs["tls"].get("error") or "TLS details were not observable.")
        else:
            self.cov("tls_observation", "TLS certificate and protocol observation", "observations", "not_applicable", "Target is plain HTTP.")

        dns_data = None
        if dns_enabled:
            dns_data = await asyncio.to_thread(recon_service.dns_lookup, self.target.host)
            self.obs["dns"] = dns_data

            def store_dns() -> int | None:
                db = SessionLocal()
                try:
                    ev = add_evidence(
                        db, filename=f"dns-observation-{self.job_id}.json",
                        content=json.dumps({"target": self.target.host, "source": "live_observation", "observed_at": _now_iso(), **dns_data}, indent=2).encode("utf-8"),
                        project_id=self.project_id, job_id=self.job_id, category="Observation",
                        source="auto_analyzer_observation", notes="Ordinary DNS observation for the approved hostname.",
                    )
                    db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="dns_observation", data=dns_data))
                    db.commit()
                    return ev.id
                finally:
                    db.close()

            dns_ev = await asyncio.to_thread(store_dns)
            if dns_ev:
                self.obs["evidence_ids"].append(dns_ev)
            record_types = sorted((dns_data.get("records") or {}).keys())
            self.cov("dns_lookup", "Ordinary DNS records for the approved hostname", "observations",
                     "performed" if record_types else "failed", record_types=record_types,
                     reason="" if record_types else "; ".join(dns_data.get("errors", []))[:300])
        else:
            self.cov("dns_lookup", "Ordinary DNS records for the approved hostname", "observations", "skipped", "DNS lookup not enabled for this profile or request.")

        data = {
            "status": result["status"], "final_url": result["final_url"], "title": result["title"],
            "content_type": result["content_type"], "body_size": result["body_size"], "duration_ms": result["duration_ms"],
            "redirect_chain": result["redirect_chain"], "tls": self.obs["tls"],
            "technologies": self.obs["technologies"], "dns_record_types": sorted((dns_data or {}).get("records", {}).keys()),
            "evidence_ids": self.obs["evidence_ids"], "retrieved": result["retrieved"],
        }
        msg = (f"Ordinary observation completed (HTTP {result['status']})." if result["retrieved"] else f"Retrieval did not complete: {result['error']}")
        return ("completed" if result["retrieved"] else "completed"), msg, data

    # -- Stage 4 -------------------------------------------------------------
    async def stage_network_evidence(self) -> tuple[str, str, dict[str, Any]]:
        nmap = [e for e in self.parsed if e["fmt"] == "nmap_xml"]
        if not nmap:
            self.cov("network_inventory_import", "Nmap XML network inventory import", "network_evidence", "skipped", "No Nmap XML report was supplied.")
            return "skipped", "No network inventory report was supplied.", {}
        hosts: list[dict[str, Any]] = []
        for entry in nmap:
            if entry["data"]:
                hosts.extend(entry["data"].get("hosts", []))
        self.data["network"] = {"hosts": hosts, "source": "imported_nmap"}

        def store() -> None:
            db = SessionLocal()
            try:
                for entry in nmap:
                    db.add(ImportedReport(project_id=self.project_id, job_id=self.job_id, evidence_id=entry["item"]["id"],
                                          filename=entry["item"]["filename"], format="nmap_xml", sha256=entry["item"]["sha256"],
                                          raw_path=entry["item"]["stored_path"], summary={"hosts": len(hosts)}))
                db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="network_inventory",
                                  data={"hosts": hosts[:200], "source": "imported_nmap"}))
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(store)
        self.cov("network_inventory_import", "Nmap XML network inventory import", "network_evidence", "performed",
                 hosts=len(hosts), evidence_ids=[e["item"]["id"] for e in nmap])
        return "completed", f"Imported network inventory: {len(hosts)} host(s). Records are imported evidence.", {"hosts": len(hosts), "evidence_ids": [e["item"]["id"] for e in nmap]}

    # -- Stage 5 -------------------------------------------------------------
    async def stage_content_inventory(self) -> tuple[str, str, dict[str, Any]]:
        wanted = {"ffuf_json", "ffuf_csv", "gobuster_text", "sitemap_xml", "endpoint_list"}
        found = [e for e in self.parsed if e["fmt"] in wanted and e["data"]]
        if not found:
            self.cov("content_inventory_import", "Content inventory report import (FFUF/Gobuster/sitemap/endpoint list)", "content_inventory", "skipped", "No content inventory evidence was supplied.")
            return "skipped", "No content inventory report was supplied.", {}
        entries: list[dict[str, Any]] = []
        seen: set[tuple[str, Any]] = set()
        formats: list[str] = []
        for entry in found:
            formats.append(entry["fmt"])
            for row in entry["data"].get("entries", []):
                key = (str(row.get("path") or row.get("url") or ""), row.get("status"))
                if key in seen or not key[0]:
                    continue
                seen.add(key)
                row = dict(row)
                row["evidence_id"] = entry["item"]["id"]
                row["source_format"] = entry["fmt"]
                entries.append(row)
                if len(entries) >= MAX_CONTENT_ENTRIES:
                    break
            if len(entries) >= MAX_CONTENT_ENTRIES:
                break
        by_status: dict[str, int] = {}
        for row in entries:
            k = str(row.get("status")) if row.get("status") is not None else "unknown"
            by_status[k] = by_status.get(k, 0) + 1
        self.data["content"] = {"entries": entries, "formats": formats, "count": len(entries)}

        def store() -> None:
            db = SessionLocal()
            try:
                for entry in found:
                    db.add(ImportedReport(project_id=self.project_id, job_id=self.job_id, evidence_id=entry["item"]["id"],
                                          filename=entry["item"]["filename"], format=entry["fmt"], sha256=entry["item"]["sha256"],
                                          raw_path=entry["item"]["stored_path"],
                                          summary={"count": entry["data"].get("count", 0), "format": entry["fmt"]}))
                db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="content_inventory",
                                  data={"entries": entries[:1000], "count": len(entries), "by_status": by_status, "formats": formats}))
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(store)
        self.cov("content_inventory_import", "Content inventory report import (FFUF/Gobuster/sitemap/endpoint list)", "content_inventory", "performed",
                 entries=len(entries), formats=formats, by_status=by_status)
        return "completed", f"Imported {len(entries)} content inventory entr(ies) from {len(found)} report(s). Nothing was requested.", {"count": len(entries), "formats": formats, "by_status": by_status}

    # -- Stage 6 -------------------------------------------------------------
    async def stage_app_inspection(self) -> tuple[str, str, dict[str, Any]]:
        har = [e for e in self.parsed if e["fmt"] == "har" and e["data"]]
        raw_http = [e for e in self.parsed if e["fmt"] == "raw_http" and e["data"]]
        html_docs = [e for e in self.parsed if not e["binary"] and e["fmt"] != "sitemap_xml" and re.search(r"<html|<form|<body", e["text"][:4000], re.I)]
        # observed live HTML is also inspected
        live_html = self.obs.get("html") or ""
        inspected: dict[str, Any] = {"har_entries": [], "html_docs": 0, "forms": [], "scripts": [], "links": 0, "external_links": 0,
                                     "comments": [], "iframes": [], "meta": {}, "title": "", "sources": []}

        def inspect_html(text: str, source: str, base_url: str) -> None:
            parser = _HTMLInspect()
            try:
                parser.feed(text[:600_000])
            except Exception:  # noqa: BLE001 - malformed HTML is still evidence
                pass
            inspected["html_docs"] += 1
            inspected["sources"].append(source)
            for form in parser.forms:
                inspected["forms"].append({"source": source, **form})
            inspected["scripts"].extend({"source": source, **s} for s in parser.scripts[:50])
            for link in parser.links:
                inspected["links"] += 1
                if link.startswith(("http://", "https://")) and urlsplit(base_url).netloc and urlsplit(link).netloc != urlsplit(base_url).netloc:
                    inspected["external_links"] += 1
            inspected["comments"].extend({"source": source, "text": c[:300]} for c in parser.comments[:50])
            inspected["iframes"].extend(parser.iframes[:20])
            inspected["meta"].update(parser.meta)
            if parser.title.strip() and not inspected["title"]:
                inspected["title"] = re.sub(r"\s+", " ", parser.title).strip()[:200]
            # Mixed-content and comment findings
            if base_url.startswith("https://"):
                mixed = re.findall(r"(?:src|href|action)\s*=\s*[\"'](http://[^\"']+)[\"']", text, re.I)
                if mixed:
                    self.add_finding(
                        key="MIXED-CONTENT", title="Mixed content reference in HTTPS page", category="Transport Security",
                        severity="Medium", confidence="Medium", affected=base_url, source=source,
                        description=f"The supplied page references {len(mixed)} insecure http:// resource(s) from an HTTPS document.",
                        remediation="Serve all scripts, styles and media over HTTPS.", cwe="CWE-319", owasp="A02:2021 Cryptographic Failures",
                        validation_state="Observed" if source.startswith("live") else "Imported/Unverified",
                        evidence_refs=[f"{source}: {mixed[0][:120]}"],
                    )
            for c in parser.comments[:50]:
                if re.search(r"(?i)(todo|fixme|password|api[_-]?key|secret|debug|internal|staging|localhost)", c):
                    self.add_finding(
                        key="HTML-COMMENT", title="Potentially sensitive HTML comment", category="Information Disclosure",
                        severity="Low", confidence="Low", affected=base_url, source=source,
                        description="An HTML comment contains words that can indicate internal details or left-over developer notes. Comment text is not reproduced here.",
                        remediation="Remove developer comments from production pages.", cwe="CWE-200", owasp="A05:2021 Security Misconfiguration",
                        validation_state="Observed" if source.startswith("live") else "Imported/Unverified",
                        evidence_refs=[f"{source}: HTML comment"],
                    )

        for entry in har + raw_http:
            for row in entry["data"].get("entries", [])[:500]:
                sanitized = {
                    "method": row.get("method", "GET"), "url": row.get("url", ""), "status": row.get("status"),
                    "content_type": row.get("content_type", ""), "duration_ms": row.get("duration_ms"),
                    "source": entry["item"]["filename"], "evidence_id": entry["item"]["id"],
                    "request_headers": {k.lower(): v for k, v in (row.get("req_headers") or {}).items() if k.lower() not in ("cookie", "authorization", "proxy-authorization", "set-cookie")},
                    "response_headers_redacted": {k.lower(): ("[REDACTED]" if k.lower() in ("set-cookie", "cookie", "authorization") else v) for k, v in (row.get("resp_headers") or {}).items()},
                }
                inspected["har_entries"].append(sanitized)
            # cookie review data source
            self.data.setdefault("imported_cookies", []).extend(
                {
                    "url": row.get("url", ""), "headers": row.get("resp_headers") or {}, "source": f"imported evidence: {entry['item']['filename']}",
                }
                for row in entry["data"].get("entries", [])[:500]
            )
            self.data.setdefault("imported_headers", []).extend(
                {
                    "url": row.get("url", ""), "headers": row.get("resp_headers") or {}, "status": row.get("status"),
                    "source": f"imported evidence: {entry['item']['filename']}", "evidence_id": entry["item"]["id"],
                }
                for row in entry["data"].get("entries", [])[:500]
            )

        if live_html:
            inspect_html(live_html, "live observation", self.obs["url"] or self.target.url)
        for entry in html_docs:
            inspect_html(entry["text"], f"imported evidence: {entry['item']['filename']}", self.target.url)

        if har:
            self.cov("har_inspection", "HAR / raw HTTP evidence inspection", "app_inspection", "performed",
                     har_entries=len(inspected["har_entries"]), evidence_ids=[e["item"]["id"] for e in har + raw_http])
        elif raw_http:
            self.cov("har_inspection", "HAR / raw HTTP evidence inspection", "app_inspection", "performed", har_entries=len(inspected["har_entries"]))
        else:
            self.cov("har_inspection", "HAR / raw HTTP evidence inspection", "app_inspection", "skipped", "No HAR or raw HTTP evidence supplied.")
        if har or raw_http:
            await self._record_imports(har + raw_http)
        if inspected["html_docs"]:
            self.cov("page_dom_inspection", "Supplied HTML structure inspection", "app_inspection", "performed",
                     documents=inspected["html_docs"], forms=len(inspected["forms"]), scripts=len(inspected["scripts"]))
        else:
            self.cov("page_dom_inspection", "Supplied HTML structure inspection", "app_inspection", "skipped", "No HTML document was observed or supplied.")
        if importlib.util.find_spec("playwright") is not None:
            self.cov("playwright_fixture_inspection", "Isolated Playwright local fixture inspection", "app_inspection", "skipped",
                     "Playwright is available but not used in the analyzer job; use the Browser Inspector on local HTML fixtures.")
        else:
            self.cov("playwright_fixture_inspection", "Isolated Playwright local fixture inspection", "app_inspection", "unsupported",
                     "Optional Playwright package is not installed. Static HTML inspection was used instead.")

        inspected["forms"] = inspected["forms"][:100]
        inspected["scripts"] = inspected["scripts"][:100]
        inspected["comments"] = [{"source": c["source"], "excerpt": re.sub(r"\s+", " ", c["text"])[:120]} for c in inspected["comments"][:20]]
        self.data["app_inspection"] = inspected

        def store() -> None:
            db = SessionLocal()
            try:
                db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="app_inspection",
                                  data={"har_entries": inspected["har_entries"][:100], "forms": inspected["forms"][:50],
                                        "scripts": inspected["scripts"][:50], "html_docs": inspected["html_docs"],
                                        "comments": inspected["comments"][:10], "links": inspected["links"],
                                        "external_links": inspected["external_links"], "meta": inspected["meta"]}))
                db.commit()
            finally:
                db.close()

        await asyncio.to_thread(store)
        msg = f"Inspected {len(inspected['har_entries'])} HTTP record(s) and {inspected['html_docs']} HTML document(s)."
        return "completed", msg, {"har_entries": len(inspected["har_entries"]), "html_docs": inspected["html_docs"],
                                  "forms": len(inspected["forms"]), "scripts": len(inspected["scripts"]), "external_links": inspected["external_links"]}

    # -- Stage 7 -------------------------------------------------------------
    def _header_rules(self, headers: dict[str, str], url: str, source: str, state: str, evidence_ids: list[int]) -> None:
        low = {k.lower(): str(v) for k, v in (headers or {}).items()}
        if not low:
            return
        scheme = urlsplit(url).scheme or self.target.scheme
        for rule_id, header, title, severity, cwe, owasp, desc, remediation in HEADER_RULES:
            if rule_id == "HDR-HSTS-001" and scheme != "https":
                continue
            if header == "x-frame-options":
                if "x-frame-options" in low or "frame-ancestors" in low.get("content-security-policy", "").lower():
                    continue
            elif header in low and low[header].strip():
                if rule_id == "HDR-CSP-001" and ("unsafe-inline" in low[header].lower() or "unsafe-eval" in low[header].lower()):
                    self.add_finding(key="HDR-CSP-002", title="Content-Security-Policy allows unsafe directives", category="Security Headers",
                                     severity="Low", confidence="Medium", affected=url, source=source,
                                     description="The Content-Security-Policy header contains 'unsafe-inline' or 'unsafe-eval', which weakens its protection.",
                                     remediation="Remove unsafe-inline and unsafe-eval by using nonces or hashes.", references=["https://owasp.org/www-project-secure-headers/"],
                                     cwe="CWE-693", owasp="A05:2021 Security Misconfiguration", validation_state=state,
                                     evidence_ids=evidence_ids, evidence_refs=[f"{source}: Content-Security-Policy header"])
                continue
            self.add_finding(
                key=rule_id, title=title, category="Security Headers", severity=severity, confidence="High" if state == "Observed" else "Medium",
                affected=url, source=source, description=desc, remediation=remediation,
                references=["https://owasp.org/www-project-secure-headers/"], cwe=cwe, owasp=owasp,
                validation_state=state, evidence_ids=evidence_ids, evidence_refs=[f"{source}: response headers of {url}"],
            )
        server = low.get("server", "")
        if re.search(r"\d", server):
            self.add_finding(key="INFO-SERVER-VERSION", title="Server header discloses version information", category="Information Disclosure",
                             severity="Low", confidence="Medium", affected=url, source=source,
                             description=f"The Server header contains version-like information: {server[:100]}.",
                             remediation="Remove or generalize version information from the Server header.", cwe="CWE-200",
                             owasp="A05:2021 Security Misconfiguration", validation_state=state, evidence_ids=evidence_ids,
                             evidence_refs=[f"{source}: Server header"])
        if "x-powered-by" in low:
            self.add_finding(key="INFO-POWERED-BY", title="X-Powered-By header discloses technology", category="Information Disclosure",
                             severity="Low", confidence="Medium", affected=url, source=source,
                             description=f"The X-Powered-By header is present: {low['x-powered-by'][:100]}.",
                             remediation="Remove the X-Powered-By header.", cwe="CWE-200", owasp="A05:2021 Security Misconfiguration",
                             validation_state=state, evidence_ids=evidence_ids, evidence_refs=[f"{source}: X-Powered-By header"])

    def _cookie_rules(self, cookie_values: list[str], url: str, source: str, state: str, evidence_ids: list[int]) -> None:
        https_url = url.startswith("https://")
        for raw in cookie_values:
            if not raw:
                continue
            parts = [p.strip() for p in str(raw).split(";") if p.strip()]
            if not parts:
                continue
            name = parts[0].split("=", 1)[0].strip()[:80] or "cookie"
            attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else True) for p in parts[1:]}
            if https_url and "secure" not in attrs:
                self.add_finding(key="COOKIE-SECURE", title="Cookie missing Secure attribute", category="Cookie Security",
                                 severity="Medium", confidence="High" if state == "Observed" else "Medium", affected=url, parameter=name, source=source,
                                 description=f"Cookie '{name}' on an HTTPS response does not set the Secure attribute.",
                                 remediation="Add the Secure attribute to all session and sensitive cookies.", cwe="CWE-614",
                                 owasp="A05:2021 Security Misconfiguration", validation_state=state, evidence_ids=evidence_ids,
                                 evidence_refs=[f"{source}: Set-Cookie header attribute review ({name})"])
            if "httponly" not in attrs:
                self.add_finding(key="COOKIE-HTTPONLY", title="Cookie missing HttpOnly attribute", category="Cookie Security",
                                 severity="Low", confidence="High" if state == "Observed" else "Medium", affected=url, parameter=name, source=source,
                                 description=f"Cookie '{name}' does not set HttpOnly, so client-side scripts can read it.",
                                 remediation="Add HttpOnly to session cookies that scripts do not need.", cwe="CWE-1004",
                                 owasp="A05:2021 Security Misconfiguration", validation_state=state, evidence_ids=evidence_ids,
                                 evidence_refs=[f"{source}: Set-Cookie header attribute review ({name})"])
            if "samesite" not in attrs:
                self.add_finding(key="COOKIE-SAMESITE", title="Cookie missing SameSite attribute", category="Cookie Security",
                                 severity="Low", confidence="High" if state == "Observed" else "Medium", affected=url, parameter=name, source=source,
                                 description=f"Cookie '{name}' does not set a SameSite attribute.",
                                 remediation="Set SameSite=Lax or SameSite=Strict unless cross-site use is required.", cwe="CWE-1275",
                                 owasp="A05:2021 Security Misconfiguration", validation_state=state, evidence_ids=evidence_ids,
                                 evidence_refs=[f"{source}: Set-Cookie header attribute review ({name})"])

    def _tls_rules(self, tls: dict[str, Any], url: str, source: str, evidence_ids: list[int]) -> None:
        if not tls or not tls.get("available"):
            return
        version = str(tls.get("tls_version") or "")
        if version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"):
            self.add_finding(key="TLS-VERSION", title=f"Obsolete TLS protocol version negotiated ({version})", category="Transport Security",
                             severity="Medium", confidence="High", affected=url, source=source,
                             description=f"The TLS handshake negotiated {version}, which is deprecated.",
                             remediation="Disable TLS 1.0/1.1 and require TLS 1.2 or later.", cwe="CWE-326",
                             owasp="A02:2021 Cryptographic Failures", validation_state="Observed", evidence_ids=evidence_ids,
                             evidence_refs=[f"{source}: negotiated TLS version"])
        not_after = tls.get("not_after")
        if not_after:
            try:
                expires = datetime(*ssl.cert_time_to_seconds(not_after) and datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc).timetuple()[:6])
                now = datetime.now(timezone.utc).replace(tzinfo=None)
                if expires < now:
                    self.add_finding(key="TLS-EXPIRED", title="TLS certificate has expired", category="Transport Security",
                                     severity="High", confidence="High", affected=url, source=source,
                                     description=f"The certificate expired on {not_after}.",
                                     remediation="Renew the certificate and automate renewal checks.", cwe="CWE-298",
                                     owasp="A02:2021 Cryptographic Failures", validation_state="Observed", evidence_ids=evidence_ids,
                                     evidence_refs=[f"{source}: certificate notAfter"])
                elif (expires - now).days <= 30:
                    self.add_finding(key="TLS-EXPIRING", title="TLS certificate expires within 30 days", category="Transport Security",
                                     severity="Low", confidence="High", affected=url, source=source,
                                     description=f"The certificate expires on {not_after}.",
                                     remediation="Renew the certificate before expiry.", cwe="CWE-298",
                                     owasp="A02:2021 Cryptographic Failures", validation_state="Observed", evidence_ids=evidence_ids,
                                     evidence_refs=[f"{source}: certificate notAfter"])
            except (ValueError, OverflowError, OSError):
                pass

    async def stage_passive_review(self) -> tuple[str, str, dict[str, Any]]:
        evidence_ids = list(self.obs["evidence_ids"])
        header_summary = {"observed": 0, "imported": 0}
        cookie_summary = {"observed": 0, "imported": 0}

        # Live observations
        if self.obs["headers"]:
            self._header_rules(self.obs["headers"], self.obs["url"] or self.target.url, "live observation", "Observed", evidence_ids)
            header_summary["observed"] += 1
        if self.obs["set_cookies"]:
            self._cookie_rules(self.obs["set_cookies"], self.obs["url"] or self.target.url, "live observation", "Observed", evidence_ids)
            cookie_summary["observed"] += len(self.obs["set_cookies"])
        if self.obs["tls"]:
            self._tls_rules(self.obs["tls"], self.obs["url"] or self.target.url, "live observation", evidence_ids)

        # Imported headers/cookies (standard and comprehensive only)
        if self.imports_enabled:
            seen_header_urls: set[str] = set()
            for item in (self.data.get("imported_headers") or [])[:300]:
                url = item["url"]
                ev_ids = [item["evidence_id"]] if item.get("evidence_id") else []
                if not url.startswith(("http://", "https://")):
                    continue
                # Only review headers of the approved scope origin to avoid unrelated third-party records
                if urlsplit(url).netloc and urlsplit(url).netloc.lower() != (urlsplit(self.target.url).netloc or "").lower() and not self.fixture_mode:
                    continue
                if url in seen_header_urls:
                    continue
                seen_header_urls.add(url)
                hdrs = item.get("headers") or {}
                self._header_rules(hdrs, url, item["source"], "Imported/Unverified", ev_ids)
                header_summary["imported"] += 1
            for item in (self.data.get("imported_cookies") or [])[:300]:
                hdrs = {k.lower(): v for k, v in (item.get("headers") or {}).items()}
                raw = hdrs.get("set-cookie") or hdrs.get("set_cookie")
                if not raw:
                    continue
                # Split comma-separated cookies only when the comma is followed by a new name=.
                flat: list[str] = []
                for v in (raw if isinstance(raw, list) else [raw]):
                    flat.append(str(v))
                if len(flat) == 1 and flat[0].count("=") > 2 and "," in flat[0]:
                    flat = [p.strip() for p in re.split(r",(?=\s*[A-Za-z0-9_\-]+\s*=)", flat[0])]
                ev_ids = []
                self._cookie_rules(flat, item.get("url", self.target.url), item.get("source", "imported evidence"), "Imported/Unverified", ev_ids)
                cookie_summary["imported"] += len(flat)

            # Imported ZAP alerts
            zap = [e for e in self.parsed if e["fmt"] == "zap_json" and e["data"]]
            if zap:
                count = 0
                for entry in zap:
                    for alert in entry["data"].get("alerts", []):
                        instances = alert.get("instances") or []
                        affected = (instances[0].get("uri") if instances else "") or alert.get("site") or self.target.url
                        parameter = (instances[0].get("param") if instances else "") or ""
                        refs = [r.strip() for r in str(alert.get("references", "")).split(",") if r.strip()][:5]
                        self.add_finding(
                            key="ZAP-" + (alert.get("plugin_id") or alert.get("name", "")[:20]), title=alert.get("name", "ZAP alert")[:300],
                            category="Imported Scanner Alert", severity=alert.get("severity", "Unknown"),
                            confidence=str(alert.get("confidence", "Imported/unverified")), affected=str(affected)[:1500], parameter=parameter[:200],
                            source=f"OWASP ZAP imported ({entry['item']['filename']})", description=alert.get("description", "")[:3000],
                            remediation=alert.get("remediation", "") or "Verify the imported alert manually and apply the recommended fix.",
                            references=refs, cwe=alert.get("cwe", ""), owasp="",
                            validation_state="Imported/Unverified", evidence_ids=[entry["item"]["id"]],
                            evidence_refs=[f"imported ZAP report: {entry['item']['filename']} (plugin {alert.get('plugin_id', '')})"],
                        )
                        count += 1
                self.cov("zap_alert_import", "OWASP ZAP alert import (passive correlation)", "passive_review", "performed", alerts=count)
            else:
                self.cov("zap_alert_import", "OWASP ZAP alert import (passive correlation)", "passive_review", "skipped", "No ZAP JSON report supplied.")
            nikto = [e for e in self.parsed if e["fmt"] == "nikto_text" and e["data"]]
            if nikto:
                count = 0
                for entry in nikto:
                    for alert in entry["data"].get("alerts", []):
                        self.add_finding(
                            key="NIKTO", title=alert["name"][:300], category="Imported Scanner Alert",
                            severity=alert.get("severity", "Low"), confidence="Imported/unverified",
                            affected=alert.get("affected", self.target.url)[:1500] or self.target.url,
                            source=f"Nikto imported ({entry['item']['filename']})", description=alert.get("description", ""),
                            remediation=alert.get("remediation", ""), references=[], cwe="",
                            validation_state="Imported/Unverified", evidence_ids=[entry["item"]["id"]],
                            evidence_refs=[f"imported Nikto report: {entry['item']['filename']}"],
                        )
                        count += 1
                self.cov("nikto_report_import", "Nikto text report import (unverified findings)", "passive_review", "performed", findings=count)
            else:
                self.cov("nikto_report_import", "Nikto text report import (unverified findings)", "passive_review", "skipped", "No Nikto text report supplied.")
            if zap or nikto:
                await self._record_imports(zap + nikto)
        else:
            self.cov("cookie_review", "Cookie attribute review (from observed or imported evidence)", "passive_review", "skipped", "Imported evidence review is not enabled for the Quick profile.")
            self.cov("zap_alert_import", "OWASP ZAP alert import (passive correlation)", "passive_review", "skipped", "Imported evidence review is not enabled for the Quick profile.")
            self.cov("nikto_report_import", "Nikto text report import (unverified findings)", "passive_review", "skipped", "Imported evidence review is not enabled for the Quick profile.")

        if header_summary["observed"] or header_summary["imported"]:
            self.cov("header_review", "Security header review", "passive_review", "performed", **header_summary)
        else:
            self.cov("header_review", "Security header review", "passive_review", "skipped", "No HTTP response headers were observed or imported.")
        if cookie_summary["observed"] or cookie_summary["imported"]:
            self.cov("cookie_review", "Cookie attribute review (from observed or imported evidence)", "passive_review", "performed", **cookie_summary)
        elif self.imports_enabled:
            self.cov("cookie_review", "Cookie attribute review (from observed or imported evidence)", "passive_review", "skipped", "No Set-Cookie headers were observed or imported.")

        self.cov("active_scanner_execution", "Active vulnerability scanners (Nikto, SQLMap, ZAP attack, directory brute force, port probing)", "passive_review", "not_applicable", "Prohibited by product policy. Import existing reports instead.")
        self.cov("sqlmap_report_import", "SQLMap report parsing", "passive_review", "unsupported", "Not supported. SQLMap output is kept as inert evidence only.")
        self.cov("whatweb_report_import", "WhatWeb report parsing", "passive_review", "unsupported", "Not supported. Technology indicators come from observed headers and page metadata.")
        msg = f"Passive review complete. {len(self.candidates)} finding candidate(s) recorded."
        return "completed", msg, {"candidates": len(self.candidates), "headers": header_summary, "cookies": cookie_summary}

    # -- Stage 8 -------------------------------------------------------------
    def _review_source_dir(self, root: str) -> dict[str, Any]:
        base = Path(root)
        if not base.is_dir():
            raise ValueError("Local source folder does not exist.")
        files_scanned = 0
        findings = 0
        truncated = False
        parsed_deps: list[dict[str, Any]] = []
        skip_resolved = base.resolve()
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()][:50]
            for fname in filenames[:300]:
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                try:
                    if not str(fpath.resolve()).startswith(str(skip_resolved)):
                        continue
                    rel = str(fpath.relative_to(base)).replace("\\", "/")[:200]
                except ValueError:
                    continue
                if fname in ("requirements.txt", "package.json", "pyproject.toml") and len(Path(rel).parts) <= 3:
                    deps = self._parse_dependencies(fpath, fname)
                    if deps is not None:
                        parsed_deps.append({"file": rel, "dependencies": deps})
                if fpath.suffix.lower() not in SOURCE_EXTS and fname not in (".env", "Dockerfile"):
                    continue
                if files_scanned >= 200:
                    truncated = True
                    break
                try:
                    if fpath.stat().st_size > 512 * 1024:
                        continue
                    raw = fpath.read_bytes()
                    if b"\x00" in raw[:2048]:
                        continue
                    text = raw.decode("utf-8", "replace")
                except OSError:
                    continue
                files_scanned += 1
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if len(line) > 2000:
                        line = line[:2000]
                    for rule in SOURCE_RULES:
                        if rule["pattern"].search(line):
                            if rule["key"] == "SAST-SECRET" and re.search(r"(?i)example|changeme|placeholder|your[_-]|dummy|sample|redacted|\$\{|<[^>]+>|test", line):
                                continue
                            findings += 1
                            self.add_finding(
                                key=rule["key"], title=rule["title"], category="Static Code Review",
                                severity=rule["severity"], confidence=rule["confidence"], affected=f"file:///{rel}:{lineno}",
                                source="local source review", description=rule["description"] + " Review the referenced line in your local editor.",
                                remediation=rule["remediation"], references=[], cwe=rule["cwe"], owasp="",
                                validation_state="Observed", evidence_refs=[f"{rel}:{lineno} (rule {rule['key']})"], evidence_ids=[],
                            )
            if truncated:
                break
        for dep in parsed_deps:
            for name, version in dep["dependencies"]:
                adv = ADVISORIES.get(name.lower())
                if adv and version and _version_lt(version, adv["below"]):
                    self.add_finding(
                        key="DEP-" + name, title=f"Outdated dependency indicator: {name} {version}", category="Vulnerable Components",
                        severity="Medium", confidence="Low", affected=f"file:///{dep['file']}", parameter=name, source="local dependency manifest review",
                        description=f"{name} version {version} is below the fixed version {'.'.join(map(str, adv['below']))}. {adv['note']} Offline advisory check; verify against current advisories.",
                        remediation=f"Upgrade {name} to {'.'.join(map(str, adv['below']))} or later and re-test.", references=[adv["ref"]], cwe="CWE-1104",
                        owasp="A06:2021 Vulnerable and Outdated Components", validation_state="Hypothesis",
                        evidence_refs=[f"{dep['file']}: {name}=={version}"], evidence_ids=[],
                    )
        return {"files_scanned": files_scanned, "findings": findings, "truncated": truncated, "dependency_manifests": parsed_deps}

    def _parse_dependencies(self, path: Path, fname: str) -> list[tuple[str, str]] | None:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            return None
        deps: list[tuple[str, str]] = []
        if fname == "requirements.txt":
            for line in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][0-9A-Za-z.\-+]*)", line)
                if m:
                    deps.append((m.group(1), m.group(2)))
        elif fname == "package.json":
            try:
                data = json.loads(text)
            except (ValueError, json.JSONDecodeError):
                return None
            for section in ("dependencies", "devDependencies"):
                for name, ver in (data.get(section) or {}).items():
                    if isinstance(ver, str):
                        deps.append((str(name), ver.lstrip("^~>= ")))
        else:
            for line in text.splitlines():
                m = re.match(r'^\s*["\']?([A-Za-z0-9_.\-]+)["\']?\s*=\s*["\']\^?~?([0-9][0-9A-Za-z.\-+]*)[\"\']', line)
                if m:
                    deps.append((m.group(1), m.group(2)))
        return deps

    async def stage_defensive_verification(self) -> tuple[str, str, dict[str, Any]]:
        source_dir = (self.params.get("local_source_dir") or "").strip()
        data: dict[str, Any] = {}
        if not source_dir:
            self.cov("local_source_review", "Local source code static review", "defensive_verification", "skipped", "No local source folder was supplied.")
            self.cov("dependency_manifest_review", "Local dependency manifest review", "defensive_verification", "skipped", "No local source folder was supplied.")
            return "skipped", "No local source folder was supplied.", {}
        result = await asyncio.to_thread(self._review_source_dir, source_dir)
        data = {"files_scanned": result["files_scanned"], "static_findings": result["findings"], "truncated": result["truncated"],
                "dependency_manifests": result["dependency_manifests"]}
        self.cov("local_source_review", "Local source code static review", "defensive_verification", "performed",
                 files_scanned=result["files_scanned"], findings=result["findings"], truncated=result["truncated"])
        if result["dependency_manifests"]:
            self.cov("dependency_manifest_review", "Local dependency manifest review", "defensive_verification", "performed",
                     manifests=len(result["dependency_manifests"]),
                     dependencies=sum(len(d["dependencies"]) for d in result["dependency_manifests"]))
        else:
            self.cov("dependency_manifest_review", "Local dependency manifest review", "defensive_verification", "skipped", "No dependency manifest (requirements.txt / package.json / pyproject.toml) was found.")
        self.cov("active_vulnerability_confirmation", "Active vulnerability confirmation tests", "defensive_verification", "not_applicable", "Active exploitation and destructive tests are prohibited. Verification is done with local regression fixtures.")
        # Imported reports provenance check
        unsupported = [e for e in self.parsed if e["fmt"] == "unknown" or (e["data"] is None and not e["binary"])]
        if unsupported:
            self.cov("unsupported_evidence", "Unsupported or malformed imported evidence", "defensive_verification", "unsupported",
                     files=[e["item"]["filename"] for e in unsupported[:10]])
        msg = f"Reviewed {result['files_scanned']} local source file(s); {result['findings']} static finding(s)."
        return "completed", msg, data

    # -- Stage 9 -------------------------------------------------------------
    def _persist_findings(self) -> None:
        merged = self._correlate()
        self._write_findings(merged)

    def _correlate(self) -> list[dict[str, Any]]:
        merged: dict[tuple[str, str, str], dict[str, Any]] = {}
        for cand in self.candidates:
            key = (cand["category"].lower(), cand["affected"].lower()[:500], re.sub(r"\s+", " ", cand["title"].lower())[:300])
            if key not in merged:
                item = dict(cand)
                item["sources"] = [cand["source"]]
                item["evidence_refs"] = list(cand.get("evidence_refs") or [])
                item["evidence_ids"] = list(cand.get("evidence_ids") or [])
                item["merged_count"] = 1
                merged[key] = item
            else:
                item = merged[key]
                item["merged_count"] += 1
                if cand["source"] not in item["sources"]:
                    item["sources"].append(cand["source"])
                for ref in cand.get("evidence_refs") or []:
                    if ref not in item["evidence_refs"]:
                        item["evidence_refs"].append(ref)
                for eid in cand.get("evidence_ids") or []:
                    if eid not in item["evidence_ids"]:
                        item["evidence_ids"].append(eid)

        # Corroboration and contradiction review based on observed evidence
        observed_headers = {k.lower() for k, v in (self.obs.get("headers") or {}).items() if str(v).strip()}
        # Recompute validation states per merged group from raw candidates
        for cand in self.candidates:
            key = (cand["category"].lower(), cand["affected"].lower()[:500], re.sub(r"\s+", " ", cand["title"].lower())[:300])
            merged[key].setdefault("_states", set()).add(cand["validation_state"])
        out = []
        for item in merged.values():
            states = item.pop("_states", set())
            if "Rejected" in states:
                item["validation_state"] = "Rejected"
            elif "Observed" in states and "Imported/Unverified" in states:
                item["validation_state"] = "Corroborated"
                item["description"] += " Corroborated: observed evidence and imported evidence agree on this issue. Confidence is not increased by repetition."
            elif "Observed" in states:
                item["validation_state"] = "Observed"
            elif "Imported/Unverified" in states:
                item["validation_state"] = "Imported/Unverified"
            elif "Hypothesis" in states:
                item["validation_state"] = "Hypothesis"
            else:
                item["validation_state"] = next(iter(states)) if states else "Observed"
            # Contradiction check: imported "missing header" claims that the live observation disproves
            if "Missing " in item["title"] and observed_headers:
                for rule_id, header, title, *_ in HEADER_RULES:
                    if item["title"] == title and (header in observed_headers or (header == "x-frame-options" and "x-frame-options" in observed_headers)):
                        item["validation_state"] = "Rejected"
                        item["description"] += " Rejected during correlation: the header was present in the current observation, which contradicts the imported claim."
            out.append(item)
        out.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["title"]))
        return out

    def _write_findings(self, merged: list[dict[str, Any]]) -> None:
        db = SessionLocal()
        try:
            db.query(Vulnerability).filter(Vulnerability.job_id == self.job_id).delete()
            db.query(FindingEvidenceLink).filter(
                FindingEvidenceLink.finding_id.in_(db.query(Vulnerability.id).filter(Vulnerability.job_id == self.job_id))
            ).delete(synchronize_session=False)
            for item in merged:
                vuln = Vulnerability(
                    project_id=self.project_id, job_id=self.job_id, title=item["title"][:400], category=item["category"][:120],
                    severity=item["severity"], confidence=item["confidence"], affected=item["affected"][:2000],
                    parameter=(item.get("parameter") or "")[:300], source=", ".join(item["sources"])[:160],
                    description=item["description"][:8000], remediation=item["remediation"][:8000],
                    references=item.get("references") or [], cwe=item.get("cwe", ""), owasp=item.get("owasp", ""),
                    validation_state=item["validation_state"],
                )
                db.add(vuln)
                db.flush()
                for eid in item.get("evidence_ids") or []:
                    db.add(FindingEvidenceLink(finding_id=vuln.id, evidence_id=eid, evidence_ref="", note="Linked evidence"))
                for ref in (item.get("evidence_refs") or [])[:10]:
                    db.add(FindingEvidenceLink(finding_id=vuln.id, evidence_id=None, evidence_ref=str(ref)[:500], note="Evidence reference"))
            db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="correlated_findings",
                              data={"count": len(merged), "merged_from": len(self.candidates),
                                    "items": [{"title": m["title"], "severity": m["severity"], "state": m["validation_state"],
                                               "sources": m["sources"], "merged_count": m["merged_count"], "affected": m["affected"]} for m in merged[:200]]}))
            db.commit()
            self.findings_persisted = True
        finally:
            db.close()

    async def stage_correlation(self) -> tuple[str, str, dict[str, Any]]:
        merged = await asyncio.to_thread(self._correlate)
        await asyncio.to_thread(self._write_findings, merged)
        await asyncio.to_thread(self._flush_coverage)
        self.cov("evidence_correlation", "Deterministic evidence correlation and deduplication", "correlation", "performed",
                 candidates=len(self.candidates), findings=len(merged),
                 merged=len(self.candidates) - len(merged),
                 corroborated=sum(1 for m in merged if m["validation_state"] == "Corroborated"),
                 rejected=sum(1 for m in merged if m["validation_state"] == "Rejected"))
        await asyncio.to_thread(self._flush_coverage)
        by_sev: dict[str, int] = {}
        for m in merged:
            by_sev[m["severity"]] = by_sev.get(m["severity"], 0) + 1
        return "completed", f"Correlated {len(self.candidates)} candidate(s) into {len(merged)} finding(s).", {"findings": len(merged), "by_severity": by_sev, "merged": len(self.candidates) - len(merged)}

    def _flush_coverage(self) -> None:
        db = SessionLocal()
        try:
            db.query(CheckCoverage).filter(CheckCoverage.job_id == self.job_id).delete()
            for c in self.coverage.values():
                db.add(CheckCoverage(job_id=self.job_id, check_key=c["check_key"], name=c["name"], stage=c["stage"],
                                     status=c["status"], reason=c["reason"], detail=redact_value(c.get("detail") or {})))
            db.commit()
        finally:
            db.close()

    # -- Stage 10 ------------------------------------------------------------
    async def stage_ai_explanation(self) -> tuple[str, str, dict[str, Any]]:
        provider_id = self.params.get("ai_provider_id")
        if not provider_id:
            self.cov("ai_explanation", "Optional AI explanation of sanitized findings", "ai_explanation", "skipped", "No AI provider selected.")
            return "skipped", "No AI provider selected.", {}
        db = SessionLocal()
        try:
            from ..database.models import AIProvider

            provider = db.get(AIProvider, int(provider_id))
            if provider is None or not provider.enabled:
                self.cov("ai_explanation", "Optional AI explanation of sanitized findings", "ai_explanation", "skipped", "Selected AI provider is missing or disabled.")
                return "skipped", "Selected AI provider is unavailable.", {}
            if provider.kind == "openai_compatible" and not self.params.get("ai_consent_cloud"):
                self.cov("ai_explanation", "Optional AI explanation of sanitized findings", "ai_explanation", "skipped", "Cloud AI consent was not given. Only sanitized summaries would be sent.")
                return "skipped", "Cloud AI consent not given; no data was sent.", {}
            findings = db.query(Vulnerability).filter(Vulnerability.job_id == self.job_id).all()
            summary_lines = [
                f"- [{f.severity}/{f.validation_state}] {f.title} | category={f.category} | affected={f.affected[:120]} | confidence={f.confidence}"
                for f in findings[:40]
            ]
            prompt = (
                "Summarize these sanitized finding titles from a defensive read-only web assessment. "
                "Explain likely impact, uncertainty and defensive next steps. Do not invent findings.\n"
                + ("\n".join(summary_lines) if summary_lines else "No findings were recorded.")
            )
            from ..ai import providers as ai

            text = await asyncio.to_thread(ai.chat_completion, provider, [{"role": "user", "content": prompt}])
            self.ai_summary = text[:8000]
            db.add(ScanResult(job_id=self.job_id, project_id=self.project_id, kind="ai_explanation",
                              data={"provider": provider.name, "kind": provider.kind, "text": self.ai_summary, "note": "Explanation only. AI cannot confirm findings."}))
            db.commit()
        except Exception as exc:  # noqa: BLE001
            self.cov("ai_explanation", "Optional AI explanation of sanitized findings", "ai_explanation", "failed", f"AI explanation unavailable: {type(exc).__name__}: {str(exc)[:160]}")
            self.warnings.append("AI explanation failed; the report was generated without it.")
            return "failed", "AI explanation failed. Report will continue without it.", {}
        finally:
            db.close()
        self.cov("ai_explanation", "Optional AI explanation of sanitized findings", "ai_explanation", "performed", provider=provider.name, provider_kind=provider.kind)
        return "completed", "AI explanation generated from sanitized finding summaries.", {"provider": provider.name, "length": len(self.ai_summary)}

    # -- Stage 11 ------------------------------------------------------------
    async     def stage_report(self) -> tuple[str, str, dict[str, Any]]:
        self.cov("final_report", "Persisted assessment report", "report", "performed", formats=["html", "json", "csv", "markdown", "pdf"])
        await asyncio.to_thread(self._flush_coverage)
        from ..reports.engine import generate_report

        def work() -> dict[str, Any]:
            db = SessionLocal()
            try:
                rep = generate_report(db, kind="assessment", fmt="html", project_id=self.project_id, job_id=self.job_id,
                                      title=f"ZENIQ WebSec Studio Assessment Report - {self.target.origin}")
                return {"report_id": rep["id"], "filename": rep["filename"], "formats": ["pdf", "html", "json", "csv", "markdown"]}
            finally:
                db.close()

        info = await asyncio.to_thread(work)
        self.report_info = info
        return "completed", f"Report generated: {info['filename']}.", info


class ScopeFailure(Exception):
    pass


def make_runner(job_id: str, params: dict[str, Any], evidence_items: list[dict[str, Any]]):
    async def runner(ctx: JobContext) -> None:
        analyzer = Analyzer(ctx, job_id, params, evidence_items)
        await analyzer.run()

    return runner
