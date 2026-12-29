"""Report engine: builds reports from persisted records in five formats."""
from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ..core import config
from ..database.models import (
    AIProvider,
    AssessmentPlan,
    AuthorizationRecord,
    CTFChallenge,
    CheckCoverage,
    Evidence,
    FindingEvidenceLink,
    ForensicCase,
    ImportedReport,
    InvestigationNote,
    InvestigationTimeline,
    JobStage,
    Project,
    Report,
    ScanJob,
    ScanResult,
    ScopeRevision,
    Vulnerability,
)
from ..services import forensics

REPORT_KINDS = {
    "assessment": "Auto Web Analyzer assessment report",
    "recon": "Reconnaissance report",
    "vulnerability": "Vulnerability report",
    "ctf": "CTF investigation report",
    "forensics": "Digital forensics report",
    "network": "Network analysis report",
    "project": "Project summary",
}
FORMATS = ["pdf", "html", "json", "csv", "markdown"]


def _iso(dt: datetime | None) -> str:
    return dt.isoformat() if dt else ""


def build_report_data(
    db: Session,
    *,
    kind: str,
    project_id: int | None = None,
    job_id: str | None = None,
    case_id: int | None = None,
    challenge_id: int | None = None,
) -> dict[str, Any]:
    project = db.get(Project, project_id) if project_id else None
    job = db.get(ScanJob, job_id) if job_id else None
    case = db.get(ForensicCase, case_id) if case_id else None
    challenge = db.get(CTFChallenge, challenge_id) if challenge_id else None
    if project is None and job is not None and job.project_id:
        project = db.get(Project, job.project_id)

    data: dict[str, Any] = {
        "meta": {
            "application": config.APP_NAME,
            "version": config.VERSION,
            "kind": kind,
            "kind_label": REPORT_KINDS.get(kind, kind),
            "generated_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
        },
        "project": {"id": project.id, "name": project.name, "description": project.description, "category": project.category} if project else None,
        "case": {"id": case.id, "case_number": case.case_number, "name": case.name, "description": case.description, "analyst": case.analyst, "status": case.status} if case else None,
        "challenge": {"id": challenge.id, "name": challenge.name, "category": challenge.category, "difficulty": challenge.difficulty, "status": challenge.status, "description": challenge.description, "scope": challenge.scope} if challenge else None,
        "job": None,
        "stages": [],
        "coverage": [],
        "findings": [],
        "evidence": [],
        "imported_reports": [],
        "observations": {},
        "ai_summary": "",
        "scope": None,
        "authorization": None,
        "notes": [],
        "timeline": [],
        "limitations": [],
        "summary": {},
    }

    if job is not None:
        data["job"] = {
            "id": job.id, "module": job.module, "tool": job.tool, "target": job.target, "profile": job.profile,
            "status": job.status, "progress": job.progress, "error": job.error,
            "created_at": _iso(job.created_at), "started_at": _iso(job.started_at), "ended_at": _iso(job.ended_at),
        }
        stages = db.query(JobStage).filter(JobStage.job_id == job.id).order_by(JobStage.stage_no.asc()).all()
        data["stages"] = [
            {"no": s.stage_no, "key": s.key, "name": s.name, "status": s.status, "message": s.message,
             "progress": s.progress, "started_at": _iso(s.started_at), "ended_at": _iso(s.ended_at)}
            for s in stages
        ]
        cov = db.query(CheckCoverage).filter(CheckCoverage.job_id == job.id).all()
        order = {"performed": 0, "skipped": 1, "failed": 2, "unsupported": 3, "not_applicable": 4}
        data["coverage"] = sorted(
            [{"check_key": c.check_key, "name": c.name, "stage": c.stage, "status": c.status, "reason": c.reason} for c in cov],
            key=lambda c: (order.get(c["status"], 9), c["stage"]),
        )
        scope_row = db.query(ScopeRevision).filter(ScopeRevision.job_id == job.id).order_by(ScopeRevision.id.desc()).first()
        if scope_row:
            data["scope"] = {"revision": scope_row.revision, "scope": scope_row.scope, "confirmed_at": _iso(scope_row.created_at)}
            auth = db.query(AuthorizationRecord).filter(AuthorizationRecord.scope_revision_id == scope_row.id).order_by(AuthorizationRecord.id.desc()).first()
            if auth:
                data["authorization"] = {"reference": auth.reference, "statement": auth.statement, "confirmed_by": auth.confirmed_by,
                                         "ownership_verified": auth.ownership_verified, "confirmed_at": _iso(auth.confirmed_at)}

    # findings
    fq = db.query(Vulnerability)
    if job_id:
        fq = fq.filter(Vulnerability.job_id == job_id)
    elif project_id:
        fq = fq.filter(Vulnerability.project_id == project_id)
    elif case_id or challenge_id:
        fq = fq.filter(Vulnerability.id == -1)
    else:
        fq = fq.filter(Vulnerability.id == -1)
    findings = fq.order_by(Vulnerability.id.asc()).all()
    for f in findings:
        links = db.query(FindingEvidenceLink).filter(FindingEvidenceLink.finding_id == f.id).all()
        data["findings"].append(
            {
                "id": f.id, "title": f.title, "category": f.category, "severity": f.severity, "confidence": f.confidence,
                "affected": f.affected, "parameter": f.parameter, "source": f.source, "description": f.description,
                "remediation": f.remediation, "references": f.references or [], "cwe": f.cwe, "owasp": f.owasp,
                "validation_state": f.validation_state, "created_at": _iso(f.created_at),
                "evidence_links": [{"evidence_id": l.evidence_id, "ref": l.evidence_ref, "note": l.note} for l in links],
            }
        )

    # evidence for the scope of this report
    eq = db.query(Evidence)
    if job_id:
        eq = eq.filter((Evidence.job_id == job_id) | (Evidence.job_id.is_(None) & (Evidence.project_id == (project_id or -1))))
    elif case_id:
        eq = eq.filter(Evidence.case_id == case_id)
    elif challenge_id:
        eq = eq.filter(Evidence.challenge_id == challenge_id)
    elif project_id:
        eq = eq.filter(Evidence.project_id == project_id)
    else:
        eq = eq.filter(Evidence.id == -1)
    for ev in eq.order_by(Evidence.id.asc()).all()[:200]:
        data["evidence"].append(
            {"id": ev.id, "filename": ev.filename, "sha256": ev.sha256, "size": ev.size, "category": ev.category,
             "source": ev.source, "created_at": _iso(ev.created_at), "integrity": forensics.sha256_file(ev.stored_path) == ev.sha256 if Path(ev.stored_path).is_file() else False}
        )

    if job_id:
        for rep in db.query(ImportedReport).filter(ImportedReport.job_id == job_id).all():
            data["imported_reports"].append({"filename": rep.filename, "format": rep.format, "sha256": rep.sha256, "summary": rep.summary, "imported_at": _iso(rep.imported_at)})
        for res in db.query(ScanResult).filter(ScanResult.job_id == job_id).all():
            if res.kind == "ai_explanation":
                data["ai_summary"] = (res.data or {}).get("text", "")
            elif res.kind in ("http_observation", "dns_observation", "network_inventory", "content_inventory", "app_inspection"):
                obs = dict(res.data or {})
                obs.pop("body_excerpt", None)
                obs.pop("entries", None)
                data["observations"][res.kind] = obs
        plan = db.query(AssessmentPlan).filter(AssessmentPlan.job_id == job_id).first()
        if plan:
            data["plan"] = plan.plan

    if case_id or challenge_id:
        nq = db.query(InvestigationNote)
        tq = db.query(InvestigationTimeline)
        if case_id:
            nq = nq.filter(InvestigationNote.case_id == case_id)
            tq = tq.filter(InvestigationTimeline.case_id == case_id)
        else:
            nq = nq.filter(InvestigationNote.challenge_id == challenge_id)
            tq = tq.filter(InvestigationTimeline.challenge_id == challenge_id)
        data["notes"] = [{"title": n.title, "content": n.content, "kind": n.kind, "status": n.status, "created_at": _iso(n.created_at)} for n in nq.order_by(InvestigationNote.id.asc()).all()]
        data["timeline"] = [{"ts": _iso(t.ts), "event": t.event, "detail": t.detail} for t in tq.order_by(InvestigationTimeline.ts.asc()).all()]

    by_sev: dict[str, int] = {}
    by_state: dict[str, int] = {}
    for f in data["findings"]:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_state[f["validation_state"]] = by_state.get(f["validation_state"], 0) + 1
    data["summary"] = {"total_findings": len(data["findings"]), "by_severity": by_sev, "by_state": by_state}

    limitations = [
        "All checks are read-only and defensive. Active scanning, directory brute force, port probing and exploit execution are not performed.",
        "Imported findings are unverified evidence until an analyst confirms them.",
        "Technology fingerprints from headers and page metadata are indicators, not proof of versions or vulnerabilities.",
        "Scope ownership is asserted by the operator and is not independently verified.",
        "Missing optional tools or AI providers are recorded as skipped or unsupported checks and do not block other checks.",
    ]
    if job is not None and data["job"]["status"] == "completed_with_warnings":
        limitations.append("The job completed with warnings. See skipped or failed checks in the coverage matrix.")
    data["limitations"] = limitations
    return data


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def render_html(data: dict[str, Any]) -> str:
    m = data["meta"]
    parts: list[str] = []
    parts.append(
        f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{_e(m['kind_label'])} - ZENIQ WebSec Studio</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#f5f8fc;color:#101b2b;margin:0;padding:32px;line-height:1.5}}
.wrap{{max-width:1080px;margin:0 auto;background:#fff;border:1px solid #d7e2ee;border-radius:10px;padding:34px}}
header{{border-bottom:3px solid #36b9f5;padding-bottom:14px;margin-bottom:22px}}
h1{{margin:0;font-size:26px;color:#0b2540}} h2{{margin-top:30px;font-size:18px;color:#0b3a5e;border-bottom:1px solid #dbe6f0;padding-bottom:5px}}
.brand{{font-size:12px;letter-spacing:.14em;color:#12a89b;font-weight:700;text-transform:uppercase}}
table{{border-collapse:collapse;width:100%;margin:10px 0;font-size:13px}}
th,td{{border:1px solid #d7e2ee;padding:7px 9px;text-align:left;vertical-align:top}} th{{background:#eef5fb}}
.crit{{color:#b00020;font-weight:700}} .high{{color:#c2410c;font-weight:700}} .med{{color:#a16207}} .low{{color:#1d4ed8}} .info{{color:#4b5563}}
.badge{{display:inline-block;border:1px solid #cbd5e1;border-radius:999px;padding:1px 9px;font-size:12px;background:#f8fafc}}
.muted{{color:#5b6b7d;font-size:12px}} pre{{white-space:pre-wrap;background:#f6f9fc;border:1px solid #e2ebf3;padding:10px;border-radius:6px;font-size:12px}}
footer{{margin-top:34px;border-top:1px solid #dbe6f0;padding-top:10px;color:#5b6b7d;font-size:12px}}
</style></head><body><div class="wrap">
<header><div class="brand">ZENIQ WebSec Studio</div><h1>{_e(m['kind_label'])}</h1>
<div class="muted">Generated {_e(m['generated_at'])} UTC &middot; Version {_e(m['version'])} &middot; Defensive read-only reporting</div></header>"""
    )
    proj = data.get("project")
    if proj:
        parts.append(f"<h2>Project</h2><p><b>{_e(proj['name'])}</b> ({_e(proj['category'])})<br><span class='muted'>{_e(proj['description'])}</span></p>")
    job = data.get("job")
    if job:
        parts.append("<h2>Assessment overview</h2><table>")
        for label, val in (
            ("Job ID", job["id"]), ("Target", job["target"]), ("Profile", job["profile"]), ("Status", job["status"]),
            ("Started", job["started_at"]), ("Ended", job["ended_at"]), ("Created", job["created_at"]), ("Error", job["error"] or "-"),
        ):
            parts.append(f"<tr><th style='width:180px'>{_e(label)}</th><td>{_e(val)}</td></tr>")
        parts.append("</table>")
    scope = data.get("scope")
    if scope:
        s = scope["scope"]
        parts.append("<h2>Authorization and scope</h2>")
        parts.append(
            f"<p>Scope revision <b>{_e(scope['revision'])}</b>; allowed origins: {_e(', '.join(s.get('allowed_origins', [])))}; "
            f"fixture mode: {'yes (isolated loopback)' if s.get('fixture_mode') else 'no'}; limits: requests={_e(s.get('limits', {}).get('max_requests'))}, "
            f"timeout={_e(s.get('limits', {}).get('timeout_s'))}s, max response={_e(s.get('limits', {}).get('max_response_bytes'))} bytes.</p>"
        )
        auth = data.get("authorization")
        if auth:
            parts.append(
                f"<p>Authorization reference: <b>{_e(auth['reference'])}</b>. Confirmed by {_e(auth['confirmed_by'])} at {_e(auth['confirmed_at'])}. "
                f"Ownership independently verified: {'yes' if auth['ownership_verified'] else 'no (operator assertion only)'}.</p>"
            )
    summary = data.get("summary") or {}
    if summary:
        sev = summary.get("by_severity") or {}
        parts.append("<h2>Executive summary</h2>")
        parts.append(
            f"<p>{summary.get('total_findings', 0)} finding(s) were recorded. "
            + " ".join(f"{_e(k)}: {v}" for k, v in sev.items())
            + "</p>"
        )
        parts.append("<p class='muted'>Findings labelled Observed or Corroborated come from current evidence. "
                     "Findings labelled Imported/Unverified or Hypothesis need analyst review before action.</p>")
    stages = data.get("stages") or []
    if stages:
        parts.append("<h2>Stage execution</h2><table><tr><th>#</th><th>Stage</th><th>Status</th><th>Detail</th></tr>")
        for s in stages:
            parts.append(f"<tr><td>{_e(s['no'])}</td><td>{_e(s['name'])}</td><td>{_e(s['status'])}</td><td>{_e(s['message'])}</td></tr>")
        parts.append("</table>")
    cov = data.get("coverage") or []
    if cov:
        parts.append("<h2>Check coverage</h2><table><tr><th>Check</th><th>Stage</th><th>Status</th><th>Reason / detail</th></tr>")
        for c in cov:
            parts.append(f"<tr><td>{_e(c['name'])}</td><td>{_e(c['stage'])}</td><td>{_e(c['status'])}</td><td>{_e(c['reason'])}</td></tr>")
        parts.append("</table>")
    obs = data.get("observations") or {}
    if obs:
        parts.append("<h2>Observations and imported evidence</h2>")
        http = obs.get("http_observation")
        if http:
            parts.append(f"<p><b>Ordinary HTTP observation</b> ({_e(http.get('source'))}): status {_e(http.get('status'))}, final URL {_e(http.get('final_url'))}, title &quot;{_e(http.get('title'))}&quot;, content type {_e(http.get('content_type'))}.</p>")
            if http.get("technologies"):
                parts.append("<p>Technology indicators (not proof): " + _e(", ".join(t.get("name", "") for t in http["technologies"])) + "</p>")
            hdrs = http.get("headers") or {}
            if hdrs:
                parts.append("<table><tr><th>Response header</th><th>Value (redacted)</th></tr>")
                for k, v in list(hdrs.items())[:40]:
                    parts.append(f"<tr><td>{_e(k)}</td><td>{_e(str(v)[:200])}</td></tr>")
                parts.append("</table>")
        if obs.get("dns_observation"):
            parts.append("<p><b>Ordinary DNS observation</b>: " + _e(json.dumps(obs["dns_observation"].get("records", {}))[:1500]) + "</p>")
        if obs.get("network_inventory"):
            ni = obs["network_inventory"]
            parts.append(f"<p><b>Imported network inventory</b>: {_e(ni.get('source'))}. Hosts: {_e(json.dumps(ni.get('hosts', []))[:1200])}</p>")
        if obs.get("content_inventory"):
            ci = obs["content_inventory"]
            parts.append(f"<p><b>Imported content inventory</b>: {_e(ci.get('count'))} entries, status distribution {_e(json.dumps(ci.get('by_status', {})))}. No discovered path was requested.</p>")
        if obs.get("app_inspection"):
            ai = obs["app_inspection"]
            parts.append(f"<p><b>Application inspection</b>: {_e(ai.get('har_entries'))} HTTP record(s), {_e(ai.get('html_docs'))} HTML document(s), {_e(ai.get('forms'))} form(s), {_e(ai.get('external_links'))} external link(s).</p>")
    findings = data.get("findings") or []
    if findings:
        parts.append("<h2>Findings</h2>")
        for f in findings:
            cls = {"Critical": "crit", "High": "high", "Medium": "med", "Low": "low"}.get(f["severity"], "info")
            parts.append(
                f"<div style='border:1px solid #d7e2ee;border-radius:8px;padding:12px;margin:12px 0'>"
                f"<div><span class='{cls}'>[{_e(f['severity'])}]</span> <b>{_e(f['title'])}</b> "
                f"<span class='badge'>{_e(f['validation_state'])}</span> <span class='badge'>Confidence: {_e(f['confidence'])}</span></div>"
                f"<div class='muted'>{_e(f['category'])} &middot; affected: {_e(f['affected'])}"
                + (f" &middot; parameter: {_e(f['parameter'])}" if f["parameter"] else "")
                + (f" &middot; {_e(f['cwe'])}" if f["cwe"] else "") + (f" &middot; {_e(f['owasp'])}" if f["owasp"] else "")
                + f" &middot; detection source: {_e(f['source'])}</div>"
                f"<p><b>Description.</b> {_e(f['description'])}</p>"
                + (f"<p><b>Remediation.</b> {_e(f['remediation'])}</p>" if f["remediation"] else "")
                + (f"<p class='muted'>References: {_e(', '.join(str(r) for r in f['references']))}</p>" if f["references"] else "")
                + ("<p class='muted'>Evidence: " + _e("; ".join((l['ref'] or f"evidence #{l['evidence_id']}") for l in f["evidence_links"])) + "</p>" if f["evidence_links"] else "")
                + "</div>"
            )
    else:
        parts.append("<h2>Findings</h2><p>No findings were recorded for this report scope.</p>")
    ai_text = data.get("ai_summary")
    if ai_text:
        parts.append("<h2>AI explanation (assistant text, not a finding)</h2><pre>" + _e(ai_text) + "</pre>")
        parts.append("<p class='muted'>AI output is explanation-only. It was generated from sanitized summaries and cannot confirm findings.</p>")
    evs = data.get("evidence") or []
    if evs:
        parts.append("<h2>Evidence register</h2><table><tr><th>ID</th><th>File</th><th>SHA-256</th><th>Size</th><th>Source</th><th>Integrity</th></tr>")
        for ev in evs:
            parts.append(f"<tr><td>{_e(ev['id'])}</td><td>{_e(ev['filename'])}</td><td style='font-family:monospace;font-size:11px'>{_e(ev['sha256'])}</td><td>{_e(ev['size'])}</td><td>{_e(ev['source'])}</td><td>{'intact' if ev['integrity'] else 'MISMATCH'}</td></tr>")
        parts.append("</table>")
    imported = data.get("imported_reports") or []
    if imported:
        parts.append("<h2>Imported reports</h2><table><tr><th>File</th><th>Format</th><th>SHA-256</th><th>Summary</th></tr>")
        for r in imported:
            parts.append(f"<tr><td>{_e(r['filename'])}</td><td>{_e(r['format'])}</td><td style='font-family:monospace;font-size:11px'>{_e(r['sha256'])}</td><td>{_e(json.dumps(r['summary']))}</td></tr>")
        parts.append("</table>")
    notes = data.get("notes") or []
    if notes:
        parts.append("<h2>Analyst notes</h2>")
        for n in notes:
            parts.append(f"<p><b>{_e(n['title'])}</b> <span class='badge'>{_e(n['kind'])}</span><br>{_e(n['content'])}</p>")
    timeline = data.get("timeline") or []
    if timeline:
        parts.append("<h2>Timeline</h2><table><tr><th>Time</th><th>Event</th><th>Detail</th></tr>")
        for t in timeline[:300]:
            parts.append(f"<tr><td>{_e(t['ts'])}</td><td>{_e(t['event'])}</td><td>{_e(t['detail'])}</td></tr>")
        parts.append("</table>")
    parts.append("<h2>Limitations</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in data.get("limitations", [])) + "</ul>")
    parts.append(f"<footer>ZENIQ WebSec Studio {_e(m['version'])} &middot; {_e(m['kind_label'])} &middot; Report generated from persisted records.</footer>")
    parts.append("</div></body></html>")
    return "".join(parts)


def render_markdown(data: dict[str, Any]) -> str:
    m = data["meta"]
    lines = [f"# ZENIQ WebSec Studio - {m['kind_label']}", "", f"Generated: {m['generated_at']} UTC | Version {m['version']}", ""]
    if data.get("project"):
        p = data["project"]
        lines += [f"**Project:** {p['name']} ({p['category']}) - {p['description']}", ""]
    if data.get("job"):
        j = data["job"]
        lines += ["## Assessment overview", "", f"- Job ID: {j['id']}", f"- Target: {j['target']}", f"- Profile: {j['profile']}",
                  f"- Status: {j['status']}", f"- Started: {j['started_at']}", f"- Ended: {j['ended_at']}", ""]
    if data.get("scope"):
        s = data["scope"]["scope"]
        lines += ["## Authorization and scope", "", f"- Scope revision: {data['scope']['revision']}", f"- Allowed origins: {', '.join(s.get('allowed_origins', []))}",
                  f"- Fixture mode: {s.get('fixture_mode')}", f"- Ownership independently verified: {data['scope'].get('ownership_verified', False)}", ""]
        if data.get("authorization"):
            a = data["authorization"]
            lines += [f"- Authorization reference: {a['reference']} (confirmed by {a['confirmed_by']})", ""]
    s = data.get("summary") or {}
    lines += ["## Executive summary", "", f"Total findings: {s.get('total_findings', 0)}"]
    for k, v in (s.get("by_severity") or {}).items():
        lines.append(f"- {k}: {v}")
    lines.append("")
    if data.get("stages"):
        lines += ["## Stage execution", "", "| # | Stage | Status | Detail |", "|---|---|---|---|"]
        for st in data["stages"]:
            lines.append(f"| {st['no']} | {st['name']} | {st['status']} | {st['message'].replace('|', '/')} |")
        lines.append("")
    if data.get("coverage"):
        lines += ["## Check coverage", "", "| Check | Stage | Status | Reason |", "|---|---|---|---|"]
        for c in data["coverage"]:
            lines.append(f"| {c['name']} | {c['stage']} | {c['status']} | {(c['reason'] or '').replace('|', '/')} |")
        lines.append("")
    lines += ["## Findings", ""]
    if not data.get("findings"):
        lines.append("No findings were recorded for this report scope.")
    for f in data.get("findings") or []:
        lines += [f"### [{f['severity']}] {f['title']}", "",
                  f"- State: {f['validation_state']} | Confidence: {f['confidence']} | Category: {f['category']}",
                  f"- Affected: {f['affected']}" + (f" | Parameter: {f['parameter']}" if f["parameter"] else ""),
                  f"- Detection source: {f['source']}" + (f" | {f['cwe']}" if f["cwe"] else "") + (f" | {f['owasp']}" if f["owasp"] else ""),
                  "", f["description"], ""]
        if f["remediation"]:
            lines += [f"**Remediation:** {f['remediation']}", ""]
        if f["references"]:
            lines += [f"**References:** {', '.join(str(r) for r in f['references'])}", ""]
    if data.get("ai_summary"):
        lines += ["## AI explanation (assistant text, not a finding)", "", data["ai_summary"], ""]
    if data.get("evidence"):
        lines += ["## Evidence register", "", "| ID | File | SHA-256 | Integrity |", "|---|---|---|---|"]
        for ev in data["evidence"]:
            lines.append(f"| {ev['id']} | {ev['filename']} | {ev['sha256']} | {'intact' if ev['integrity'] else 'MISMATCH'} |")
        lines.append("")
    lines += ["## Limitations", ""] + [f"- {x}" for x in data.get("limitations", [])]
    return "\n".join(lines) + "\n"


def render_csv(data: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["finding_id", "title", "category", "severity", "confidence", "validation_state", "affected", "parameter",
                     "source", "cwe", "owasp", "description", "remediation", "references"])
    for f in data.get("findings") or []:
        writer.writerow([f["id"], f["title"], f["category"], f["severity"], f["confidence"], f["validation_state"], f["affected"],
                         f["parameter"], f["source"], f["cwe"], f["owasp"], f["description"], f["remediation"], " | ".join(str(r) for r in f["references"])])
    return buf.getvalue()


def render_pdf(data: dict[str, Any], dest: str) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1x", parent=styles["Heading1"], fontSize=18, textColor=colors.HexColor("#0b2540"), spaceAfter=4)
    h2 = ParagraphStyle("h2x", parent=styles["Heading2"], fontSize=12.5, textColor=colors.HexColor("#0b3a5e"), spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("bodyx", parent=styles["BodyText"], fontSize=8.8, leading=12)
    small = ParagraphStyle("smallx", parent=body, fontSize=7.6, leading=10, textColor=colors.HexColor("#4b5563"))

    def esc(text: Any) -> str:
        return html.escape(str(text or "")).replace("\n", "<br/>")

    story: list[Any] = []
    m = data["meta"]
    story.append(Paragraph("ZENIQ WebSec Studio", small))
    story.append(Paragraph(esc(m["kind_label"]), h1))
    story.append(Paragraph(esc(f"Generated {m['generated_at']} UTC | Version {m['version']} | Defensive read-only reporting"), small))
    story.append(Spacer(1, 6 * mm))
    if data.get("project"):
        p = data["project"]
        story.append(Paragraph("Project", h2))
        story.append(Paragraph(esc(f"{p['name']} ({p['category']}) - {p['description']}"), body))
    if data.get("job"):
        j = data["job"]
        rows = [[Paragraph("Field", small), Paragraph("Value", small)]]
        for label, val in (("Job ID", j["id"]), ("Target", j["target"]), ("Profile", j["profile"]), ("Status", j["status"]),
                           ("Started", j["started_at"]), ("Ended", j["ended_at"])):
            rows.append([Paragraph(esc(label), small), Paragraph(esc(val), small)])
        story.append(Paragraph("Assessment overview", h2))
        t = Table(rows, colWidths=[35 * mm, 140 * mm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef5fb"))]))
        story.append(t)
    if data.get("scope"):
        s = data["scope"]["scope"]
        auth = data.get("authorization") or {}
        story.append(Paragraph("Authorization and scope", h2))
        story.append(Paragraph(esc(
            f"Scope revision {data['scope']['revision']}; allowed origins: {', '.join(s.get('allowed_origins', []))}; "
            f"fixture mode: {s.get('fixture_mode')}; authorization reference: {auth.get('reference', '-')}; "
            f"ownership independently verified: {auth.get('ownership_verified', False)}. "
            f"Limits: requests={s.get('limits', {}).get('max_requests')}, timeout={s.get('limits', {}).get('timeout_s')}s."
        ), body))
    s = data.get("summary") or {}
    story.append(Paragraph("Executive summary", h2))
    story.append(Paragraph(esc(f"Total findings: {s.get('total_findings', 0)}. " + ", ".join(f"{k}: {v}" for k, v in (s.get("by_severity") or {}).items())), body))
    if data.get("stages"):
        story.append(Paragraph("Stage execution", h2))
        rows = [[Paragraph(x, small) for x in ("#", "Stage", "Status", "Detail")]]
        for st in data["stages"]:
            rows.append([Paragraph(esc(st["no"]), small), Paragraph(esc(st["name"]), small), Paragraph(esc(st["status"]), small), Paragraph(esc(st["message"][:160]), small)])
        t = Table(rows, colWidths=[8 * mm, 46 * mm, 20 * mm, 101 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef5fb"))]))
        story.append(t)
    if data.get("coverage"):
        story.append(Paragraph("Check coverage", h2))
        rows = [[Paragraph(x, small) for x in ("Check", "Stage", "Status", "Reason")]]
        for c in data["coverage"]:
            rows.append([Paragraph(esc(c["name"][:120]), small), Paragraph(esc(c["stage"]), small), Paragraph(esc(c["status"]), small), Paragraph(esc((c["reason"] or "")[:160]), small)])
        t = Table(rows, colWidths=[66 * mm, 25 * mm, 20 * mm, 64 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef5fb"))]))
        story.append(t)
    story.append(Paragraph("Findings", h2))
    if not data.get("findings"):
        story.append(Paragraph("No findings were recorded for this report scope.", body))
    for f in data.get("findings") or []:
        story.append(Paragraph(esc(f"[{f['severity']}] {f['title']}"), ParagraphStyle("fx", parent=body, fontName="Helvetica-Bold", textColor=colors.HexColor("#0b3a5e"), spaceBefore=5)))
        story.append(Paragraph(esc(f"State: {f['validation_state']} | Confidence: {f['confidence']} | {f['category']} | Affected: {f['affected']}"
                                   + (f" | {f['cwe']}" if f["cwe"] else "") + f" | Source: {f['source']}"), small))
        story.append(Paragraph(esc(f["description"]), body))
        if f["remediation"]:
            story.append(Paragraph(esc(f"Remediation: {f['remediation']}"), body))
    if data.get("ai_summary"):
        story.append(Paragraph("AI explanation (assistant text, not a finding)", h2))
        story.append(Paragraph(esc(data["ai_summary"][:6000]), body))
    if data.get("evidence"):
        story.append(Paragraph("Evidence register", h2))
        rows = [[Paragraph(x, small) for x in ("ID", "File", "SHA-256", "Integrity")]]
        for ev in data["evidence"][:100]:
            rows.append([Paragraph(esc(ev["id"]), small), Paragraph(esc(ev["filename"][:50]), small), Paragraph(esc(ev["sha256"]), small), Paragraph("intact" if ev["integrity"] else "MISMATCH", small)])
        t = Table(rows, colWidths=[10 * mm, 46 * mm, 102 * mm, 16 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef5fb"))]))
        story.append(t)
    story.append(Paragraph("Limitations", h2))
    for x in data.get("limitations", []):
        story.append(Paragraph(esc("- " + x), small))
    doc = SimpleDocTemplate(dest, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=15 * mm, bottomMargin=15 * mm,
                            title=f"ZENIQ - {m['kind_label']}", author="ZENIQ WebSec Studio")
    doc.build(story)


def generate_report(
    db: Session,
    *,
    kind: str = "assessment",
    fmt: str = "html",
    project_id: int | None = None,
    job_id: str | None = None,
    case_id: int | None = None,
    challenge_id: int | None = None,
    title: str = "",
) -> dict[str, Any]:
    if kind not in REPORT_KINDS:
        raise ValueError(f"Unsupported report kind: {kind}")
    fmt = (fmt or "html").lower()
    if fmt == "md":
        fmt = "markdown"
    if fmt not in FORMATS:
        raise ValueError(f"Unsupported report format: {fmt}")
    data = build_report_data(db, kind=kind, project_id=project_id, job_id=job_id, case_id=case_id, challenge_id=challenge_id)
    title = title.strip() or f"ZENIQ {REPORT_KINDS[kind]}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ext = {"markdown": "md", "html": "html", "json": "json", "csv": "csv", "pdf": "pdf"}[fmt]
    filename = f"zeniq-{kind}-{stamp}-{job_id[:8] if job_id else 'scope'}.{ext}"
    dest = config.reports_dir() / filename
    if fmt == "html":
        dest.write_text(render_html(data), encoding="utf-8")
    elif fmt == "markdown":
        dest.write_text(render_markdown(data), encoding="utf-8")
    elif fmt == "json":
        dest.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    elif fmt == "csv":
        dest.write_text(render_csv(data), encoding="utf-8")
    elif fmt == "pdf":
        render_pdf(data, str(dest))
    row = Report(project_id=data["project"]["id"] if data.get("project") else project_id, job_id=job_id,
                 case_id=case_id, challenge_id=challenge_id, kind=kind, fmt=fmt, title=title[:300],
                 filename=filename, path=str(dest.resolve()))
    db.add(row)
    db.commit()
    return {"id": row.id, "filename": filename, "path": row.path, "fmt": fmt, "kind": kind, "title": row.title,
            "created_at": row.created_at.isoformat() if row.created_at else None, "summary": data.get("summary", {})}
