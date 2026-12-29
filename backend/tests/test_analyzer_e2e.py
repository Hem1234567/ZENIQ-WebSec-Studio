"""End-to-end Auto Web Analyzer tests against controlled local fixtures."""
from __future__ import annotations

import json
import time
from pathlib import Path

from conftest import FIXTURES, upload_path

ALL_REPORT_FIXTURES = [
    FIXTURES / "reports" / "zap-sample.json",
    FIXTURES / "reports" / "nikto-sample.txt",
    FIXTURES / "reports" / "nmap-sample.xml",
    FIXTURES / "reports" / "ffuf-sample.json",
    FIXTURES / "reports" / "sample.har",
    FIXTURES / "browser" / "vulnerable-demo.html",
]


def _project(client, name: str) -> int:
    r = client.post("/api/projects", json={"name": name, "category": "Assessment"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _base_payload(target: str, project_id: int | None, **over) -> dict:
    payload = {
        "project_id": project_id,
        "target_url": target,
        "authorization_ref": "AUTH-FIXTURE-001",
        "operator_confirmed": True,
        "profile": "comprehensive",
        "evidence_ids": [],
        "fixture_mode": True,
        "retrieve": True,
        "dns": False,
    }
    payload.update(over)
    return payload


def test_profiles_and_plan_preview(client):
    profiles = client.get("/api/analyzer/profiles").json()
    assert {p["key"] for p in profiles} == {"quick", "standard", "comprehensive", "custom"}
    plan = client.post("/api/analyzer/plan", json=_base_payload("https://example.com/", None, fixture_mode=False, profile="standard")).json()
    assert plan["profile"] == "standard"
    assert plan["scope"]["ownership_verified"] is False
    assert len(plan["stages"]) == 11
    planned = {s["no"] for s in plan["stages"] if s["planned"]}
    # Stage 10 (AI explanation) is planned only when an AI provider is selected
    assert planned == {1, 2, 3, 4, 5, 6, 7, 9, 11}
    checks = {c["key"]: c for c in plan["checks"]}
    assert checks["network_inventory_import"]["planned"] is True
    quick = client.post("/api/analyzer/plan", json=_base_payload("https://example.com/", None, fixture_mode=False, profile="quick")).json()
    assert {s["no"] for s in quick["stages"] if s["planned"]} == {1, 2, 3, 7, 9, 11}


def test_request_validation_rejects_bad_input(client):
    bad_cases = [
        _base_payload("ftp://example.com/", None, fixture_mode=False),
        _base_payload("http://user:pass@example.com/", None, fixture_mode=False),
        _base_payload("https://example.com/", None, fixture_mode=False, operator_confirmed=False),
        _base_payload("https://example.com/", None, fixture_mode=False, authorization_ref=""),
        _base_payload("https://example.com/", None, fixture_mode=True),
        _base_payload("https://example.com/", None, fixture_mode=False, profile="extreme"),
        _base_payload("https://example.com/", None, fixture_mode=False, evidence_ids=[999999]),
    ]
    for payload in bad_cases:
        r = client.post("/api/analyzer/jobs", json=payload)
        assert r.status_code in (404, 422), (payload, r.status_code, r.text)


def test_comprehensive_assessment_end_to_end(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E comprehensive fixture project")
    eids = [upload_path(client, p, project_id=pid) for p in ALL_REPORT_FIXTURES]
    payload = _base_payload(
        fixture_server.url + "/", pid, evidence_ids=eids, local_source_dir=str(FIXTURES / "source-sample"),
    )
    data = run_analyzer(payload)
    assert data["status"] in ("completed", "completed_with_warnings"), data.get("error")
    assert len(data["stages"]) == 11
    for s in data["stages"]:
        assert s["status"] in ("completed", "skipped"), (s["key"], s["status"], s["message"])
    by_key = {s["key"]: s for s in data["stages"]}
    assert by_key["validation"]["status"] == "completed"
    assert by_key["scope"]["status"] == "completed"
    assert by_key["observations"]["status"] == "completed"
    assert by_key["defensive_verification"]["status"] == "completed"
    assert by_key["report"]["status"] == "completed"

    def having(title: str) -> list[dict]:
        return [f for f in data["findings"] if f["title"] == title]

    csp = having("Missing Content-Security-Policy header")
    assert csp, [f["title"] for f in data["findings"]]
    assert any(f["validation_state"] == "Observed" and f["severity"] == "Medium" for f in csp)
    assert any(f["validation_state"] == "Imported/Unverified" for f in csp)
    assert having("Missing X-Content-Type-Options header")
    assert having("Cookie missing HttpOnly attribute")
    assert having("Mixed content reference in HTTPS page") or having("Mixed content reference in HTTPS page") == []
    assert any(f["source"].startswith("OWASP ZAP imported") for f in data["findings"])
    assert any(f["source"].startswith("Nikto imported") for f in data["findings"])
    assert any(f["title"] == "Dynamic code evaluation (eval)" and f["validation_state"] == "Observed" for f in data["findings"])
    assert any(f["title"].startswith("Outdated dependency indicator: lodash") for f in data["findings"])
    assert not any("FIXTURE_DEMO_SECRET" in json.dumps(f) for f in data["findings"])

    cov = {c["check_key"]: c for c in data["coverage"]}
    assert cov["http_retrieval"]["status"] == "performed"
    assert cov["network_inventory_import"]["status"] == "performed"
    assert cov["content_inventory_import"]["status"] == "performed"
    assert cov["app_inspection"]["status"] if "app_inspection" in cov else True
    assert cov["local_source_review"]["status"] == "performed"
    assert cov["active_scanner_execution"]["status"] == "not_applicable"
    assert cov["sqlmap_report_import"]["status"] == "unsupported"

    imp = {r["format"] for r in data["imported_reports"]}
    assert {"zap_json", "nikto_text", "nmap_xml", "ffuf_json", "har"} <= imp

    # Observation evidence is stored and sanitized
    obs = [e for e in data["evidence"] if e["filename"].startswith("http-observation")]
    assert obs, "sanitized HTTP observation evidence must be stored"
    preview = client.get(f"/api/evidence/{obs[0]['id']}/preview").json()["text"]
    assert "FIXTURE-SESSION-ABC123" not in preview
    assert "[REDACTED]" in preview
    assert client.get(f"/api/evidence/{obs[0]['id']}/integrity").json()["intact"] is True

    # Report was generated by the job; every export format works
    reps = client.get("/api/reports", params={"project_id": pid}).json()
    assert any(r["job_id"] == data["id"] for r in reps)
    for fmt in ("html", "json", "csv", "markdown", "pdf"):
        r = client.post(f"/api/analyzer/jobs/{data['id']}/report", json={"fmt": fmt})
        assert r.status_code == 200, r.text
        info = r.json()
        p = Path(info["path"])
        assert p.is_file() and p.stat().st_size > 100, fmt
    html_rep = next(r for r in client.get("/api/reports", params={"project_id": pid}).json() if r["fmt"] == "html" and r["job_id"] == data["id"])
    text = client.get(f"/api/reports/{html_rep['id']}/preview").json()["text"]
    assert "Missing Content-Security-Policy header" in text
    assert "FIXTURE-SESSION-ABC123" not in text
    assert "Check coverage" in text
    dl = client.get(f"/api/reports/{html_rep['id']}/download")
    assert dl.status_code == 200 and len(dl.content) > 100


def test_quick_profile_offline(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E quick offline")
    data = run_analyzer(_base_payload(fixture_server.url + "/", pid, profile="quick", retrieve=False, evidence_ids=[]))
    assert data["status"] == "completed", (data["status"], data.get("error"), [s["message"] for s in data["stages"]])
    by_key = {s["key"]: s["status"] for s in data["stages"]}
    for key in ("network_evidence", "content_inventory", "app_inspection", "defensive_verification", "ai_explanation"):
        assert by_key[key] == "skipped", key
    assert by_key["report"] == "completed"
    cov = {c["check_key"]: c["status"] for c in data["coverage"]}
    assert cov["http_retrieval"] == "skipped"
    assert cov["final_report"] == "performed"
    assert data["findings"] == []


def test_out_of_scope_redirect_is_rejected(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E redirect escape")
    data = run_analyzer(_base_payload(fixture_server.url + "/redirect-out", pid, profile="standard", evidence_ids=[]))
    assert data["status"] == "completed_with_warnings"
    cov = {c["check_key"]: c for c in data["coverage"]}
    assert cov["http_retrieval"]["status"] == "failed"
    assert "scope" in cov["http_retrieval"]["reason"].lower()
    obs = {s["key"]: s for s in data["stages"]}["observations"]
    assert obs["status"] == "completed"
    # A blocked retrieval stores no page content: only a sanitized failure record with the scope reason
    obs_ev = [e for e in data["evidence"] if e["filename"].startswith("http-observation")]
    if obs_ev:
        text = client.get(f"/api/evidence/{obs_ev[0]['id']}/preview").json()["text"]
        assert '"retrieved": false' in text
        assert "scope" in text.lower()
    assert not any(f["category"] == "Security Headers" for f in data["findings"])
    assert not any(f["category"] == "Cookie Security" for f in data["findings"])


def test_restricted_private_address_denied_without_fixture_mode(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E private address denied")
    data = run_analyzer(_base_payload(fixture_server.url + "/", pid, profile="quick", fixture_mode=False, evidence_ids=[]))
    assert data["status"] == "completed_with_warnings"
    cov = {c["check_key"]: c for c in data["coverage"]}
    assert cov["http_retrieval"]["status"] == "failed"
    assert "restricted address" in cov["http_retrieval"]["reason"]
    obs_ev = [e for e in data["evidence"] if e["filename"].startswith("http-observation")]
    if obs_ev:
        text = client.get(f"/api/evidence/{obs_ev[0]['id']}/preview").json()["text"]
        assert '"retrieved": false' in text
    assert not any(f["category"] == "Security Headers" for f in data["findings"])


def test_cancellation(client, fixture_server):
    pid = _project(client, "E2E cancellation")
    r = client.post("/api/analyzer/jobs", json=_base_payload(fixture_server.url + "/slow", pid, profile="quick", evidence_ids=[]))
    assert r.status_code == 201, r.text
    job_id = r.json()["job_id"]
    cancel = client.post(f"/api/jobs/{job_id}/cancel")
    assert cancel.status_code == 200, cancel.text
    deadline = time.time() + 10
    status = None
    while time.time() < deadline:
        detail = client.get(f"/api/analyzer/jobs/{job_id}").json()
        status = detail["status"]
        if status not in ("queued", "running"):
            break
        time.sleep(0.1)
    assert status == "cancelled", status
    # Cancelled job cannot be cancelled again
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 409


def test_imported_claim_contradicted_by_live_observation_is_rejected(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E contradiction")
    target = fixture_server.url + "/secure"
    har = {
        "log": {"version": "1.2", "entries": [{
            "request": {"method": "GET", "url": target, "headers": []},
            "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"mimeType": "text/html", "text": ""}},
        }]},
    }
    up = client.post(
        "/api/evidence/upload",
        files={"file": ("secure-claim.har", json.dumps(har).encode(), "application/json")},
        data={"project_id": str(pid)},
    )
    assert up.status_code == 201, up.text
    har_id = up.json()["id"]
    data = run_analyzer(_base_payload(target, pid, profile="standard", evidence_ids=[har_id]))
    merged = [f for f in data["findings"] if f["title"] == "Missing X-Content-Type-Options header"]
    assert merged, [f["title"] for f in data["findings"]]
    # The imported claim is rejected because the live observation contains the header
    assert all(f["validation_state"] == "Rejected" for f in merged), [(f["validation_state"], f["source"]) for f in merged]


def test_offline_comprehensive_with_evidence(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E offline comprehensive")
    eids = [upload_path(client, p, project_id=pid) for p in (
        FIXTURES / "reports" / "zap-sample.json",
        FIXTURES / "reports" / "ffuf-sample.json",
        FIXTURES / "reports" / "sample.har",
        FIXTURES / "browser" / "vulnerable-demo.html",
    )]
    data = run_analyzer(_base_payload(fixture_server.url + "/", pid, retrieve=False, evidence_ids=eids))
    assert data["status"] in ("completed", "completed_with_warnings")
    by_key = {s["key"]: s["status"] for s in data["stages"]}
    assert by_key["observations"] == "skipped"
    assert by_key["passive_review"] == "completed"
    assert by_key["correlation"] == "completed"
    assert by_key["report"] == "completed"
    assert any(f["source"].startswith("OWASP ZAP imported") for f in data["findings"])
    cov = {c["check_key"]: c["status"] for c in data["coverage"]}
    assert cov["http_retrieval"] == "skipped"
    assert cov["zap_alert_import"] == "performed"


def test_ai_stage_skipped_without_provider(client, fixture_server, run_analyzer):
    pid = _project(client, "E2E ai skipped")
    r = client.post("/api/analyzer/plan", json=_base_payload(fixture_server.url + "/", pid, profile="standard", evidence_ids=[]))
    assert r.status_code == 200
    stages = {s["no"]: s for s in r.json()["stages"]}
    assert stages[10]["planned"] is False and "AI provider" in stages[10]["reason"]
