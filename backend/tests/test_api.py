"""API surface tests: auth, projects, evidence, tools, HTTP, CTF, forensics, network, AI, reports, backup."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.websockets import WebSocketDisconnect

from conftest import FIXTURES, HEADERS, TOKEN, upload_path


def _project(client, name="API test project") -> int:
    r = client.post("/api/projects", json={"name": name, "description": "tests", "category": "General"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_health_is_public_and_auth_is_enforced(client):
    anon = client.get("/api/system/health", headers={"X-ZENIQ-Token": ""})
    # health route needs GET; verify public endpoint separately with raw header removal
    r = client.get("/api/system/health", headers={"X-ZENIQ-Token": "wrong"})
    assert r.status_code == 200
    assert anon.status_code in (200, 401)
    assert client.get("/api/projects", headers={"X-ZENIQ-Token": "wrong"}).status_code == 401
    r2 = client.get("/api/projects", headers={"X-ZENIQ-Token": ""})
    assert r2.status_code == 401
    assert client.get("/api/dashboard").status_code == 200


def test_dashboard_and_system_status(client):
    dash = client.get("/api/dashboard").json()
    for key in ("stats", "activity", "active_jobs", "recent_projects", "recent_reports", "tool_health", "recent_activity"):
        assert key in dash
    assert len(dash["activity"]) == 14
    assert "severity" in dash["stats"]
    status = client.get("/api/system/status").json()
    assert status["backend"] == "connected" and status["version"]


def test_projects_lifecycle_and_export(client):
    pid = _project(client, "Lifecycle project")
    r = client.put(f"/api/projects/{pid}", json={"name": "Renamed project", "description": "d2", "category": "CTF"})
    assert r.status_code == 200 and r.json()["name"] == "Renamed project"
    t = client.post(f"/api/projects/{pid}/targets", json={"url": "https://example.com/app", "notes": "n"})
    assert t.status_code == 201 and t.json()["host"] == "example.com"
    detail = client.get(f"/api/projects/{pid}").json()
    assert len(detail["targets"]) == 1
    exp = client.get(f"/api/projects/{pid}/export").json()
    assert exp["data"]["format"] == "zeniq-project-v1" and Path(exp["path"]).is_file()
    imp = client.post("/api/projects/import", json=exp["data"])
    assert imp.status_code == 201 and "(imported)" in imp.json()["name"]
    assert client.delete(f"/api/projects/{pid}").status_code == 400  # confirm required
    assert client.delete(f"/api/projects/{pid}", params={"confirm": "true"}).status_code == 200
    assert client.get(f"/api/projects/{pid}").status_code == 404
    assert client.get("/api/search", params={"q": "Renamed"}).status_code == 200


def test_settings_persist_and_backup_restore(client):
    before = client.get("/api/settings").json()
    assert "security" in before and "general" in before
    r = client.put("/api/settings", json={"settings": {"general": {"theme": "light"}, "appearance": {"font_size": 15}}})
    assert r.status_code == 200
    after = client.get("/api/settings").json()
    assert after["general"]["theme"] == "light" and after["appearance"]["font_size"] == 15
    backup = client.post("/api/settings/backup")
    assert backup.status_code == 200 and Path(backup.json()["path"]).is_file()
    client.put("/api/settings", json={"settings": {"general": {"theme": "dark"}}})
    restore = client.post("/api/settings/restore", json={"path": backup.json()["path"]})
    assert restore.status_code == 200, restore.text
    assert client.get("/api/settings").json()["general"]["theme"] == "light"
    assert client.post("/api/settings/restore", json={"path": str(FIXTURES / "reports" / "zap-sample.json")}).status_code == 422
    client.put("/api/settings", json={"settings": {"general": {"theme": "dark"}}})


def test_tools_health_detection(client):
    tools = client.post("/api/tools/refresh").json()
    names = {t["name"]: t for t in tools}
    assert "python_http_client" in names and names["python_http_client"]["installed"] is True
    assert names["nmap"]["integration"] == "import_only" and names["nmap"]["installed"] is True
    assert names["owasp_zap"]["integration"] == "import_only"
    assert names["tshark"]["integration"] == "executable"
    # Setting a path for a missing executable works and reports health
    r = client.post("/api/tools/tshark/path", json={"path": "C:/does/not/exist.exe"})
    assert r.status_code == 422
    assert client.post("/api/tools/nmap/path", json={"path": "C:/does/not/exist.exe"}).status_code == 422
    assert client.get("/api/tools/python_http_client/health").json()["installed"] is True


def test_evidence_upload_preview_analysis(client):
    pid = _project(client, "Evidence project")
    up = client.post(
        "/api/evidence/upload",
        files={"file": ("clue.txt", b"ZENIQ{fixture_flag_123} sample clue\n", "text/plain")},
        data={"project_id": str(pid), "category": "CTF", "notes": "hello"},
    )
    assert up.status_code == 201, up.text
    ev = up.json()
    assert ev["sha256"] and ev["size"] == 36
    preview = client.get(f"/api/evidence/{ev['id']}/preview").json()
    assert "fixture_flag_123" in preview["text"]
    integrity = client.get(f"/api/evidence/{ev['id']}/integrity").json()
    assert integrity["intact"] is True
    analysis = client.post(f"/api/evidence/{ev['id']}/analyze").json()
    assert analysis["hashes"]["sha256"] == ev["sha256"]
    assert any("sample clue" in s for s in analysis["strings_sample"])
    # Path import of a missing file fails cleanly
    assert client.post("/api/evidence/import-path", json={"path": str(FIXTURES / "nope.bin")}).status_code == 404


def test_http_inspector_import_and_local_fixture(client, fixture_server):
    pid = _project(client, "HTTP project")
    har_id = upload_path(client, FIXTURES / "reports" / "sample.har", project_id=pid)
    r = client.post("/api/http/import", json={"evidence_id": har_id})
    assert r.status_code == 200 and r.json()["imported"] == 2
    history = client.get("/api/http/history", params={"project_id": pid}).json()
    assert len(history) == 2
    first = client.get(f"/api/http/history/{history[-1]['id']}").json()
    assert first["method"] == "GET"
    # Secrets are redacted in stored headers and bodies
    assert first["req_headers"]["Cookie"] == "[REDACTED]"
    assert "FIXTURE-SECRET-VALUE" not in json.dumps(first)
    login = client.get(f"/api/http/history/{history[0]['id']}").json()
    assert "FIXTURE-BEARER-TOKEN" not in json.dumps(login)
    assert login["req_headers"]["Authorization"] == "[REDACTED]"
    # Local fixture send only allows loopback
    ok = client.post("/api/http/local-fixture", json={"method": "POST", "url": fixture_server.url + "/echo", "headers": {"X-Test": "1"}, "body": "demo"})
    assert ok.status_code == 200 and ok.json()["status"] == 200 and ok.json()["mode"] == "isolated_local_fixture"
    bad = client.post("/api/http/local-fixture", json={"method": "GET", "url": "https://example.com/"})
    assert bad.status_code == 422
    # Raw HTTP import
    raw_id = upload_path(client, FIXTURES / "reports" / "raw-http-sample.txt", project_id=pid)
    r2 = client.post("/api/http/import", json={"evidence_id": raw_id})
    assert r2.status_code == 200 and r2.json()["imported"] == 1
    assert client.delete(f"/api/http/history/{history[0]['id']}").status_code == 200


def test_content_inventory_import(client):
    pid = _project(client, "Content project")
    for name, expected in (("ffuf-sample.json", 3), ("ffuf-sample.csv", 2), ("gobuster-sample.txt", 3), ("sitemap-sample.xml", 3)):
        eid = upload_path(client, FIXTURES / "reports" / name, project_id=pid)
        r = client.post("/api/content/import", json={"evidence_id": eid, "project_id": pid})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["count"] == expected, name
        assert "No path was requested" in body["note"]
    har_id = upload_path(client, FIXTURES / "reports" / "sample.har", project_id=pid)
    assert client.post("/api/content/import", json={"evidence_id": har_id}).status_code == 422
    items = client.get("/api/content/items", params={"project_id": pid}).json()
    assert items["count"] >= 3 and all("path" in e for e in items["entries"])


def test_vulnerability_lab_import_and_triage(client):
    pid = _project(client, "Vuln lab project")
    zap_id = upload_path(client, FIXTURES / "reports" / "zap-sample.json", project_id=pid)
    r = client.post("/api/vulnerabilities/import", json={"evidence_id": zap_id, "project_id": pid})
    assert r.status_code == 200 and r.json()["imported"] == 2
    nikto_id = upload_path(client, FIXTURES / "reports" / "nikto-sample.txt", project_id=pid)
    r2 = client.post("/api/vulnerabilities/import", json={"evidence_id": nikto_id, "project_id": pid})
    assert r2.status_code == 200 and r2.json()["imported"] == 3
    findings = client.get("/api/vulnerabilities", params={"project_id": pid}).json()
    assert len(findings) == 5
    assert all(f["validation_state"] == "Imported/Unverified" for f in findings)
    fid = findings[0]["id"]
    patched = client.patch(f"/api/vulnerabilities/{fid}", json={"validation_state": "Analyst Verified", "severity": "High", "analyst_note": "checked"}).json()
    assert patched["validation_state"] == "Analyst Verified" and patched["severity"] == "High"
    detail = client.get(f"/api/vulnerabilities/{fid}").json()
    assert detail["evidence_links"] and detail["evidence"]
    assert client.get("/api/vulnerabilities/mappings").json()["owasp"]
    assert client.post("/api/vulnerabilities/import", json={"evidence_id": upload_path(client, FIXTURES / "reports" / "ffuf-sample.json"), "project_id": pid}).status_code == 422


def test_browser_inspector_static_fixture(client):
    fixtures = client.get("/api/browser/fixtures").json()
    names = [f["name"] for f in fixtures]
    assert "vulnerable-demo.html" in names and "secure-demo.html" in names
    r = client.post("/api/browser/inspect", json={"fixture": "vulnerable-demo.html"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["static"]["title"] == "ZENIQ Local Fixture - Vulnerable Demo"
    assert body["static"]["forms"] and body["static"]["forms"][0]["action"] == "/login"
    assert any("legacy.js" in s.get("src", "") for s in body["static"]["scripts"])
    assert body["static"]["comment_count"] >= 1
    assert "session_id" in body
    assert "playwright" in body
    assert client.post("/api/browser/inspect", json={"fixture": "../reports/sample.har"}).status_code == 404
    sessions = client.get("/api/browser/sessions").json()
    assert any(s["id"] == body["session_id"] for s in sessions)


def test_payloads_endpoints(client):
    actions = client.get("/api/payloads/actions").json()
    assert any(a["key"] == "base64_encode" for a in actions)
    r = client.post("/api/payloads/transform", json={"action": "base64_encode", "text": "ZENIQ"})
    assert r.status_code == 200 and r.json()["output"] == "WkVOSVE="
    assert r.json()["explanation"]
    assert client.post("/api/payloads/transform", json={"action": "base64_decode", "text": "WkVOSVE="}).json()["output"] == "ZENIQ"
    batch = client.post("/api/payloads/batch", json={"action": "sha256", "items": ["a", "b"]}).json()
    assert len(batch["results"]) == 2 and all(x["ok"] for x in batch["results"])
    assert client.post("/api/payloads/hash-id", json={"action": "", "text": "a" * 40}).json()["candidates"][0]["name"] == "SHA-1"
    assert client.post("/api/payloads/transform", json={"action": "jwt_decode", "text": "bad"}).status_code == 422


def test_ctf_workflow_and_flag_detection(client):
    c = client.post("/api/ctf/challenges", json={"name": "Fixture web challenge", "category": "Web exploitation", "difficulty": "Easy", "description": "Local only"})
    assert c.status_code == 201, c.text
    cid = c.json()["id"]
    up = client.post(
        "/api/evidence/upload",
        files={"file": ("notes.txt", b"clue: try ZENIQ{fixture_flag_123} and ZENIQ{second_candidate}"), "text/plain": b"x"},
        data={"challenge_id": str(cid), "category": "CTF"},
    )
    assert up.status_code == 201, up.text
    ev_id = up.json()["id"]
    r = client.post(f"/api/ctf/challenges/{cid}/scan-flags", json={})
    assert r.status_code == 200, r.text
    values = [x["value"] for x in r.json()["candidates"]]
    assert "ZENIQ{fixture_flag_123}" in values and "ZENIQ{second_candidate}" in values
    assert all(x["state"] == "Unverified candidate" for x in r.json()["candidates"])
    note = client.post(f"/api/ctf/challenges/{cid}/notes", json={"title": "Hypothesis", "content": "Check the notes file", "kind": "hypothesis"})
    assert note.status_code == 201
    tl = client.post(f"/api/ctf/challenges/{cid}/timeline", json={"event": "Manually checked", "detail": "clue is in notes"})
    assert tl.status_code == 201
    conf = client.post(f"/api/ctf/challenges/{cid}/confirm-flag", json={"value": "ZENIQ{fixture_flag_123}", "evidence_id": ev_id, "note": "accepted by local fixture"})
    assert conf.status_code == 200 and conf.json()["challenge_status"] == "Solved"
    overview = client.get(f"/api/ctf/challenges/{cid}/overview").json()
    assert overview["challenge"]["status"] == "Solved"
    assert any(n["kind"] == "finding" for n in overview["notes"])
    assert len(overview["timeline"]) >= 4
    # custom regex
    c2 = client.post("/api/ctf/challenges", json={"name": "Regex challenge", "flag_regex": r"CUSTOM-[0-9]{4}"}).json()
    assert client.post(f"/api/ctf/challenges/{c2['id']}/scan-flags", json={}).status_code == 422  # no files
    assert client.put(f"/api/ctf/challenges/{c2['id']}", json={"name": "Regex challenge", "flag_regex": "([broken"}).status_code == 422
    assert client.delete(f"/api/ctf/challenges/{c2['id']}", params={"confirm": "true"}).status_code == 200


def test_forensics_workflow(client):
    pid = _project(client, "Forensics project")
    case = client.post("/api/forensics/cases", json={"name": "Fixture investigation", "description": "synthetic", "analyst": "tester"})
    assert case.status_code == 201
    cid = case.json()["id"]
    assert case.json()["case_number"].startswith("CASE-")
    log_id = upload_path(client, FIXTURES / "logs" / "sample-security.log", project_id=pid, case_id=cid, category="Log")
    attach = client.post(f"/api/forensics/cases/{cid}/evidence", json={"evidence_id": log_id})
    assert attach.status_code == 200
    logs = client.post("/api/forensics/logs", json={"evidence_id": log_id}).json()
    assert logs["line_count"] >= 8 and logs["suspicious"]
    hashes = client.post("/api/forensics/hashes", json={"evidence_id": log_id}).json()
    assert hashes["sha256"] == logs["sha256"] and hashes["matches_record"] is True
    strings = client.post("/api/forensics/strings", json={"evidence_id": log_id}).json()
    assert any("Failed password" in s for s in strings["strings"])
    hexv = client.post("/api/forensics/hex", json={"evidence_id": log_id, "offset": 0, "length": 64}).json()
    assert "00000000" in hexv["hex"]
    # compare two identical files
    a = upload_path(client, FIXTURES / "reports" / "nikto-sample.txt", project_id=pid)
    b = upload_path(client, FIXTURES / "reports" / "nikto-sample.txt", project_id=pid)
    cmp = client.post("/api/forensics/compare", json={"a": a, "b": b}).json()
    assert cmp["identical"] is True
    note = client.post(f"/api/forensics/cases/{cid}/notes", json={"title": "Finding", "content": "Brute force attempt seen", "kind": "finding"})
    assert note.status_code == 201
    tl = client.post(f"/api/forensics/cases/{cid}/timeline", json={"event": "Reviewed auth logs", "detail": "198.51.100.77 failures"})
    assert tl.status_code == 201
    detail = client.get(f"/api/forensics/cases/{cid}").json()
    assert detail["evidence"] and detail["notes"] and detail["timeline"]
    exp = client.get(f"/api/forensics/cases/{cid}/export").json()
    assert Path(exp["path"]).is_file()
    assert client.post("/api/forensics/yara", json={"evidence_id": log_id, "rules_path": "C:/missing.yar"}).status_code == 422
    # image inspection on a generated PNG
    from PIL import Image

    img = Image.new("RGB", (8, 6), (54, 185, 245))
    import io

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    up = client.post("/api/evidence/upload", files={"file": ("pixel.png", buf.getvalue(), "image/png")}, data={"project_id": str(pid)}).json()
    im = client.post("/api/forensics/image", json={"evidence_id": up["id"]}).json()
    assert im["available"] is True and im["format"] == "PNG" and im["width"] == 8


def test_network_workflow(client):
    pid = _project(client, "Network project")
    pcap_id = upload_path(client, FIXTURES / "captures" / "sample.pcap", project_id=pid, category="Network")
    res = client.post("/api/network/analyze", json={"evidence_id": pcap_id})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["packet_count"] == 4 and body["dns_queries"]
    inv_id = upload_path(client, FIXTURES / "reports" / "nmap-sample.xml", project_id=pid, category="Network")
    inv = client.post("/api/network/inventory", json={"evidence_id": inv_id}).json()
    assert inv["host_count"] == 1
    assert client.get("/api/network/results", params={"project_id": pid}).status_code == 200
    dns = client.post("/api/network/dns", json={"host": "not a host!"})
    assert dns.status_code == 422


def test_ai_provider_management_without_credentials(client):
    r = client.post("/api/ai/providers", json={"name": "Local unreachable", "kind": "ollama", "base_url": "http://127.0.0.1:9", "model": "tiny", "timeout": 3})
    assert r.status_code == 201, r.text
    p = r.json()
    assert "api_key" not in p and "secret_ref" not in p
    listed = client.get("/api/ai/providers").json()
    assert any(x["id"] == p["id"] for x in listed)
    test = client.post(f"/api/ai/providers/{p['id']}/test").json()
    assert test["ok"] is False and "error" in test
    r2 = client.post("/api/ai/providers", json={"name": "Cloud key test", "kind": "openai_compatible", "base_url": "http://127.0.0.1:9/v1", "model": "m", "api_key": "sk-fixture-secret-key", "timeout": 3})
    assert r2.status_code == 201
    cloud = r2.json()
    assert cloud["has_api_key"] is True
    # key is not in the DB in plaintext
    import sqlite3

    from app.core import config

    conn = sqlite3.connect(str(config.db_path()))
    rows = conn.execute("SELECT name, base_url, secret_ref FROM ai_providers").fetchall()
    conn.close()
    assert all("sk-fixture-secret-key" not in json.dumps(row) for row in rows)
    assert client.post("/api/ai/complete", json={"provider_id": p["id"], "topic": "general", "content": "hello"}).status_code == 502
    assert client.post("/api/ai/complete", json={"provider_id": 99999, "topic": "general", "content": "x"}).status_code == 404
    up = client.put(f"/api/ai/providers/{p['id']}", json={"name": "Local renamed", "kind": "ollama", "base_url": "https://valid.example.test", "model": "tiny2", "timeout": 3})
    assert up.status_code == 200 and up.json()["base_url"] == "https://valid.example.test"
    assert client.delete(f"/api/ai/providers/{cloud['id']}").status_code == 200


def test_reports_all_formats(client):
    pid = _project(client, "Report project")
    for fmt in ("html", "json", "csv", "markdown", "pdf"):
        r = client.post("/api/reports", json={"kind": "project", "fmt": fmt, "project_id": pid, "title": f"Project report {fmt}"})
        assert r.status_code == 201, r.text
        info = r.json()
        p = Path(info["path"])
        assert p.is_file() and p.stat().st_size > 50, (fmt, p)
        if fmt == "pdf":
            assert p.read_bytes()[:4] == b"%PDF"
        preview = client.get(f"/api/reports/{info['id']}/preview").json()
        assert preview["pdf"] == (fmt == "pdf")
        if fmt != "pdf":
            assert preview["text"]
        assert client.get(f"/api/reports/{info['id']}/download").status_code == 200
    assert client.post("/api/reports", json={"kind": "bogus", "fmt": "html"}).status_code == 422
    assert client.post("/api/reports", json={"kind": "project", "fmt": "docx", "project_id": pid}).status_code == 422
    listed = client.get("/api/reports", params={"project_id": pid}).json()
    assert len(listed) == 5
    assert client.delete(f"/api/reports/{listed[0]['id']}").status_code == 200


def test_recon_fixture_lookup(client, fixture_server):
    bad = client.post("/api/recon/lookup", json={"url": fixture_server.url + "/", "operator_confirmed": False, "authorization_ref": "AUTH-1", "fixture_mode": True})
    assert bad.status_code == 422
    r = client.post("/api/recon/lookup", json={"url": fixture_server.url + "/", "operator_confirmed": True, "authorization_ref": "AUTH-RECON-1", "fixture_mode": True, "retrieve": True, "dns": False})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["http"]["status"] == 200 and body["http"]["retrieved"] is True
    assert body["http"]["title"] == "Fixture vulnerable page"
    assert any(t["name"] == "PHP" for t in body["technologies"])
    assert "FIXTURE-SESSION-ABC123" not in json.dumps(body)
    denied = client.post("/api/recon/lookup", json={"url": fixture_server.url + "/", "operator_confirmed": True, "authorization_ref": "AUTH-RECON-1", "fixture_mode": False, "retrieve": False, "dns": False})
    assert denied.status_code == 422


def test_jobs_endpoints_and_websocket_auth(client):
    jobs = client.get("/api/jobs").json()
    assert isinstance(jobs, list)
    assert client.get("/api/jobs/nonexistent").status_code == 404
    assert client.post("/api/jobs/emergency-stop").status_code == 200
    with client.websocket_connect(f"/ws?token={TOKEN}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello" and "version" in hello
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws?token=wrong-token") as ws:
            ws.receive_json()
