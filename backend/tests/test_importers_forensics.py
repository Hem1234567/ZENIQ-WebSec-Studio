"""Evidence importer and forensics unit tests against bundled fixtures."""
from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from app.evidence_importers import importers
from app.services import forensics, network, payloads
from conftest import FIXTURES


def test_detect_and_parse_nmap():
    text = (FIXTURES / "reports" / "nmap-sample.xml").read_text()
    fmt, parsed = importers.parse_evidence("nmap-sample.xml", text)
    assert fmt == "nmap_xml"
    assert parsed["host_count"] == 1
    host = parsed["hosts"][0]
    assert host["address"] == "192.0.2.10"
    ports = {p["port"]: p for p in host["ports"]}
    assert ports[443]["state"] == "open" and ports[443]["product"] == "TestServer"


def test_nmap_xml_with_doctype_is_rejected():
    with pytest.raises(importers.ImportError_):
        importers.parse_nmap_xml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>')


def test_parse_ffuf_json_and_csv():
    fmt, parsed = importers.parse_evidence("ffuf-sample.json", (FIXTURES / "reports" / "ffuf-sample.json").read_text())
    assert fmt == "ffuf_json" and parsed["count"] == 3
    assert parsed["entries"][0]["status"] == 200 and parsed["entries"][0]["path"] == "/admin"
    fmt2, parsed2 = importers.parse_evidence("ffuf-sample.csv", (FIXTURES / "reports" / "ffuf-sample.csv").read_text())
    assert fmt2 == "ffuf_csv" and parsed2["count"] == 2
    assert parsed2["entries"][1]["redirect"] == "/api/"


def test_parse_gobuster_sitemap_endpoints():
    fmt, parsed = importers.parse_evidence("gobuster-sample.txt", (FIXTURES / "reports" / "gobuster-sample.txt").read_text())
    assert fmt == "gobuster_text" and parsed["count"] == 3
    assert parsed["entries"][0]["path"] == "/admin" and parsed["entries"][0]["status"] == 200
    fmt2, parsed2 = importers.parse_evidence("sitemap-sample.xml", (FIXTURES / "reports" / "sitemap-sample.xml").read_text())
    assert fmt2 == "sitemap_xml" and parsed2["count"] == 3
    fmt3, parsed3 = importers.parse_evidence("endpoints.txt", "# comment\n/admin\nhttps://example.com/api\nnot-a-path\n")
    assert fmt3 == "endpoint_list" and parsed3["count"] == 2


def test_parse_zap_and_nikto():
    fmt, parsed = importers.parse_evidence("zap-sample.json", (FIXTURES / "reports" / "zap-sample.json").read_text())
    assert fmt == "zap_json" and parsed["count"] == 2
    alert = parsed["alerts"][1]
    assert alert["severity"] == "Medium" and alert["cwe"] == "CWE-693" and alert["instances"][0]["uri"].startswith("https://fixture")
    fmt2, parsed2 = importers.parse_evidence("nikto-sample.txt", (FIXTURES / "reports" / "nikto-sample.txt").read_text())
    assert fmt2 == "nikto_text" and parsed2["count"] == 3
    assert any("/backup/config.zip" in a["affected"] for a in parsed2["alerts"])


def test_parse_har_and_raw_http():
    fmt, parsed = importers.parse_evidence("sample.har", (FIXTURES / "reports" / "sample.har").read_text())
    assert fmt == "har" and parsed["count"] == 2
    assert parsed["entries"][0]["resp_headers"]["Set-Cookie"].startswith("sessionid=")
    fmt2, parsed2 = importers.parse_evidence("raw-http-sample.txt", (FIXTURES / "reports" / "raw-http-sample.txt").read_text())
    assert fmt2 == "raw_http" and parsed2["count"] == 1
    row = parsed2["entries"][0]
    assert row["method"] == "GET" and row["status"] == 200
    assert row["resp_headers"]["server"] == "FixtureServer/1.0"


def test_malformed_reports_raise():
    with pytest.raises(importers.ImportError_):
        importers.parse_har("{not json")
    with pytest.raises(importers.ImportError_):
        importers.parse_zap_json("[]")
    with pytest.raises(importers.ImportError_):
        importers.parse_raw_http("not an http message")


def test_file_hashing_and_signature(tmp_path: Path):
    f = tmp_path / "hello.txt"
    f.write_bytes(b"hello")
    hashes = forensics.compute_hashes(f)
    assert hashes["sha256"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert hashes["md5"] == "5d41402abc4b2a76b9719d911017c592"
    png = tmp_path / "fake.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    sigs = forensics.detect_signatures(png.read_bytes()[:64])
    assert sigs and sigs[0]["mime"] == "image/png"
    result = forensics.analyze_file(f)
    assert result["hashes"]["sha256"] == hashes["sha256"]


def test_zip_traversal_and_bomb_detection(tmp_path: Path):
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("../escape.txt", "x")
        zf.writestr("normal.txt", "hello")
    info = forensics.inspect_zip(z)
    assert info["safe"] is False
    assert any("traversal" in w.lower() for w in info["warnings"])
    assert any(e["suspicious"] for e in info["entries"])


def test_log_analysis_fixture():
    res = forensics.analyze_log("sample-security.log", FIXTURES / "logs" / "sample-security.log")
    assert res["supported"] is True and res["format"] == "txt"
    assert res["line_count"] >= 8
    indicators = " | ".join(s["indicator"] for s in res["suspicious"])
    assert "authentication failure" in indicators.lower()
    assert "powershell" in indicators.lower()
    assert "attack pattern" in indicators.lower()
    assert res["timeline"], "timeline should be populated from timestamps"
    assert res["timeline"] == sorted(res["timeline"], key=lambda t: t["ts"])


def test_log_analysis_json_csv_evtx(tmp_path: Path):
    j = tmp_path / "app.json"
    j.write_text('[{"ts":"2026-01-15T10:00:00Z","msg":"user login ok"},{"ts":"2026-01-15T10:01:00Z","msg":"Failed password for admin"}]')
    res = forensics.analyze_log("app.json", j)
    assert res["format"] == "json" and res["line_count"] == 2 and res["suspicious"]
    c = tmp_path / "app.csv"
    c.write_text("time,message\n2026-01-15T10:00:00Z,ok\n")
    assert forensics.analyze_log("app.csv", c)["format"] == "csv"
    e = tmp_path / "security.evtx"
    e.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
    res2 = forensics.analyze_log("security.evtx", e)
    assert res2["format"] == "evtx"
    # python-evtx is optional: either parsed or explicitly reported as unsupported
    assert res2["supported"] in (True, False)
    if not res2["supported"]:
        assert "python-evtx" in res2["note"]


def test_pcap_analysis_fixture():
    res = network.analyze_pcap(str(FIXTURES / "captures" / "sample.pcap"))
    assert res["packet_count"] == 4
    assert res["protocol_distribution"].get("DNS", 0) == 1
    assert "fixture.example.test" in res["dns_queries"]
    assert res["http_requests"] and res["http_requests"][0]["uri"] == "/admin"
    assert res["conversations"]
    assert res["engine"] in ("tshark", "builtin_classic_pcap")


def test_pcap_rejects_garbage(tmp_path: Path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap at all")
    with pytest.raises(RuntimeError):
        network.analyze_pcap(str(bad))


def test_compare_and_strings(tmp_path: Path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"ABCDEF" + b"\x00" * 4)
    b.write_bytes(b"ABCXEF" + b"\x00" * 4)
    cmp = forensics.compare_files(a, b)
    assert cmp["identical"] is False and cmp["first_difference_offset"] == 3
    assert forensics.compare_files(a, a)["identical"] is True
    assert any("ZENIQ" in s for s in forensics.extract_strings(b"....ZENIQ....test1234"))
    assert "ZENIQ" in payloads._to_hexdump_bytes(b"ZENIQ")
