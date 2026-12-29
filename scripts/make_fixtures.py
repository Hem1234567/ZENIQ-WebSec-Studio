"""Regenerate the bundled, sanitized local fixtures used by tests and demos.

All fixtures are synthetic. They contain no real target data, credentials or
captured private traffic.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "resources" / "fixtures"


def write(rel: str, content: str) -> None:
    p = FIX / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8", newline="\n")


VULN_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>ZENIQ Local Fixture - Vulnerable Demo</title>
<meta name="generator" content="wordpress 5.0">
<script src="http://insecure.example.com/legacy.js"></script>
<!-- TODO: remove the debug password hint before production -->
</head><body>
<h1>Local fixture page</h1>
<p>This synthetic page is served from a fixture directory and is used only to demonstrate static inspection.</p>
<form action="/login" method="post">
  <input name="username" autocomplete="username">
  <input name="password" type="password" autocomplete="current-password">
  <button type="submit">Sign in</button>
</form>
<a href="https://example.org/docs">Documentation</a>
<a href="http://insecure.example.com/help">Insecure help link</a>
<img src="http://cdn.example.com/logo.png" alt="fixture">
<script>localStorage.setItem('demo_value', 'fixture'); console.log('fixture loaded');</script>
</body></html>
"""

SECURE_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>ZENIQ Local Fixture - Secure Demo</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'">
</head><body>
<h1>Secure fixture page</h1>
<form action="/login" method="post">
  <input name="username" autocomplete="username">
  <input name="password" type="password" autocomplete="current-password">
</form>
<a href="https://example.org/docs">Documentation</a>
<script src="/assets/app.js"></script>
</body></html>
"""

HAR = {
    "log": {
        "version": "1.2",
        "creator": {"name": "ZENIQ fixture generator", "version": "1.0"},
        "entries": [
            {
                "startedDateTime": "2026-01-15T10:00:00.000Z",
                "time": 42.5,
                "request": {
                    "method": "GET",
                    "url": "https://fixture.example.test/",
                    "headers": [
                        {"name": "Host", "value": "fixture.example.test"},
                        {"name": "User-Agent", "value": "FixtureBrowser/1.0"},
                        {"name": "Cookie", "value": "sessionid=FIXTURE-SECRET-VALUE"},
                    ],
                    "queryString": [],
                },
                "response": {
                    "status": 200,
                    "headers": [
                        {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                        {"name": "Server", "value": "TestServer/1.2.3"},
                        {"name": "X-Powered-By", "value": "PHP/7.4"},
                        {"name": "Set-Cookie", "value": "sessionid=FIXTURE-SECRET-VALUE; Path=/"},
                    ],
                    "content": {"mimeType": "text/html", "text": "<html><head><title>Fixture HAR</title></head><body><form action='/login'><input name='user'></form></body></html>"},
                },
            },
            {
                "startedDateTime": "2026-01-15T10:00:01.000Z",
                "time": 87.0,
                "request": {
                    "method": "POST",
                    "url": "https://fixture.example.test/login",
                    "headers": [
                        {"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
                        {"name": "Authorization", "value": "Bearer FIXTURE-BEARER-TOKEN"},
                    ],
                    "postData": {"text": "username=demo&password=FIXTURE-PASSWORD"},
                },
                "response": {
                    "status": 302,
                    "headers": [
                        {"name": "Location", "value": "https://fixture.example.test/dashboard"},
                        {"name": "Server", "value": "TestServer/1.2.3"},
                    ],
                    "content": {"mimeType": "text/html", "text": ""},
                },
            },
        ],
    }
}

ZAP = {
    "@programName": "ZAP",
    "@version": "2.15.0",
    "site": [
        {
            "@name": "https://fixture.example.test",
            "alerts": [
                {
                    "pluginid": "10021",
                    "alert": "X-Content-Type-Options Header Missing",
                    "riskdesc": "Low (Medium)",
                    "confidence": "Medium",
                    "desc": "<p>The anti-MIME-Sniffing header X-Content-Type-Options was not set.</p>",
                    "solution": "<p>Ensure that the application sets X-Content-Type-Options to nosniff.</p>",
                    "reference": "https://owasp.org/www-project-secure-headers/",
                    "cweid": "693",
                    "instances": [{"uri": "https://fixture.example.test/", "method": "GET", "param": "", "evidence": ""}],
                },
                {
                    "pluginid": "10038",
                    "alert": "Content Security Policy (CSP) Header Not Set",
                    "riskdesc": "Medium (High)",
                    "confidence": "High",
                    "desc": "<p>Content Security Policy (CSP) is an added layer of security.</p>",
                    "solution": "<p>Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.</p>",
                    "reference": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
                    "cweid": "693",
                    "instances": [{"uri": "https://fixture.example.test/", "method": "GET", "param": "", "evidence": ""}],
                },
            ],
        }
    ],
}

NIKTO = """- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          192.0.2.10
+ Target Hostname:    fixture.example.test
+ Target Port:        443
---------------------------------------------------------------------------
+ /admin/: This might be interesting.
+ /backup/config.zip: Backup configuration file may be exposed.
+ /robots.txt: Robots file found.
---------------------------------------------------------------------------
"""

NMAP = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX sample.xml 192.0.2.10" start="1768471200" version="7.95">
<host starttime="1768471200" endtime="1768471210">
  <status state="up"/>
  <address addr="192.0.2.10" addrtype="ipv4"/>
  <hostnames><hostname name="fixture.example.test" type="PTR"/></hostnames>
  <ports>
    <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="TestServer" version="1.2.3"/></port>
    <port protocol="tcp" portid="80"><state state="closed" reason="reset"/><service name="http"/></port>
  </ports>
</host>
</nmaprun>
"""

FFUF_JSON = {
    "commandline": "ffuf -w words.txt -u https://fixture.example.test/FUZZ -of json -o sample.json",
    "results": [
        {"input": {"FUZZ": "admin"}, "url": "https://fixture.example.test/admin", "status": 200, "length": 1200, "words": 140, "lines": 42, "duration": 123000000, "redirectlocation": "", "content-type": "text/html"},
        {"input": {"FUZZ": "api"}, "url": "https://fixture.example.test/api", "status": 301, "length": 220, "words": 12, "lines": 8, "duration": 88000000, "redirectlocation": "/api/", "content-type": "text/html"},
        {"input": {"FUZZ": "missing"}, "url": "https://fixture.example.test/missing", "status": 404, "length": 300, "words": 20, "lines": 9, "duration": 70000000, "redirectlocation": "", "content-type": "text/html"},
    ],
}

FFUF_CSV = """input,url,status,length,words,lines,duration,redirectlocation,content-type
admin,https://fixture.example.test/admin,200,1200,140,42,123ms,,text/html
api,https://fixture.example.test/api,301,220,12,8,88ms,/api/,text/html
"""

GOBUSTER = """===============================================================
Gobuster v3.6
by OJ Reeves (@TheColonial) & Christian Mehlmauer (@firefart)
===============================================================
[+] Url:                     https://fixture.example.test
[+] Method:                  GET
===============================================================
/admin                (Status: 200) [Size: 1200]
/health               (Status: 200) [Size: 42]
/login                (Status: 302) [Size: 0]
"""

SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://fixture.example.test/</loc></url>
  <url><loc>https://fixture.example.test/about</loc></url>
  <url><loc>https://fixture.example.test/login</loc></url>
</urlset>
"""

RAW_HTTP = """GET / HTTP/1.1
Host: fixture.example.test
Authorization: Bearer FIXTURE-BEARER-TOKEN
Cookie: sid=FIXTURE-COOKIE

HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Server: FixtureServer/1.0
Set-Cookie: sid=FIXTURE-COOKIE; Path=/

<html><head><title>Raw fixture</title></head><body><form action="/login" method="post"><input name="user"></form></body></html>
"""

LOG = """2026-01-15T10:00:01Z INFO  web01 sshd[1234]: Accepted publickey for deploy from 192.0.2.25 port 51234
2026-01-15T10:00:05Z INFO  web01 nginx: 192.0.2.25 - - "GET / HTTP/1.1" 200 512
2026-01-15T10:01:12Z WARN  web01 sshd[1240]: Failed password for admin from 198.51.100.77 port 40122 ssh2
2026-01-15T10:01:15Z WARN  web01 sshd[1241]: Failed password for admin from 198.51.100.77 port 40123 ssh2
2026-01-15T10:02:40Z WARN  web01 nginx: 198.51.100.77 - - "GET /search?q=1%27+OR+1=1-- HTTP/1.1" 200 980
2026-01-15T10:03:02Z ERROR web01 powershell.exe -EncodedCommand SQBFAFgA (spawned by w3wp.exe)
2026-01-15T10:04:00Z INFO  web01 nginx: 203.0.113.9 - - "GET /about HTTP/1.1" 200 512
2026-01-15T10:05:30Z WARN  web01 nginx: 198.51.100.77 - - "GET /../../etc/passwd HTTP/1.1" 400 0
"""

REQ_TXT = "\n".join([
    "flask==2.0.1",
    "requests==2.25.1",
    "pyyaml==5.3.1",
])

PACKAGE_JSON = json.dumps({
    "name": "fixture-app",
    "version": "1.0.0",
    "dependencies": {"lodash": "4.17.15", "axios": "0.21.0", "express": "4.18.2"},
}, indent=2)

APP_PY = '''"""Synthetic intentionally weak source file used only for static-review tests."""
import hashlib
import os
import pickle
import subprocess

DEBUG = True
API_KEY = "FIXTURE_DEMO_SECRET_123456"
EXAMPLE_TOKEN = "changeme-placeholder-value"

def run(cmd):
    return os.system(cmd)

def run_shell(arg):
    return subprocess.run("echo " + arg, shell=True)

def dangerous(data):
    return eval(data)

def load(data):
    return pickle.loads(data)

def query(db, name):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")

def render(target, value):
    target.innerHTML = value

def fetch_insecure(client, url):
    return client.get(url, verify=False)
'''


def build_pcap() -> bytes:
    """Build a tiny synthetic classic PCAP with DNS query and HTTP GET packets."""
    def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
        return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + struct.pack("!H", ethertype) + payload

    def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes) -> bytes:
        total = 20 + len(payload)
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0, src, dst)
        return header + payload

    def udp(sport: int, dport: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload

    def tcp(sport: int, dport: int, flags: int, payload: bytes) -> bytes:
        return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 65535, 0, 0) + payload

    def dns_query(name: str) -> bytes:
        header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
        return header + q + struct.pack("!HH", 1, 1)

    client = bytes([192, 0, 2, 50])
    dns_srv = bytes([192, 0, 2, 53])
    web_srv = bytes([192, 0, 2, 10])
    frames = []
    ts = 1768471200
    frames.append((ts, 0, ethernet(ipv4(client, dns_srv, 17, udp(53000, 53, dns_query("fixture.example.test"))))))
    http_get = b"GET /admin HTTP/1.1\r\nHost: fixture.example.test\r\nUser-Agent: FixtureClient/1.0\r\n\r\n"
    frames.append((ts + 1, 0, ethernet(ipv4(client, web_srv, 6, tcp(52100, 80, 0x18, http_get)))))
    http_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: FixtureServer/1.0\r\n\r\n<html><body>ok</body></html>"
    frames.append((ts + 1, 500000, ethernet(ipv4(web_srv, client, 6, tcp(80, 52100, 0x18, http_resp)))))
    syn = b""
    frames.append((ts + 2, 0, ethernet(ipv4(client, web_srv, 6, tcp(52101, 443, 0x02, syn)))))
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for sec, usec, frame in frames:
        out += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    return bytes(out)


def main() -> None:
    write("browser/vulnerable-demo.html", VULN_HTML)
    write("browser/secure-demo.html", SECURE_HTML)
    write("reports/sample.har", json.dumps(HAR, indent=2))
    write("reports/zap-sample.json", json.dumps(ZAP, indent=2))
    write("reports/nikto-sample.txt", NIKTO)
    write("reports/nmap-sample.xml", NMAP)
    write("reports/ffuf-sample.json", json.dumps(FFUF_JSON, indent=2))
    write("reports/ffuf-sample.csv", FFUF_CSV)
    write("reports/gobuster-sample.txt", GOBUSTER)
    write("reports/sitemap-sample.xml", SITEMAP)
    write("reports/raw-http-sample.txt", RAW_HTTP)
    write("logs/sample-security.log", LOG)
    write("source-sample/requirements.txt", REQ_TXT + "\n")
    write("source-sample/package.json", PACKAGE_JSON + "\n")
    write("source-sample/app.py", APP_PY)
    pcap = FIX / "captures" / "sample.pcap"
    pcap.parent.mkdir(parents=True, exist_ok=True)
    pcap.write_bytes(build_pcap())
    print("Fixtures written under", FIX)


if __name__ == "__main__":
    main()
