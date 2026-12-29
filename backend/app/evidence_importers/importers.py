"""Parsers for user-supplied defensive evidence and existing tool reports.

Importers only read files. They never launch the tool that produced the file.
"""
from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from typing import Any

MAX_TEXT = 20 * 1024 * 1024  # 20 MB of text per imported report


class ImportError_(Exception):
    pass


def _clip(text: str) -> str:
    if len(text) > MAX_TEXT:
        raise ImportError_("Imported report is too large to parse safely.")
    return text


def _xml_root(text: str) -> ET.Element:
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.IGNORECASE):
        raise ImportError_("XML with DOCTYPE/ENTITY declarations is rejected for safety.")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ImportError_(f"Malformed XML: {exc}") from exc


# ----------------------------------------------------------------------------
# Format detection
# ----------------------------------------------------------------------------

def detect_format(filename: str, text: str) -> str:
    name = (filename or "").lower()
    low = text.lstrip()[:4000].lower()
    if name.endswith(".har") or ('"log"' in low and '"entries"' in low):
        return "har"
    if "<nmaprun" in low:
        return "nmap_xml"
    if "<urlset" in low or "<sitemapindex" in low:
        return "sitemap_xml"
    if name.endswith(".json") or low.startswith("{") or low.startswith("["):
        try:
            data = json.loads(text)
        except (ValueError, json.JSONDecodeError):
            data = None
        if isinstance(data, dict):
            if "site" in data and isinstance(data["site"], list):
                return "zap_json"
            if "results" in data and isinstance(data["results"], list):
                return "ffuf_json"
            if "log" in data and isinstance(data["log"], dict) and "entries" in data["log"]:
                return "har"
        if isinstance(data, list) and data and isinstance(data[0], dict):
            if "url" in data[0] and ("status" in data[0] or "length" in data[0]):
                return "ffuf_json"
        return "endpoint_list"
    if name.endswith(".csv") or (("url" in low.splitlines()[0] if low.splitlines() else False) and "," in low.splitlines()[0]):
        first = low.splitlines()[0] if low.splitlines() else ""
        if "status" in first and ("url" in first or "input" in first or "path" in first):
            return "ffuf_csv"
    if "nikto" in low[:2000] or re.search(r"^\+\s+(?:OSVDB|/|https?://)", text, re.M):
        return "nikto_text"
    if re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/", text.lstrip()):
        return "raw_http"
    if "gobuster" in low[:2000] or re.search(r"^(/\S+)\s+\(Status:\s*\d+\)", text, re.M):
        return "gobuster_text"
    return "endpoint_list"


# ----------------------------------------------------------------------------
# Individual parsers
# ----------------------------------------------------------------------------

def parse_nmap_xml(text: str) -> dict[str, Any]:
    root = _xml_root(_clip(text))
    hosts = []
    for host in root.findall("host"):
        addr = host.find("address")
        if addr is None:
            continue
        hostnames = [h.get("name") for h in host.findall("./hostnames/hostname") if h.get("name")]
        ports = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            service = port.find("service")
            ports.append(
                {
                    "port": int(port.get("portid", "0")),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state.get("state", "") if state is not None else "",
                    "service": service.get("name", "") if service is not None else "",
                    "product": service.get("product", "") if service is not None else "",
                    "version": service.get("version", "") if service is not None else "",
                }
            )
        hosts.append(
            {
                "address": addr.get("addr", ""),
                "address_type": addr.get("addrtype", ""),
                "hostnames": hostnames,
                "ports": ports,
            }
        )
    return {"hosts": hosts, "host_count": len(hosts), "source": "imported_nmap"}


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_ffuf_json(text: str) -> dict[str, Any]:
    try:
        data = json.loads(_clip(text))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ImportError_(f"Malformed JSON: {exc}") from exc
    rows = data.get("results", []) if isinstance(data, dict) else data
    entries = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        entries.append(
            {
                "url": str(row.get("url", "")),
                "path": _path_of(str(row.get("url", ""))),
                "input": str(row.get("input", "")),
                "status": _int_or_none(row.get("status")),
                "length": _int_or_none(row.get("length")),
                "words": _int_or_none(row.get("words")),
                "lines": _int_or_none(row.get("lines")),
                "duration_ms": row.get("duration") or row.get("time"),
                "redirect": str(row.get("redirectlocation", "") or ""),
                "content_type": str(row.get("content-type", "") or row.get("content_type", "") or ""),
            }
        )
    return {"entries": entries, "count": len(entries), "source": "imported_ffuf"}


def parse_ffuf_csv(text: str) -> dict[str, Any]:
    reader = csv.DictReader(io.StringIO(_clip(text)))
    entries = []
    for row in reader:
        url = row.get("url") or row.get("Url") or ""
        name = (row.get("input") or row.get("path") or "").strip()
        entries.append(
            {
                "url": url,
                "path": _path_of(url) or (name if name.startswith("/") else "/" + name if name else ""),
                "input": name,
                "status": _int_or_none(row.get("status")),
                "length": _int_or_none(row.get("length")),
                "words": _int_or_none(row.get("words")),
                "lines": _int_or_none(row.get("lines")),
                "duration_ms": row.get("duration"),
                "redirect": row.get("redirectlocation", "") or "",
                "content_type": row.get("content-type", "") or row.get("content_type", "") or "",
            }
        )
    return {"entries": entries, "count": len(entries), "source": "imported_ffuf_csv"}


def parse_gobuster_text(text: str) -> dict[str, Any]:
    entries = []
    for line in _clip(text).splitlines():
        line = line.strip()
        m = re.match(r"^(/\S*|https?://\S+)\s+\(Status:\s*(\d+)\)\s*(?:\[Size:\s*(\d+)\])?", line)
        if not m:
            continue
        entries.append(
            {
                "path": _path_of(m.group(1)) if m.group(1).startswith("http") else m.group(1),
                "url": m.group(1) if m.group(1).startswith("http") else "",
                "status": _int_or_none(m.group(2)),
                "length": _int_or_none(m.group(3)),
                "source": "imported_gobuster",
            }
        )
    return {"entries": entries, "count": len(entries), "source": "imported_gobuster"}


def parse_sitemap_xml(text: str) -> dict[str, Any]:
    root = _xml_root(_clip(text))
    locs = [el.text.strip() for el in root.iter() if el.tag.endswith("loc") and el.text]
    entries = [{"url": loc, "path": _path_of(loc), "status": None, "source": "sitemap"} for loc in locs]
    return {"entries": entries, "count": len(entries), "source": "sitemap"}


def parse_endpoint_list(text: str) -> dict[str, Any]:
    entries = []
    for line in _clip(text).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("http://", "https://")):
            entries.append({"url": line, "path": _path_of(line), "status": None, "source": "endpoint_list"})
        elif line.startswith("/"):
            entries.append({"url": "", "path": line, "status": None, "source": "endpoint_list"})
    return {"entries": entries, "count": len(entries), "source": "endpoint_list"}


def parse_zap_json(text: str) -> dict[str, Any]:
    try:
        data = json.loads(_clip(text))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ImportError_(f"Malformed JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ImportError_("ZAP JSON report must be an object with a 'site' list.")
    alerts = []
    for site in data.get("site", []) or []:
        site_name = site.get("@name", "") if isinstance(site, dict) else ""
        for alert in (site.get("alerts", []) if isinstance(site, dict) else []):
            risk = str(alert.get("riskdesc", alert.get("riskcode", "Unknown")))
            severity = _zap_severity(risk)
            cwe = str(alert.get("cweid", "") or "")
            instances = []
            for inst in alert.get("instances", []) or []:
                instances.append(
                    {
                        "uri": inst.get("uri", ""),
                        "method": inst.get("method", ""),
                        "param": inst.get("param", ""),
                        "evidence": str(inst.get("evidence", ""))[:500],
                    }
                )
            alerts.append(
                {
                    "plugin_id": str(alert.get("pluginid", "")),
                    "name": str(alert.get("alert", alert.get("name", "ZAP alert"))),
                    "severity": severity,
                    "confidence": str(alert.get("confidence", "Medium")),
                    "description": _strip_html(str(alert.get("desc", ""))),
                    "remediation": _strip_html(str(alert.get("solution", ""))),
                    "references": str(alert.get("reference", "")),
                    "cwe": f"CWE-{cwe}" if cwe and cwe != "-1" else "",
                    "instances": instances,
                    "site": site_name,
                    "source": "zap_import",
                }
            )
    return {"alerts": alerts, "count": len(alerts), "source": "imported_zap"}


def parse_nikto_text(text: str) -> dict[str, Any]:
    alerts = []
    for line in _clip(text).splitlines():
        line = line.strip()
        m = re.match(r"^\+\s+(?:OSVDB-\d+:\s*)?(/\S*|https?://\S+?):\s*(.+)$", line)
        if not m:
            continue
        target_ref, detail = m.group(1), m.group(2).strip()
        if target_ref.startswith("http"):
            affected = target_ref
        else:
            affected = target_ref
        alerts.append(
            {
                "name": "Nikto finding: " + detail[:160],
                "severity": "Medium" if re.search(r"(?i)admin|backup|config|disclosure|login|shell", detail) else "Low",
                "confidence": "Imported/unverified",
                "affected": affected,
                "description": detail,
                "remediation": "Review the imported Nikto finding manually and verify against current evidence.",
                "cwe": "",
                "references": [],
                "source": "nikto_import",
            }
        )
    return {"alerts": alerts, "count": len(alerts), "source": "imported_nikto"}


def parse_har(text: str) -> dict[str, Any]:
    try:
        data = json.loads(_clip(text))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ImportError_(f"Malformed HAR JSON: {exc}") from exc
    entries = []
    for entry in data.get("log", {}).get("entries", [])[:2000]:
        req = entry.get("request", {}) or {}
        resp = entry.get("response", {}) or {}
        content = resp.get("content", {}) or {}
        entries.append(
            {
                "method": req.get("method", "GET"),
                "url": req.get("url", ""),
                "req_headers": {h.get("name", ""): h.get("value", "") for h in req.get("headers", []) or []},
                "req_query": req.get("queryString", []) or [],
                "req_body": (req.get("postData", {}) or {}).get("text", "") or "",
                "status": resp.get("status"),
                "resp_headers": {h.get("name", ""): h.get("value", "") for h in resp.get("headers", []) or []},
                "resp_body": (content.get("text", "") or "")[:2_000_000],
                "content_type": (content.get("mimeType", "") or ""),
                "duration_ms": entry.get("time"),
                "started": entry.get("startedDateTime", ""),
                "source": "har_import",
            }
        )
    return {"entries": entries, "count": len(entries), "source": "imported_har"}


def parse_raw_http(text: str) -> dict[str, Any]:
    text = _clip(text).replace("\r\n", "\n")
    blocks = re.split(r"\n{2,}(?=(?:HTTP/\d\.\d\s+\d{3})|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/)", text)
    req_block = blocks[0]
    resp_block = blocks[1] if len(blocks) > 1 else ""
    lines = req_block.split("\n")
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d\.\d", lines[0] if lines else "")
    if not m:
        raise ImportError_("Not a valid raw HTTP request.")
    req_headers = _headers_from(lines[1:])
    split_at = _split_headers_body(lines[1:])
    req_body = "\n".join(split_at[1]).strip()
    status = None
    resp_headers: dict[str, str] = {}
    resp_body = ""
    if resp_block:
        rlines = resp_block.split("\n")
        sm = re.match(r"^HTTP/\d\.\d\s+(\d{3})", rlines[0])
        if sm:
            status = int(sm.group(1))
        rsplit = _split_headers_body(rlines[1:])
        resp_headers = _headers_from(rsplit[0])
        resp_body = "\n".join(rsplit[1]).strip()
    return {
        "entries": [
            {
                "method": m.group(1),
                "url": m.group(2),
                "req_headers": req_headers,
                "req_body": req_body,
                "status": status,
                "resp_headers": resp_headers,
                "resp_body": resp_body,
                "content_type": resp_headers.get("content-type", ""),
                "source": "raw_http_import",
            }
        ],
        "count": 1,
        "source": "raw_http",
    }


def _split_headers_body(lines: list[str]) -> tuple[list[str], list[str]]:
    for i, line in enumerate(lines):
        if line.strip() == "":
            return lines[:i], lines[i + 1 :]
    return lines, []


def _headers_from(lines: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in lines:
        if ":" in line and not line.startswith((" ", "\t")):
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def _zap_severity(risk: str) -> str:
    # ZAP riskdesc looks like "Medium (High)": the first word is the risk, the
    # bracket holds the confidence. Split before matching.
    low = risk.split("(")[0].strip().lower()
    if "critical" in low:
        return "Critical"
    if "high" in low:
        return "High"
    if "medium" in low:
        return "Medium"
    if "low" in low:
        return "Low"
    if "informational" in low or "info" in low:
        return "Informational"
    return "Unknown"


def _strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


def _path_of(url: str) -> str:
    m = re.match(r"^https?://[^/]+(/.*)?$", url or "")
    if m:
        return m.group(1) or "/"
    return url if (url or "").startswith("/") else ""


PARSERS = {
    "nmap_xml": parse_nmap_xml,
    "ffuf_json": parse_ffuf_json,
    "ffuf_csv": parse_ffuf_csv,
    "gobuster_text": parse_gobuster_text,
    "sitemap_xml": parse_sitemap_xml,
    "zap_json": parse_zap_json,
    "nikto_text": parse_nikto_text,
    "har": parse_har,
    "raw_http": parse_raw_http,
    "endpoint_list": parse_endpoint_list,
}


def parse_evidence(filename: str, text: str) -> tuple[str, dict[str, Any]]:
    fmt = detect_format(filename, text)
    parser = PARSERS.get(fmt)
    if parser is None:
        raise ImportError_(f"Unsupported evidence format: {fmt}")
    result = parser(text)
    result["format"] = fmt
    result["filename"] = filename
    return fmt, result


IMPORT_ONLY_NOTES = {
    "whatweb": "WhatWeb JSON output cannot be reliably mapped. Use the JSON or plain output as an endpoint list.",
    "sqlmap": "SQLMap output contains active exploitation data and is not parsed. Keep it as inert evidence only.",
    "burp": "Burp Suite exports are supported through HAR or raw HTTP exports.",
    "zap": "OWASP ZAP JSON reports are supported. ZAP XML reports are not parsed.",
}
