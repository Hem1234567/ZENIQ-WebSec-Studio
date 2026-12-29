"""Defensive tool registry with real health checks.

Import-only tools are listed honestly: they are never launched.
"""
from __future__ import annotations

import importlib.util
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from ..database.models import AuditLog, Tool, ToolConfiguration
from . import network

REGISTRY: list[dict[str, Any]] = [
    {
        "name": "python_http_client",
        "category": "HTTP",
        "description": "Bounded, read-only ordinary page retrieval through Python httpx for the Auto Web Analyzer.",
        "integration": "builtin",
        "license": "BSD-3-Clause",
        "source_url": "https://www.python-httpx.org/",
        "docs_url": "https://www.python-httpx.org/",
        "runtime": "Python 3.10+",
        "command": None,
        "import_module": "httpx",
    },
    {
        "name": "python_dns",
        "category": "DNS",
        "description": "Ordinary DNS record lookups (A, AAAA, MX, NS, TXT, CNAME) for approved hostnames.",
        "integration": "builtin",
        "license": "ISC",
        "source_url": "https://www.dnspython.org/",
        "docs_url": "https://dnspython.readthedocs.io/",
        "runtime": "Python 3.10+",
        "command": None,
        "import_module": "dns",
    },
    {
        "name": "python_stdlib_forensics",
        "category": "Forensics",
        "description": "File hashing (hashlib), signature detection, strings, hex view, ZIP/JSON/XML inspection in Python.",
        "integration": "builtin",
        "license": "PSF-2.0",
        "source_url": "https://docs.python.org/3/library/hashlib.html",
        "docs_url": "https://docs.python.org/3/library/",
        "runtime": "Python 3.10+",
        "command": None,
        "import_module": "hashlib",
    },
    {
        "name": "exiftool",
        "category": "Forensics",
        "description": "Metadata extraction from supplied files and images (local read-only execution).",
        "integration": "executable",
        "license": "Artistic-1.0 OR GPL-1.0-or-later",
        "source_url": "https://exiftool.org/",
        "docs_url": "https://exiftool.org/faq.html",
        "runtime": "Perl or Windows ExifTool package",
        "command": "exiftool",
        "version_args": ["-ver"],
    },
    {
        "name": "tshark",
        "category": "Network",
        "description": "Offline PCAP/PCAPNG parsing, protocol statistics and conversation extraction.",
        "integration": "executable",
        "license": "GPL-2.0-or-later",
        "source_url": "https://www.wireshark.org/download.html",
        "docs_url": "https://www.wireshark.org/docs/man-pages/tshark.html",
        "runtime": "Wireshark / Npcap (Windows)",
        "command": "tshark",
        "version_args": ["--version"],
    },
    {
        "name": "wireshark",
        "category": "Network",
        "description": "Optional viewer for supplied capture files. ZENIQ never launches captures itself.",
        "integration": "optional",
        "license": "GPL-2.0-or-later",
        "source_url": "https://www.wireshark.org/download.html",
        "docs_url": "https://www.wireshark.org/docs/",
        "runtime": "Wireshark (Windows)",
        "command": "wireshark",
        "version_args": ["--version"],
    },
    {
        "name": "yara",
        "category": "Forensics",
        "description": "Local file classification using user-supplied YARA rules.",
        "integration": "optional",
        "license": "BSD-3-Clause",
        "source_url": "https://github.com/VirusTotal/yara/releases",
        "docs_url": "https://yara.readthedocs.io/",
        "runtime": "YARA 4.x for Windows",
        "command": "yara",
        "version_args": ["--version"],
    },
    {
        "name": "playwright",
        "category": "Browser",
        "description": "Isolated local fixture inspection (DOM, forms, links, console, storage metadata). Optional.",
        "integration": "optional",
        "license": "Apache-2.0",
        "source_url": "https://playwright.dev/python/",
        "docs_url": "https://playwright.dev/python/docs/intro",
        "runtime": "Python playwright + Chromium",
        "command": None,
        "import_module": "playwright",
    },
    {
        "name": "ollama",
        "category": "AI",
        "description": "Local inference endpoint (Ollama-compatible API). Optional and never required.",
        "integration": "optional",
        "license": "MIT",
        "source_url": "https://ollama.com/download/windows",
        "docs_url": "https://github.com/ollama/ollama/tree/main/docs",
        "runtime": "Ollama for Windows (optional)",
        "command": "ollama",
        "version_args": ["--version"],
    },
    # Import-only tools -------------------------------------------------------
    {
        "name": "owasp_zap",
        "category": "Import-only",
        "description": "Import existing ZAP JSON alerts for passive correlation. ZENIQ never launches ZAP or runs active scans.",
        "integration": "import_only",
        "license": "Apache-2.0",
        "source_url": "https://www.zaproxy.org/download/",
        "docs_url": "https://www.zaproxy.org/docs/",
        "runtime": "Not required",
        "command": None,
        "supported_formats": ["ZAP JSON report"],
    },
    {
        "name": "burp_suite_community",
        "category": "Import-only",
        "description": "Import user-exported HAR or raw HTTP records. Proxy interception and attack features are not included.",
        "integration": "import_only",
        "license": "Proprietary (PortSwigger)",
        "source_url": "https://portswigger.net/burp/communitydownload",
        "docs_url": "https://portswigger.net/burp/documentation/desktop",
        "runtime": "Not required",
        "command": None,
        "supported_formats": ["HAR", "Raw HTTP"],
    },
    {
        "name": "nmap",
        "category": "Import-only",
        "description": "Import existing Nmap XML reports for service inventory. ZENIQ never runs Nmap or probes ports.",
        "integration": "import_only",
        "license": "NPSL / GPLv2",
        "source_url": "https://nmap.org/download.html",
        "docs_url": "https://nmap.org/book/man.html",
        "runtime": "Not required",
        "command": None,
        "supported_formats": ["Nmap XML (-oX)"],
    },
    {
        "name": "ffuf",
        "category": "Import-only",
        "description": "Import existing FFUF JSON or CSV content inventory reports. ZENIQ never sends discovery requests.",
        "integration": "import_only",
        "license": "MIT",
        "source_url": "https://github.com/ffuf/ffuf",
        "docs_url": "https://github.com/ffuf/ffuf/wiki",
        "runtime": "Not required",
        "command": None,
        "supported_formats": ["FFUF JSON (-of json)", "FFUF CSV (-of csv)"],
    },
    {
        "name": "gobuster",
        "category": "Import-only",
        "description": "Import existing Gobuster status text output as an endpoint inventory. ZENIQ never runs Gobuster.",
        "integration": "import_only",
        "license": "Apache-2.0",
        "source_url": "https://github.com/OJ/gobuster",
        "docs_url": "https://github.com/OJ/gobuster/wiki",
        "runtime": "Not required",
        "command": None,
        "supported_formats": ["Gobuster text output"],
    },
    {
        "name": "nikto",
        "category": "Import-only",
        "description": "Import existing Nikto text reports as unverified findings. ZENIQ never runs Nikto.",
        "integration": "import_only",
        "license": "GPLv2",
        "source_url": "https://github.com/sullo/nikto",
        "docs_url": "https://github.com/sullo/nikto/wiki",
        "runtime": "Not required",
        "command": None,
        "supported_formats": ["Nikto text output"],
    },
    {
        "name": "sqlmap",
        "category": "Import-only",
        "description": "Documentation reference only. SQLMap output is kept as inert evidence and not parsed.",
        "integration": "import_only",
        "license": "GPLv2",
        "source_url": "https://sqlmap.org/",
        "docs_url": "https://github.com/sqlmapproject/sqlmap/wiki",
        "runtime": "Not required",
        "command": None,
        "supported_formats": [],
    },
    {
        "name": "whatweb",
        "category": "Import-only",
        "description": "Documentation reference only. Technology fingerprints come from observed headers and page metadata.",
        "integration": "import_only",
        "license": "GPLv2",
        "source_url": "https://github.com/urbanadventurer/WhatWeb",
        "docs_url": "https://github.com/urbanadventurer/WhatWeb/wiki",
        "runtime": "Not required",
        "command": None,
        "supported_formats": [],
    },
]


def _which(command: str) -> str:
    if sys.platform == "win32":
        found = shutil.which(command)
        if found:
            return found
    return shutil.which(command) or ""


def _tool_version(path: str, args: list[str], timeout: int = 8) -> tuple[str, str]:
    try:
        proc = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return (out[0][:120] if out else ""), ("" if proc.returncode == 0 else f"exit code {proc.returncode}")
    except (OSError, subprocess.SubprocessError) as exc:
        return "", str(exc)[:300]


def _seed_registry(db: Session) -> None:
    existing = {t.name for t in db.query(Tool).all()}
    for entry in REGISTRY:
        if entry["name"] in existing:
            # keep user configured executable_path but refresh static metadata
            tool = db.query(Tool).filter(Tool.name == entry["name"]).first()
            if tool:
                tool.category = entry["category"]
                tool.description = entry["description"]
                tool.license = entry["license"]
                tool.source_url = entry["source_url"]
                tool.docs_url = entry["docs_url"]
                tool.runtime = entry["runtime"]
                tool.integration = entry["integration"]
                tool.metadata_json = {k: v for k, v in entry.items() if k not in ("name", "description", "license", "source_url", "docs_url", "runtime", "integration", "command", "version_args", "import_module")}
        else:
            meta = {k: v for k, v in entry.items() if k not in ("name", "description", "license", "source_url", "docs_url", "runtime", "integration", "command", "version_args", "import_module")}
            tool = Tool(
                name=entry["name"],
                category=entry["category"],
                description=entry["description"],
                integration=entry["integration"],
                license=entry["license"],
                source_url=entry["source_url"],
                docs_url=entry["docs_url"],
                runtime=entry["runtime"],
                metadata_json=meta,
            )
            db.add(tool)
    db.commit()


def _entry(name: str) -> dict[str, Any]:
    for e in REGISTRY:
        if e["name"] == name:
            return e
    return {}


def check_health(db: Session, tool: Tool) -> dict[str, Any]:
    entry = _entry(tool.name)
    if not entry:
        return {"installed": tool.installed, "version": tool.version, "error": "No adapter for this tool."}
    integration = entry["integration"]
    error = ""
    version = ""
    installed = False
    if integration in ("builtin", "import_only"):
        if integration == "import_only":
            installed = True
            version = "import-only"
        else:
            module = entry.get("import_module")
            installed = bool(module and importlib.util.find_spec(module) is not None)
            version = "available" if installed else ""
            if not installed:
                error = f"Python module '{module}' is not available."
    elif integration == "optional" and entry.get("import_module"):
        installed = importlib.util.find_spec(entry["import_module"]) is not None
        version = "available" if installed else ""
        if not installed:
            error = f"Optional module '{entry['import_module']}' is not installed (optional)."
    else:
        exe = tool.executable_path or _which(entry.get("command", ""))
        if exe and (shutil.which(exe) or __import__("os").path.isfile(exe)):
            installed = True
            version, err = _tool_version(exe, entry.get("version_args", ["--version"]))
            error = err
            tool.executable_path = exe
        else:
            installed = False
            error = f"'{entry.get('command') or tool.name}' is not installed or not on PATH (optional)."
    tool.installed = installed
    tool.version = version
    tool.last_error = error
    tool.last_checked = datetime.now(timezone.utc).replace(tzinfo=None)
    db.add(tool)
    db.commit()
    return {"installed": installed, "version": version, "error": error, "path": tool.executable_path}


def sync_and_check_all(db: Session) -> list[dict[str, Any]]:
    _seed_registry(db)
    tools = db.query(Tool).order_by(Tool.id).all()
    out = []
    for tool in tools:
        res = check_health(db, tool)
        out.append(serialize_tool(tool, res))
    return out


def serialize_tool(tool: Tool, health: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": tool.id,
        "name": tool.name,
        "category": tool.category,
        "description": tool.description,
        "integration": tool.integration,
        "installed": tool.installed,
        "version": tool.version,
        "executable_path": tool.executable_path,
        "license": tool.license,
        "source_url": tool.source_url,
        "docs_url": tool.docs_url,
        "runtime": tool.runtime,
        "last_checked": tool.last_checked.isoformat() if tool.last_checked else None,
        "last_error": tool.last_error,
        "metadata": tool.metadata_json or {},
        "health": health,
    }


def set_tool_path(db: Session, name: str, path: str) -> dict[str, Any]:
    tool = db.query(Tool).filter(Tool.name == name).first()
    if tool is None:
        raise ValueError("Unknown tool.")
    tool.executable_path = path.strip()
    cfg = ToolConfiguration(tool_name=name, key="executable_path", value=tool.executable_path)
    db.add(cfg)
    db.add(AuditLog(action="tool.path.set", target=name, detail={"path": tool.executable_path}))
    db.commit()
    health = check_health(db, tool)
    return serialize_tool(tool, health)


def find_tool(db: Session, name: str) -> Tool | None:
    return db.query(Tool).filter(Tool.name == name).first()


def tool_available(db: Session, name: str) -> tuple[bool, str]:
    tool = find_tool(db, name)
    if tool is None:
        return False, "not registered"
    if tool.last_checked is None:
        check_health(db, tool)
    return bool(tool.installed), tool.version or tool.last_error


def environment_summary() -> dict[str, Any]:
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "tshark": bool(network.find_tshark()),
    }
