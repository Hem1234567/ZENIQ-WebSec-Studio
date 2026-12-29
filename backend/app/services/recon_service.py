"""Read-only ordinary observations for Reconnaissance (DNS, HTTP, TLS)."""
from __future__ import annotations

import ssl
import socket
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..core.logging import redact_headers, redact_text
from ..policy import scope as policy

TECH_HINTS = [
    ("nginx", "Nginx", "Server"),
    ("apache", "Apache HTTP Server", "Server"),
    ("iis", "Microsoft IIS", "Server"),
    ("cloudflare", "Cloudflare", "Server"),
    ("wordpress", "WordPress", "meta"),
    ("drupal", "Drupal", "meta"),
    ("joomla", "Joomla", "meta"),
    ("react", "React", "body"),
    ("next.js", "Next.js", "header-or-body"),
    ("vue", "Vue.js", "body"),
    ("jquery", "jQuery", "body"),
    ("bootstrap", "Bootstrap", "body"),
    ("express", "Express", "header"),
    ("php", "PHP", "header"),
    ("asp.net", "ASP.NET", "header"),
]


def dns_lookup(host: str) -> dict[str, Any]:
    """Ordinary DNS records for an approved hostname. No enumeration."""
    out: dict[str, Any] = {"host": host, "records": {}, "errors": []}
    try:
        import dns.resolver
    except ImportError:
        out["errors"].append("dnspython is not available.")
        return out
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    resolver.timeout = 3.0
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers = resolver.resolve(host, rtype)
            vals = []
            for r in answers:
                vals.append(r.to_text()[:500])
            if vals:
                out["records"][rtype] = vals
        except Exception as exc:  # noqa: BLE001 - missing record types are normal
            name = type(exc).__name__
            if name not in ("NXDOMAIN", "NoAnswer", "NoNameservers"):
                out["errors"].append(f"{rtype}: {name}")
    return out


def tls_info(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    out: dict[str, Any] = {"available": False}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                out["available"] = True
                out["tls_version"] = ss.version()
                out["cipher"] = (ss.cipher() or [""])[0]
                out["subject"] = _name_dict(cert.get("subject", []))
                out["issuer"] = _name_dict(cert.get("issuer", []))
                out["not_before"] = cert.get("notBefore")
                out["not_after"] = cert.get("notAfter")
                out["san"] = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:20]
                out["chain_length"] = len(cert.get("subjectAltName", [])) and None or None
    except ssl.SSLCertVerificationError as exc:
        out["error"] = f"Certificate verification failed: {exc.verify_message or exc}"[:300]
    except (OSError, ssl.SSLError) as exc:
        out["error"] = f"TLS observation unavailable: {exc}"[:300]
    return out


def _name_dict(entries: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in entries or []:
        for k, v in rdn:
            out.setdefault(k, v)
    return out


def fetch_ordinary(url: str, timeout: float = 10.0, max_bytes: int = 512 * 1024, max_redirects: int = 3, scope_obj: policy.Scope | None = None) -> dict[str, Any]:
    """Bounded ordinary GET. Every destination (including redirects) is scope checked."""
    target = policy.validate_target_url(url)
    result: dict[str, Any] = {
        "requested_url": target.url,
        "status": None,
        "headers": {},
        "body_excerpt": "",
        "body_size": 0,
        "title": "",
        "content_type": "",
        "redirect_chain": [],
        "duration_ms": None,
        "final_url": target.url,
        "retrieved": False,
        "error": "",
    }
    import time

    start = time.monotonic()
    current = target
    redirects = 0
    try:
        if scope_obj is not None:
            policy.check_destination(target.url, scope_obj)
        with httpx.Client(follow_redirects=False, timeout=timeout, verify=True) as client:
            while True:
                if scope_obj is not None:
                    policy.check_destination(current.url, scope_obj)
                with client.stream("GET", current.url, headers={"User-Agent": "ZENIQ-WebSec-Studio/1.0 (defensive read-only observation)"}) as resp:
                    body = b""
                    for chunk in resp.iter_bytes():
                        body += chunk
                        if len(body) >= max_bytes:
                            body = body[:max_bytes]
                            break
                    location = resp.headers.get("location", "")
                    result["redirect_chain"].append(
                        {"url": current.url, "status": resp.status_code, "location": location}
                    )
                    if resp.status_code in (301, 302, 303, 307, 308) and location:
                        if redirects >= max_redirects:
                            result["error"] = "Redirect limit reached; further redirects were not followed."
                            break
                        nxt = policy.normalize_redirect(current.url, location)
                        if scope_obj is not None:
                            policy.check_destination(nxt, scope_obj)  # raises on out-of-scope redirect
                        current = policy.validate_target_url(nxt)
                        redirects += 1
                        continue
                    ctype = resp.headers.get("content-type", "")
                    text = body.decode("utf-8", "replace")
                    result.update(
                        {
                            "status": resp.status_code,
                            "headers": redact_headers(dict(resp.headers)),
                            "set_cookies": [redact_cookie(v) for v in resp.headers.get_list("set-cookie")],
                            "body_size": len(body),
                            "content_type": ctype,
                            "title": _extract_title(text) if "html" in ctype.lower() or "<title" in text.lower() else "",
                            "body_excerpt": redact_text(text[:200_000]),
                            "final_url": current.url,
                            "http_version": resp.http_version,
                        }
                    )
                    ssl_obj = resp.extensions.get("network_stream")
                    result["tls"] = _tls_from_stream(ssl_obj, current.host, current.port) if current.scheme == "https" else {"available": False}
                    result["retrieved"] = True
                    break
    except policy.ScopeViolation as exc:
        result["error"] = f"Blocked by scope policy: {exc}"
    except httpx.HTTPError as exc:
        result["error"] = f"Ordinary retrieval failed: {type(exc).__name__}: {str(exc)[:160]}"
    except OSError as exc:
        result["error"] = f"Network error: {str(exc)[:160]}"
    result["duration_ms"] = round((time.monotonic() - start) * 1000, 1)
    return result


def redact_cookie(raw: str) -> str:
    """Keep cookie attributes for passive review but remove the value."""
    import re as _re

    first, *rest = str(raw).split(";")
    name = first.split("=", 1)[0].strip()
    return "; ".join([f"{name}=[REDACTED]"] + [p.strip() for p in rest])


def _tls_from_stream(stream: Any, host: str, port: int) -> dict[str, Any]:
    try:
        ssl_obj = stream.get_extra_info("ssl_object") if stream is not None else None
    except Exception:  # noqa: BLE001
        ssl_obj = None
    if ssl_obj is None:
        return tls_info(host, port)
    try:
        cert = ssl_obj.getpeercert() or {}
        return {
            "available": True,
            "tls_version": ssl_obj.version(),
            "cipher": (ssl_obj.cipher() or [""])[0],
            "subject": _name_dict(cert.get("subject", [])),
            "issuer": _name_dict(cert.get("issuer", [])),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
            "san": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:20],
        }
    except Exception:  # noqa: BLE001
        return {"available": False}


def _extract_title(html: str) -> str:
    import re

    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""


def technology_indicators(headers: dict[str, str], html: str) -> list[dict[str, str]]:
    """Header/page metadata fingerprints. Indicators only, never proof."""
    low_headers = {k.lower(): v for k, v in headers.items()}
    server = low_headers.get("server", "")
    powered = low_headers.get("x-powered-by", "")
    low_html = (html or "")[:200_000].lower()
    found: list[dict[str, str]] = []
    for needle, label, where in TECH_HINTS:
        if where in ("Server", "header"):
            if needle in server.lower() or needle in powered.lower():
                found.append({"name": label, "source": "header", "detail": (server or powered)[:120]})
        elif where == "meta":
            if f"content=\"{needle}" in low_html or f"wp-content" in low_html and needle == "wordpress":
                found.append({"name": label, "source": "page metadata", "detail": "generator or asset path"})
        elif where == "body":
            if needle in low_html:
                found.append({"name": label, "source": "page body", "detail": "asset or script reference"})
        elif where == "header-or-body":
            if needle in low_headers.get("x-powered-by", "").lower() or "__next_data__" in low_html or "/_next/" in low_html:
                found.append({"name": label, "source": "header or page metadata", "detail": "indicator"})
    # de-duplicate by name
    seen = set()
    unique = []
    for f in found:
        if f["name"] not in seen:
            seen.add(f["name"])
            unique.append(f)
    return unique
