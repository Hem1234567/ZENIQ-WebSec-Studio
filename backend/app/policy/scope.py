"""Scope enforcement, URL validation and SSRF guards.

All outbound retrieval must pass through this module. Policy is enforced in
the backend, not in the UI.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeViolation(Exception):
    """Raised when an operation would leave the approved scope."""


@dataclass
class ParsedTarget:
    scheme: str
    host: str
    port: int
    path: str
    url: str

    @property
    def origin(self) -> str:
        default = DEFAULT_PORTS[self.scheme]
        netloc = self.host if self.port == default else f"{self.host}:{self.port}"
        return f"{self.scheme}://{netloc}"


@dataclass
class Limits:
    max_requests: int = 5
    timeout_s: float = 10.0
    max_response_bytes: int = 512 * 1024
    max_redirects: int = 3

    def clamped(self) -> "Limits":
        return Limits(
            max_requests=max(1, min(int(self.max_requests), 30)),
            timeout_s=max(1.0, min(float(self.timeout_s), 30.0)),
            max_response_bytes=max(1024, min(int(self.max_response_bytes), 5 * 1024 * 1024)),
            max_redirects=max(0, min(int(self.max_redirects), 10)),
        )


@dataclass
class Scope:
    project_id: int | None
    allowed_origins: list[str]
    exclusions: list[str] = field(default_factory=list)
    fixture_mode: bool = False  # isolated local fixtures only; no external network
    limits: Limits = field(default_factory=Limits)
    authorization_ref: str = ""
    expires_at: datetime | None = None
    revision: int = 1
    ownership_verified: bool = False  # user assertion is never verified ownership

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "allowed_origins": self.allowed_origins,
            "exclusions": self.exclusions,
            "fixture_mode": self.fixture_mode,
            "limits": self.limits.__dict__,
            "authorization_ref": self.authorization_ref,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "revision": self.revision,
            "ownership_verified": self.ownership_verified,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Scope":
        lim = data.get("limits") or {}
        return cls(
            project_id=data.get("project_id"),
            allowed_origins=list(data.get("allowed_origins") or []),
            exclusions=list(data.get("exclusions") or []),
            fixture_mode=bool(data.get("fixture_mode")),
            limits=Limits(
                max_requests=lim.get("max_requests", 5),
                timeout_s=lim.get("timeout_s", 10.0),
                max_response_bytes=lim.get("max_response_bytes", 512 * 1024),
                max_redirects=lim.get("max_redirects", 3),
            ).clamped(),
            authorization_ref=data.get("authorization_ref", ""),
            expires_at=datetime.fromisoformat(data["expires_at"]) if data.get("expires_at") else None,
            revision=data.get("revision", 1),
            ownership_verified=bool(data.get("ownership_verified")),
        )


def validate_target_url(raw: str) -> ParsedTarget:
    """Strictly validate and normalize a user supplied HTTP(S) URL."""
    if not raw or not isinstance(raw, str):
        raise ScopeViolation("URL is empty.")
    raw = raw.strip()
    if len(raw) > 2048:
        raise ScopeViolation("URL is too long.")
    if any(c in raw for c in (" ", "\n", "\r", "\t", "\x00")):
        raise ScopeViolation("URL contains whitespace or control characters.")
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ScopeViolation("Only http and https URLs are supported.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ScopeViolation("URLs with embedded credentials are not allowed.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ScopeViolation("URL has no hostname.")
    if len(host) > 253 or any(ch in host for ch in (" ", "/", "\\", "\x00")):
        raise ScopeViolation("Hostname is malformed.")
    if ":" in host and not _is_ipv6(host):
        raise ScopeViolation("Hostname is malformed.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeViolation("Port is invalid.") from exc
    if port is None:
        port = DEFAULT_PORTS[scheme]
    if not (1 <= port <= 65535):
        raise ScopeViolation("Port is out of range.")
    path = parts.path or "/"
    netloc = host if port == DEFAULT_PORTS[scheme] else f"{host}:{port}"
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]" if port == DEFAULT_PORTS[scheme] else f"[{host}]:{port}"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))
    return ParsedTarget(scheme=scheme, host=host, port=port, path=path, url=normalized)


def _is_ipv6(host: str) -> bool:
    try:
        ipaddress.IPv6Address(host)
        return True
    except ValueError:
        return False


def is_restricted_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def host_is_local(host: str) -> bool:
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def resolve_host(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise ScopeViolation(f"Hostname could not be resolved: {host}") from exc
    addrs: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in addrs:
            addrs.append(ip)
    return addrs


def build_scope(
    project_id: int | None,
    target: ParsedTarget,
    *,
    fixture_mode: bool,
    authorization_ref: str,
    limits: Limits | None = None,
    exclusions: list[str] | None = None,
    ttl_minutes: int = 120,
    revision: int = 1,
) -> Scope:
    return Scope(
        project_id=project_id,
        allowed_origins=[target.origin],
        exclusions=[e.strip() for e in (exclusions or []) if e.strip()],
        fixture_mode=fixture_mode,
        limits=(limits or Limits()).clamped(),
        authorization_ref=authorization_ref,
        expires_at=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=ttl_minutes),
        revision=revision,
        ownership_verified=False,
    )


def check_destination(url: str, scope: Scope, _counter: dict | None = None) -> ParsedTarget:
    """Validate that a URL (including redirect targets) is inside the scope."""
    if scope.expires_at and datetime.now(timezone.utc).replace(tzinfo=None) > scope.expires_at:
        raise ScopeViolation("Scope authorization has expired.")
    target = validate_target_url(url)
    if target.origin not in scope.allowed_origins:
        raise ScopeViolation(f"Destination origin is outside the approved scope: {target.origin}")
    low_path = target.path.lower()
    for excluded in scope.exclusions:
        if excluded and (target.origin + low_path).startswith(excluded.rstrip("/").lower()):
            raise ScopeViolation(f"Destination matches an exclusion: {excluded}")
    addrs = resolve_host(target.host, target.port)
    for ip in addrs:
        restricted = is_restricted_ip(ip)
        if scope.fixture_mode:
            if not ipaddress.ip_address(ip).is_loopback:
                raise ScopeViolation("Fixture mode only permits loopback fixture servers.")
        elif restricted:
            raise ScopeViolation(
                f"Destination resolves to a restricted address ({ip}) and is denied by policy."
            )
    return target


def normalize_redirect(current_url: str, location: str) -> str:
    if not location:
        raise ScopeViolation("Redirect has no Location header.")
    loc = location.strip()
    if loc.lower().startswith(("javascript:", "data:", "file:", "ftp:")):
        raise ScopeViolation("Redirect uses an unsupported scheme.")
    return urljoin(current_url, loc)


def default_policy_text() -> dict[str, Any]:
    return {
        "active_scanning": False,
        "directory_bruteforce": False,
        "port_probing": False,
        "exploit_execution": False,
        "auto_target_expansion": False,
        "private_network_denied": True,
        "fixture_loopback_only": True,
    }
