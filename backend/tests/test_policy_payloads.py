"""Policy/scope, payload and tool registry tests."""
from __future__ import annotations

import pytest

from app.policy import scope as policy
from app.services import payloads


def test_validate_target_url_accepts_normal_urls():
    t = policy.validate_target_url("HTTPS://Example.COM/path?x=1#frag")
    assert t.scheme == "https"
    assert t.host == "example.com"
    assert t.port == 443
    assert t.origin == "https://example.com"
    assert "#frag" not in t.url
    t2 = policy.validate_target_url("http://example.com:8080/a")
    assert t2.origin == "http://example.com:8080"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://user:pass@example.com/",
        "http://example.com:99999/",
        "http://exa mple.com/",
        "http:///nohost",
        "gopher://example.com/",
    ],
)
def test_validate_target_url_rejects_bad_input(url):
    with pytest.raises(policy.ScopeViolation):
        policy.validate_target_url(url)


def test_scope_denies_loopback_for_remote_and_out_of_origin():
    target = policy.validate_target_url("https://example.com/")
    scope = policy.build_scope(1, target, fixture_mode=False, authorization_ref="AUTH-1")
    with pytest.raises(policy.ScopeViolation):
        policy.check_destination("https://other.example.org/", scope)
    # Loopback target in remote mode is resolved and denied as restricted infrastructure
    local_target = policy.validate_target_url("http://127.0.0.1:8000/")
    local_scope = policy.build_scope(1, local_target, fixture_mode=False, authorization_ref="AUTH-1")
    with pytest.raises(policy.ScopeViolation) as exc:
        policy.check_destination("http://127.0.0.1:8000/", local_scope)
    assert "restricted address" in str(exc.value)


def test_fixture_mode_only_allows_loopback():
    target = policy.validate_target_url("http://127.0.0.1:8000/")
    scope = policy.build_scope(1, target, fixture_mode=True, authorization_ref="AUTH-1")
    assert policy.check_destination("http://127.0.0.1:8000/page", scope).path == "/page"
    with pytest.raises(policy.ScopeViolation):
        policy.check_destination("http://192.0.2.10/", scope)


def test_expired_scope_is_denied(fixture_server):
    target = policy.validate_target_url(fixture_server.url + "/")
    scope = policy.build_scope(1, target, fixture_mode=True, authorization_ref="AUTH-1")
    scope.expires_at = scope.expires_at.replace(year=2000)
    with pytest.raises(policy.ScopeViolation) as exc:
        policy.check_destination(fixture_server.url + "/", scope)
    assert "expired" in str(exc.value)


def test_exclusions_are_enforced(fixture_server):
    target = policy.validate_target_url(fixture_server.url + "/")
    scope = policy.build_scope(1, target, fixture_mode=True, authorization_ref="AUTH-1", exclusions=[fixture_server.url + "/admin"])
    assert policy.check_destination(fixture_server.url + "/public", scope).path == "/public"
    with pytest.raises(policy.ScopeViolation):
        policy.check_destination(fixture_server.url + "/admin/panel", scope)


def test_redirect_normalization_rejects_active_schemes():
    assert policy.normalize_redirect("https://example.com/a/b", "/c") == "https://example.com/c"
    assert policy.normalize_redirect("https://example.com/a", "https://example.com/z") == "https://example.com/z"
    for bad in ("javascript:alert(1)", "data:text/html,x", "ftp://example.com/"):
        with pytest.raises(policy.ScopeViolation):
            policy.normalize_redirect("https://example.com/", bad)


def test_limits_are_clamped():
    lim = policy.Limits(max_requests=9999, timeout_s=0.1, max_response_bytes=10**9, max_redirects=999).clamped()
    assert lim.max_requests == 30
    assert lim.timeout_s == 1.0
    assert lim.max_response_bytes == 5 * 1024 * 1024
    assert lim.max_redirects == 10


def test_payload_roundtrips():
    text = "Hello ZENIQ <script> & ünïcode"
    cases = {
        "base64": ("base64_encode", "base64_decode"),
        "url": ("url_encode", "url_decode"),
        "html": ("html_encode", "html_decode"),
        "hex": ("hex_encode", "hex_decode"),
        "unicode": ("unicode_escape", "unicode_unescape"),
        "binary": ("binary_encode", "binary_decode"),
    }
    for name, (enc, dec) in cases.items():
        encoded = payloads.transform(enc, text)["output"]
        decoded = payloads.transform(dec, encoded)["output"]
        assert decoded == text, name


def test_payload_hashes_and_jwt():
    out = payloads.transform("sha256", "hello")["output"]
    assert out == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert payloads.transform("md5", "hello")["output"] == "5d41402abc4b2a76b9719d911017c592"
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.c2lnbmF0dXJl"
    decoded = payloads.transform("jwt_decode", jwt)["output"]
    assert '"alg": "HS256"' in decoded and '"name": "John Doe"' in decoded
    ids = payloads.detect_hashes("d41d8cd98f00b204e9800998ecf8427e")
    assert ids and ids[0]["name"] == "MD5"
    assert payloads.detect_hashes("not-a-hash") == []


def test_payload_errors():
    with pytest.raises(payloads.PayloadError):
        payloads.transform("unknown_action", "x")
    with pytest.raises(payloads.PayloadError):
        payloads.transform("json_format", "{broken")
    with pytest.raises(payloads.PayloadError):
        payloads.transform("jwt_decode", "a.b")
    with pytest.raises(payloads.PayloadError):
        payloads.transform("binary_decode", "0101")


def test_offensive_tools_are_import_only():
    from app.services.tools import REGISTRY

    for name in ("nmap", "ffuf", "gobuster", "nikto", "sqlmap", "whatweb", "owasp_zap", "burp_suite_community"):
        entry = next(e for e in REGISTRY if e["name"] == name)
        assert entry["integration"] == "import_only"
        assert entry["command"] is None
    # No registry entry may declare a target/scan capability
    for entry in REGISTRY:
        assert "args" not in entry or entry["name"] in ("tshark", "exiftool", "wireshark", "yara")
        assert entry.get("command") not in ("nmap", "ffuf", "gobuster", "nikto", "sqlmap", "whatweb", "zap.sh", "zap.bat")
