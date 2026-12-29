"""Offline encoding, decoding, hashing and JWT structure helpers.

Transformations are purely local. Nothing is sent to targets.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import json
import re
from typing import Any
from urllib.parse import quote, unquote

HASH_ALGOS = ["md5", "sha1", "sha256", "sha512"]


class PayloadError(Exception):
    pass


def transform(action: str, text: str) -> dict[str, Any]:
    """Run one named transformation and explain it."""
    if len(text.encode("utf-8", "ignore")) > 5 * 1024 * 1024:
        raise PayloadError("Input is larger than 5 MB.")
    handler, explanation = _ACTIONS.get(action, (None, None))
    if handler is None:
        raise PayloadError(f"Unknown transformation: {action}")
    try:
        output = handler(text)
    except PayloadError:
        raise
    except Exception as exc:  # noqa: BLE001 - report malformed input clearly
        raise PayloadError(f"{action} failed: {exc}") from exc
    return {"action": action, "input_length": len(text), "output": output, "explanation": explanation}


def _b64_encode(t: str) -> str:
    return base64.b64encode(t.encode("utf-8")).decode("ascii")


def _b64_decode(t: str) -> str:
    cleaned = re.sub(r"\s+", "", t)
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(cleaned, validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError) as exc:
        raise PayloadError(f"Invalid Base64 input: {exc}") from exc


def _hex_encode(t: str) -> str:
    return t.encode("utf-8").hex()


def _hex_decode(t: str) -> str:
    cleaned = re.sub(r"[\s:,\-]|0x", "", t, flags=re.IGNORECASE)
    if len(cleaned) % 2:
        cleaned = cleaned[:-1]
    try:
        return bytes.fromhex(cleaned).decode("utf-8", "replace")
    except ValueError as exc:
        raise PayloadError("Invalid hexadecimal input.") from exc


def _unicode_escape(t: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in t)


def _unicode_unescape(t: str) -> str:
    out = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), t)
    return out.replace("\\n", "\n").replace("\\t", "\t")


def _binary_encode(t: str) -> str:
    return " ".join(format(b, "08b") for b in t.encode("utf-8"))


def _binary_decode(t: str) -> str:
    bits = re.sub(r"[^01]", "", t)
    if len(bits) % 8:
        raise PayloadError("Binary input length must be a multiple of 8 bits.")
    try:
        return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)).decode("utf-8", "replace")
    except ValueError as exc:
        raise PayloadError("Invalid binary input.") from exc


def _json_format(t: str) -> str:
    try:
        return json.dumps(json.loads(t), indent=2, ensure_ascii=False)
    except (ValueError, json.JSONDecodeError) as exc:
        raise PayloadError(f"Invalid JSON: {exc}") from exc


def _hash(algo: str):
    def run(t: str) -> str:
        return hashlib.new(algo, t.encode("utf-8")).hexdigest()

    return run


def _jwt_decode(t: str) -> str:
    token = t.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise PayloadError("A JWT must have three dot-separated parts.")
    out = {}
    for label, part in (("header", parts[0]), ("payload", parts[1])):
        padded = part + "=" * (-len(part) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded).decode("utf-8", "replace")
            out[label] = json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            raise PayloadError(f"JWT {label} is not valid Base64URL JSON: {exc}") from exc
    out["signature"] = parts[2]
    out["note"] = "Signature structure shown only. This tool does not verify signatures."
    return json.dumps(out, indent=2, ensure_ascii=False)


def _html_unescape(t: str) -> str:
    return html.unescape(t)


def _to_hexdump_bytes(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hexpart}  |{text}|")
    return "\n".join(lines)


_ACTIONS: dict[str, tuple[Any, str]] = {
    "base64_encode": (_b64_encode, "Encode UTF-8 text with standard Base64."),
    "base64_decode": (_b64_decode, "Decode Base64 text to UTF-8."),
    "url_encode": (lambda t: quote(t, safe=""), "Percent-encode all non-unreserved URL characters."),
    "url_decode": (unquote, "Decode percent-encoded URL text."),
    "html_encode": (lambda t: html.escape(t, quote=True), "Escape HTML special characters as entities."),
    "html_decode": (_html_unescape, "Decode HTML entities."),
    "hex_encode": (_hex_encode, "Encode UTF-8 bytes as lowercase hexadecimal."),
    "hex_decode": (_hex_decode, "Decode hexadecimal bytes to UTF-8."),
    "unicode_escape": (_unicode_escape, "Escape each character as a \\uXXXX code point."),
    "unicode_unescape": (_unicode_unescape, "Decode \\uXXXX code points and common escapes."),
    "binary_encode": (_binary_encode, "Encode UTF-8 bytes as 8-bit binary groups."),
    "binary_decode": (_binary_decode, "Decode 8-bit binary groups to UTF-8."),
    "json_format": (_json_format, "Format JSON with 2-space indentation."),
    "jwt_decode": (_jwt_decode, "Decode JWT header and payload structure. The signature is not verified."),
    "md5": (_hash("md5"), "MD5 digest. Use only for integrity checks; it is not collision resistant."),
    "sha1": (_hash("sha1"), "SHA-1 digest. Weak for signatures; use for legacy file matching."),
    "sha256": (_hash("sha256"), "SHA-256 digest of the UTF-8 text."),
    "sha512": (_hash("sha512"), "SHA-512 digest of the UTF-8 text."),
}


def detect_hashes(text: str) -> list[dict[str, str]]:
    """Return plausible hash types from length and character set."""
    t = text.strip()
    if not re.fullmatch(r"[0-9a-fA-F]+", t or ""):
        return []
    options = {
        32: [("MD5", "hex", "high")],
        40: [("SHA-1", "hex", "high")],
        64: [("SHA-256", "hex", "high")],
        128: [("SHA-512", "hex", "high")],
    }.get(len(t), [])
    return [{"name": n, "charset": c, "confidence": conf} for n, c, conf in options]


def available_actions() -> list[dict[str, str]]:
    return [{"key": k, "explanation": v[1]} for k, v in _ACTIONS.items()]
