"""Digital forensics services: hashing, signatures, metadata, archives, logs, images."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import mimetypes
import os
import re
import shutil
import subprocess
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .payloads import _to_hexdump_bytes

MAX_READ = 32 * 1024 * 1024
MAX_STRINGS = 300

SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
    (b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
    (b"GIF87a", "GIF image", "image/gif"),
    (b"GIF89a", "GIF image", "image/gif"),
    (b"%PDF-", "PDF document", "application/pdf"),
    (b"PK\x03\x04", "ZIP archive / OOXML / JAR", "application/zip"),
    (b"Rar!\x1a\x07", "RAR archive", "application/x-rar-compressed"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "application/x-7z-compressed"),
    (b"\x1f\x8b", "GZIP compressed data", "application/gzip"),
    (b"MZ", "Windows PE executable (MZ)", "application/vnd.microsoft.portable-executable"),
    (b"\x7fELF", "ELF executable", "application/x-executable"),
    (b"SQLite format 3\x00", "SQLite database", "application/vnd.sqlite3"),
    (b"ElfFile\x00", "Windows EVTX event log", "application/x-evtx"),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture (little-endian)", "application/vnd.tcpdump.pcap"),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture (big-endian)", "application/vnd.tcpdump.pcap"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture", "application/x-pcapng"),
    (b"RIFF", "RIFF container (WAV/AVI/WebP)", "application/octet-stream"),
    (b"OggS", "Ogg container", "application/ogg"),
    (b"ID3", "MP3 audio with ID3 tag", "audio/mpeg"),
    (b"{\\rtf", "RTF document", "application/rtf"),
]


def safe_filename(name: str) -> str:
    base = os.path.basename((name or "file").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._\- ]", "_", base).strip() or "file"
    return base[:180]


def compute_hashes(path: str | Path) -> dict[str, str]:
    hashes = {algo: hashlib.new(algo) for algo in ("md5", "sha1", "sha256", "sha512")}
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            for h in hashes.values():
                h.update(chunk)
    return {k: v.hexdigest() for k, v in hashes.items()}


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_signatures(head: bytes) -> list[dict[str, str]]:
    found = []
    for magic, name, mime in SIGNATURES:
        if head.startswith(magic):
            found.append({"name": name, "mime": mime, "magic": magic.hex()})
    return found


def extract_strings(data: bytes, min_len: int = 4, limit: int = MAX_STRINGS) -> list[str]:
    found: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        found.append(m.group().decode("ascii", "replace")[:300])
        if len(found) >= limit:
            break
    if len(found) < limit:
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
            found.append(m.group().decode("utf-16le", "replace")[:300])
            if len(found) >= limit:
                break
    return found


def hex_view(path: str | Path, offset: int = 0, length: int = 512) -> str:
    with open(path, "rb") as fh:
        fh.seek(max(0, offset))
        data = fh.read(min(max(1, length), 8192))
    return _to_hexdump_bytes(data)


def inspect_zip(path: str | Path) -> dict[str, Any]:
    out: dict[str, Any] = {"entries": [], "entry_count": 0, "total_uncompressed": 0, "warnings": [], "safe": True}
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            out["entry_count"] = len(infos)
            total = 0
            for info in infos[:2000]:
                name = info.filename
                suspicious = (
                    name.startswith(("/", "\\"))
                    or ".." in Path(name).parts
                    or re.match(r"^[A-Za-z]:", name) is not None
                    or "\\" in name
                )
                if suspicious:
                    out["warnings"].append(f"Path traversal risk in entry name: {name[:120]}")
                    out["safe"] = False
                total += info.file_size
                out["entries"].append(
                    {
                        "name": name[:300],
                        "size": info.file_size,
                        "compressed": info.compress_size,
                        "is_dir": info.is_dir(),
                        "encrypted": bool(info.flag_bits & 0x1),
                        "suspicious": suspicious,
                    }
                )
            out["total_uncompressed"] = total
            compressed = sum(i.compress_size for i in infos) or 1
            if total > 500 * 1024 * 1024:
                out["warnings"].append("Archive expands beyond 500 MB (possible decompression bomb).")
                out["safe"] = False
            if total / compressed > 200 and total > 50 * 1024 * 1024:
                out["warnings"].append("Very high compression ratio (possible decompression bomb).")
                out["safe"] = False
    except zipfile.BadZipFile:
        out["warnings"].append("Not a valid ZIP archive.")
        out["safe"] = False
    return out


def _run_exiftool(path: str) -> dict[str, Any]:
    exe = shutil.which("exiftool")
    if not exe:
        return {"available": False, "note": "ExifTool is not installed. Built-in metadata extraction used."}
    try:
        proc = subprocess.run(
            [exe, "-j", "-G", "-n", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return {"available": True, "error": (proc.stderr or "").strip()[:300]}
        data = json.loads(proc.stdout or "[]")
        tags = data[0] if data else {}
        tags = {k: (str(v)[:500] if not isinstance(v, (int, float)) else v) for k, v in tags.items() if k not in ("SourceFile", "ExifTool:ExifToolVersion")}
        return {"available": True, "tags": tags, "tag_count": len(tags)}
    except Exception as exc:  # noqa: BLE001
        return {"available": True, "error": str(exc)[:300]}


def inspect_image(path: str | Path) -> dict[str, Any]:
    out: dict[str, Any] = {"available": False}
    try:
        from PIL import Image, ExifTags
    except ImportError:
        out["note"] = "Pillow is not installed."
        return out
    try:
        with Image.open(path) as img:
            out.update({"available": True, "format": img.format, "width": img.width, "height": img.height, "mode": img.mode})
            exif = img.getexif()
            tags: dict[str, Any] = {}
            gps: dict[str, Any] = {}
            if exif:
                for tag_id, value in exif.items():
                    name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if name == "GPSInfo":
                        try:
                            gps = {ExifTags.GPSTAGS.get(k, str(k)): str(v) for k, v in value.items()}
                        except Exception:  # noqa: BLE001
                            gps = {"raw": str(value)[:300]}
                    else:
                        tags[name] = str(value)[:300]
                try:
                    sub = exif.get_ifd(0x8769)
                    for tag_id, value in sub.items():
                        name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        tags.setdefault(name, str(value)[:300])
                except Exception:  # noqa: BLE001
                    pass
            out["exif"] = tags
            out["gps"] = gps
            out["camera"] = {k: tags.get(k) for k in ("Make", "Model", "Software", "LensModel") if tags.get(k)}
            out["timestamps"] = {k: tags.get(k) for k in ("DateTime", "DateTimeOriginal", "DateTimeDigitized", "OffsetTime") if tags.get(k)}
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"Not a readable image or metadata is malformed: {exc}"[:300]
    return out


def _read_text(path: str | Path, limit: int = MAX_READ) -> str:
    with open(path, "rb") as fh:
        data = fh.read(limit)
    return data.decode("utf-8", "replace")


def inspect_archive_json_xml(path: str | Path, head: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    name = str(path).lower()
    if head.startswith(b"PK\x03\x04") or name.endswith(".zip"):
        out["zip"] = inspect_zip(path)
    if name.endswith((".json", ".har")) or head.lstrip()[:1] in (b"{", b"["):
        text = _read_text(path)
        try:
            data = json.loads(text)
            out["json"] = {"valid": True, "type": type(data).__name__, "keys": list(data.keys())[:40] if isinstance(data, dict) else None, "items": len(data) if isinstance(data, (list, dict)) else None}
        except (ValueError, json.JSONDecodeError) as exc:
            out["json"] = {"valid": False, "error": str(exc)[:200]}
    if name.endswith(".xml") or head.lstrip()[:1] == b"<":
        text = _read_text(path, 2 * 1024 * 1024)
        out["xml"] = {"looks_like_xml": text.lstrip().startswith("<"), "has_doctype": bool(re.search(r"<!DOCTYPE|<!ENTITY", text[:5000], re.I))}
    return out


def analyze_file(path: str | Path, original_name: str | None = None) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError("File not found.")
    size = p.stat().st_size
    with open(p, "rb") as fh:
        head = fh.read(64)
        fh.seek(0)
        sample = fh.read(min(size, 4 * 1024 * 1024))
    sigs = detect_signatures(head)
    guessed_mime = mimetypes.guess_type(original_name or p.name)[0] or "application/octet-stream"
    hashes = compute_hashes(p)
    result: dict[str, Any] = {
        "filename": original_name or p.name,
        "size": size,
        "hashes": hashes,
        "signatures": sigs,
        "mime_guess": guessed_mime,
        "magic_hex": head[:16].hex(),
        "created": datetime.fromtimestamp(p.stat().st_ctime, timezone.utc).isoformat(),
        "modified": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat(),
        "strings_sample": extract_strings(sample, limit=80),
        "hex_preview": _to_hexdump_bytes(head[:256]),
    }
    result.update(inspect_archive_json_xml(p, head))
    result["exiftool"] = _run_exiftool(str(p))
    is_image = any(s["mime"].startswith("image/") for s in sigs) or guessed_mime.startswith("image/")
    if is_image:
        result["image"] = inspect_image(p)
    return result


def compare_files(a: str | Path, b: str | Path) -> dict[str, Any]:
    ha, hb = compute_hashes(a), compute_hashes(b)
    sa, sb = os.path.getsize(a), os.path.getsize(b)
    first_diff = None
    if ha["sha256"] != hb["sha256"]:
        with open(a, "rb") as fa, open(b, "rb") as fb:
            offset = 0
            while True:
                ca, cb = fa.read(65536), fb.read(65536)
                if not ca and not cb:
                    break
                if ca != cb:
                    for i in range(min(len(ca), len(cb))):
                        if ca[i] != cb[i]:
                            first_diff = offset + i
                            break
                    if first_diff is None:
                        first_diff = offset + min(len(ca), len(cb))
                    break
                offset += len(ca)
    return {
        "identical": ha["sha256"] == hb["sha256"],
        "a": {"size": sa, "sha256": ha["sha256"]},
        "b": {"size": sb, "sha256": hb["sha256"]},
        "first_difference_offset": first_diff,
    }


def run_yara(path: str | Path, rules_path: str) -> dict[str, Any]:
    exe = shutil.which("yara")
    if not exe:
        return {"available": False, "note": "YARA is not installed. Optional."}
    if not os.path.isfile(rules_path):
        raise FileNotFoundError("YARA rules file not found.")
    proc = subprocess.run(
        [exe, rules_path, str(path)],
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    matches = [line.strip()[:300] for line in proc.stdout.splitlines() if line.strip()]
    return {"available": True, "matches": matches, "exit_code": proc.returncode, "error": (proc.stderr or "").strip()[:300]}


# ---------------------------------------------------------------------------
# Log forensics
# ---------------------------------------------------------------------------

TS_PATTERNS = [
    re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"),
    re.compile(r"(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s*[+-]\d{4})?)"),
    re.compile(r"(\d{2}/[A-Za-z]{3}/\d{4} \d{2}:\d{2}:\d{2})"),
]

SUSPICIOUS = [
    (r"(?i)failed (password|logon)|authentication failure|logon failure|4625", "Repeated authentication failure indicator"),
    (r"(?i)privilege escalation|sudo: .*COMMAND=|runas", "Privilege use indicator"),
    (r"(?i)powershell(\.exe)?\s+.*(-enc|-encodedcommand|bypass|hidden)", "Encoded or hidden PowerShell indicator"),
    (r"(?i)cmd(\.exe)?\s+.*(/c|/k).*(whoami|net user|nltest|certutil|bitsadmin)", "Suspicious command execution indicator"),
    (r"(?i)select .* from .*(or 1=1|union select)|<script>|\.\./\.\./|/etc/passwd", "Web attack pattern indicator"),
    (r"(?i)base64_decode|eval\(|WScript\.Shell|FromBase64String", "Script obfuscation indicator"),
    (r"(?i)mimikatz|lsass\.exe|procdump|sekurlsa", "Credential dumping tool indicator"),
    (r"(?i)4625|4740|4771|4776", "Windows security event ID indicator"),
]


def _extract_ts(text: str) -> str | None:
    for pat in TS_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(1)[:40]
    return None


def analyze_log(filename: str, path: str | Path) -> dict[str, Any]:
    low = filename.lower()
    if low.endswith(".evtx"):
        try:
            from Evtx.Evtx import Evtx  # type: ignore
        except ImportError:
            return {
                "format": "evtx",
                "supported": False,
                "note": "EVTX parsing needs the optional 'python-evtx' package. Convert the log to JSON/CSV or install python-evtx.",
                "events": [],
                "suspicious": [],
                "timeline": [],
            }
        events = []
        try:
            with Evtx(str(path)) as log:
                for i, record in enumerate(log.records()):
                    if i >= 5000:
                        break
                    xml = record.xml()
                    events.append({"line": i + 1, "timestamp": _extract_ts(xml), "text": re.sub(r"<[^>]+>", " ", xml)[:1000]})
        except Exception as exc:  # noqa: BLE001
            return {"format": "evtx", "supported": False, "note": f"EVTX parse failed: {exc}"[:300], "events": [], "suspicious": [], "timeline": []}
        fmt = "evtx"
    else:
        text = _read_text(path, 8 * 1024 * 1024)
        fmt = "txt"
        events = []
        if low.endswith(".json") or text.lstrip()[:1] in ("[", "{"):
            fmt = "json"
            try:
                data = json.loads(text)
                rows = data if isinstance(data, list) else data.get("events", [data]) if isinstance(data, dict) else []
                for i, row in enumerate(rows[:5000]):
                    raw = json.dumps(row, ensure_ascii=False)
                    events.append({"line": i + 1, "timestamp": _extract_ts(raw), "text": raw[:1000]})
            except (ValueError, json.JSONDecodeError):
                for i, line in enumerate(text.splitlines()[:5000]):
                    events.append({"line": i + 1, "timestamp": _extract_ts(line), "text": line[:1000]})
        elif low.endswith(".csv"):
            fmt = "csv"
            reader = csv.DictReader(io.StringIO(text))
            for i, row in enumerate(reader):
                if i >= 5000:
                    break
                raw = " ".join(f"{k}={v}" for k, v in row.items())
                events.append({"line": i + 1, "timestamp": _extract_ts(raw), "text": raw[:1000]})
        else:
            for i, line in enumerate(text.splitlines()[:5000]):
                line = line.strip()
                if not line:
                    continue
                events.append({"line": i + 1, "timestamp": _extract_ts(line), "text": line[:1000]})
    suspicious = []
    timeline = []
    for ev in events:
        for pattern, label in SUSPICIOUS:
            if re.search(pattern, ev["text"]):
                suspicious.append({"line": ev["line"], "timestamp": ev.get("timestamp"), "indicator": label, "excerpt": ev["text"][:300]})
                break
        if ev.get("timestamp"):
            timeline.append({"ts": ev["timestamp"], "line": ev["line"], "excerpt": ev["text"][:160]})
    timeline.sort(key=lambda t: t["ts"])
    return {
        "format": fmt,
        "supported": True,
        "line_count": len(events),
        "timestamped": len(timeline),
        "events": events[:500],
        "suspicious": suspicious[:200],
        "timeline": timeline[:500],
        "top_timestamps": dict(Counter(t["ts"][:13] for t in timeline).most_common(12)),
    }


def import_evidence_file(src: str, dest_dir: str, max_bytes: int) -> dict[str, Any]:
    """Copy a user supplied file into the evidence store using a safe name."""
    p = Path(src)
    if not p.is_file():
        raise FileNotFoundError("Source file not found.")
    size = p.stat().st_size
    if size > max_bytes:
        raise ValueError(f"File exceeds the configured evidence size limit ({max_bytes // (1024 * 1024)} MB).")
    safe = safe_filename(p.name)
    dest = Path(dest_dir) / f"{int(datetime.now(timezone.utc).timestamp())}_{safe}"
    counter = 1
    while dest.exists():
        dest = Path(dest_dir) / f"{int(datetime.now(timezone.utc).timestamp())}_{counter}_{safe}"
        counter += 1
    shutil.copyfile(p, dest)
    return {
        "filename": p.name,
        "stored_path": str(dest.resolve()),
        "size": size,
        "sha256": sha256_file(dest),
        "mime": mimetypes.guess_type(p.name)[0] or "application/octet-stream",
    }
