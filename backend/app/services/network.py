"""Passive network evidence analysis.

Uses TShark when installed. Otherwise a built-in classic-PCAP reader handles
Ethernet/IPv4/TCP/UDP/DNS/HTTP basics so offline analysis works on a clean
Windows install.
"""
from __future__ import annotations

import ipaddress
import socket
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_PCAP_BYTES = 100 * 1024 * 1024
MAX_PACKETS = 5000


def find_tshark() -> str:
    import shutil

    return shutil.which("tshark") or ""


def _tshark_fields() -> list[str]:
    return [
        "frame.number",
        "frame.time_epoch",
        "frame.len",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "_ws.col.Protocol",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "dns.qry.name",
        "http.request.method",
        "http.host",
        "http.request.uri",
        "_ws.col.Info",
    ]


def _analyze_with_tshark(path: str, limit: int) -> dict[str, Any]:
    import subprocess

    args = ["-r", path, "-c", str(limit), "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for field in _tshark_fields():
        args += ["-e", field]
    proc = subprocess.run(
        [find_tshark(), *args],
        capture_output=True,
        text=True,
        timeout=120,
        shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"TShark failed: {(proc.stderr or '').strip()[:300]}")
    packets = []
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        cols += [""] * (len(_tshark_fields()) - len(cols))
        packets.append(_packet_from_fields(cols))
    return _summarize(packets, engine="tshark")


def _packet_from_fields(c: list[str]) -> dict[str, Any]:
    def num(v: str) -> int | None:
        try:
            return int(float(v))
        except (TypeError, ValueError):
            return None

    def flt(v: str) -> float | None:
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    src = c[3] or c[5]
    dst = c[4] or c[6]
    sport = num(c[8] or c[10])
    dport = num(c[9] or c[11])
    return {
        "number": num(c[0]),
        "ts": flt(c[1]),
        "length": num(c[2]) or 0,
        "src": src,
        "dst": dst,
        "protocol": c[7] or "Unknown",
        "src_port": sport,
        "dst_port": dport,
        "dns_query": c[12],
        "http_method": c[13],
        "http_host": c[14],
        "http_uri": c[15],
        "info": c[16][:300],
    }


# ---------------------------------------------------------------------------
# Built-in classic PCAP parser
# ---------------------------------------------------------------------------

def _parse_classic_pcap(data: bytes, limit: int) -> list[dict[str, Any]]:
    if len(data) < 24:
        raise RuntimeError("File is too short to be a PCAP capture.")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise RuntimeError("Only classic PCAP files are supported without TShark (PCAPNG needs TShark).")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype not in (1, 101, 113):
        raise RuntimeError(f"Unsupported PCAP link type {linktype} in built-in parser.")
    packets = []
    offset = 24
    while offset + 16 <= len(data) and len(packets) < limit:
        ts_sec, ts_frac, incl_len, _orig = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        frame = data[offset : offset + incl_len]
        offset += incl_len
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        pkt = _decode_frame(frame, linktype)
        if pkt is not None:
            pkt["number"] = len(packets) + 1
            pkt["ts"] = ts
            pkt["length"] = incl_len
            packets.append(pkt)
    return packets


def _decode_frame(frame: bytes, linktype: int) -> dict[str, Any] | None:
    if linktype == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        payload = frame[14:]
    elif linktype == 113:
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        payload = frame[16:]
    else:  # raw IP
        if not frame:
            return None
        version = frame[0] >> 4
        ethertype = 0x0800 if version == 4 else 0x86DD
        payload = frame
    proto = "Unknown"
    src = ""
    dst = ""
    src_port = None
    dst_port = None
    info = ""
    dns_query = ""
    http_method = ""
    http_host = ""
    http_uri = ""
    if ethertype == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        total_len = struct.unpack("!H", payload[2:4])[0]
        ip_proto = payload[9]
        src = socket.inet_ntoa(payload[12:16])
        dst = socket.inet_ntoa(payload[16:20])
        l4 = payload[ihl:total_len] if total_len >= ihl else payload[ihl:]
        proto, src_port, dst_port, info, dns_query, http_method, http_host, http_uri = _decode_l4(ip_proto, l4)
    elif ethertype == 0x86DD and len(payload) >= 40:
        ip_proto = payload[6]
        src = str(ipaddress.IPv6Address(payload[8:24]))
        dst = str(ipaddress.IPv6Address(payload[24:40]))
        l4 = payload[40:]
        proto, src_port, dst_port, info, dns_query, http_method, http_host, http_uri = _decode_l4(ip_proto, l4)
    else:
        return None
    return {
        "src": src,
        "dst": dst,
        "protocol": proto,
        "src_port": src_port,
        "dst_port": dst_port,
        "info": info[:300],
        "dns_query": dns_query,
        "http_method": http_method,
        "http_host": http_host,
        "http_uri": http_uri,
    }


def _decode_l4(ip_proto: int, l4: bytes) -> tuple[str, int | None, int | None, str, str, str, str, str]:
    src_port = dst_port = None
    info = dns_query = http_method = http_host = http_uri = ""
    if ip_proto == 6 and len(l4) >= 20:
        src_port, dst_port = struct.unpack("!HH", l4[0:4])
        offset = (l4[12] >> 4) * 4
        flags = l4[13]
        payload = l4[offset:]
        proto = "TCP"
        flag_names = "".join(ch for bit, ch in ((1, "F"), (2, "S"), (4, "R"), (8, "P"), (16, "A")) if flags & bit)
        info = f"{src_port} -> {dst_port} [{flag_names}]"
        if payload[:1] and (src_port == 53 or dst_port == 53):
            q = _decode_dns_name(payload, 12) if len(payload) > 12 else ""
            if q:
                dns_query = q
                proto = "DNS"
                info = f"DNS query {q}"
        elif payload[:1] and (src_port == 80 or dst_port == 80 or src_port == 8080 or dst_port == 8080):
            text = payload[:800].decode("latin-1", "replace")
            first = text.split("\r\n")[0]
            parts = first.split(" ")
            if len(parts) >= 2 and parts[0] in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                http_method, http_uri = parts[0], parts[1][:300]
                for line in text.split("\r\n")[1:]:
                    if line.lower().startswith("host:"):
                        http_host = line.split(":", 1)[1].strip()[:200]
                        break
                proto = "HTTP"
                info = f"{http_method} {http_host}{http_uri}"
    elif ip_proto == 17 and len(l4) >= 8:
        src_port, dst_port, udp_len = struct.unpack("!HHH", l4[0:6])
        payload = l4[8:udp_len] if udp_len >= 8 else l4[8:]
        proto = "UDP"
        info = f"{src_port} -> {dst_port}"
        if src_port == 53 or dst_port == 53:
            proto = "DNS"
            if len(payload) > 12 and (payload[2] & 0x78) == 0:
                q = _decode_dns_name(payload, 12)
                if q:
                    dns_query = q
                    info = f"DNS query {q}"
            else:
                info = f"DNS response ({len(payload)} bytes)"
    elif ip_proto == 1:
        proto = "ICMP"
        info = "ICMP"
    else:
        proto = f"IP-{ip_proto}"
    return proto, src_port, dst_port, info, dns_query, http_method, http_host, http_uri


def _decode_dns_name(payload: bytes, offset: int) -> str:
    labels = []
    pos = offset
    while pos < len(payload) and len(labels) < 20:
        length = payload[pos]
        if length == 0 or length > 63 or pos + 1 + length > len(payload):
            break
        labels.append(payload[pos + 1 : pos + 1 + length].decode("latin-1", "replace"))
        pos += 1 + length
    return ".".join(labels)[:253]


def _summarize(packets: list[dict[str, Any]], engine: str) -> dict[str, Any]:
    protocols = Counter(p.get("protocol") or "Unknown" for p in packets)
    src_ips = Counter(p["src"] for p in packets if p.get("src"))
    dst_ips = Counter(p["dst"] for p in packets if p.get("dst"))
    ports: Counter = Counter()
    convs: dict[tuple, dict[str, Any]] = {}
    dns_queries: Counter = Counter()
    http_requests = []
    for p in packets:
        for port in (p.get("src_port"), p.get("dst_port")):
            if port is not None:
                ports[int(port)] += 1
        if p.get("dns_query"):
            dns_queries[p["dns_query"]] += 1
        if p.get("http_method"):
            http_requests.append(
                {
                    "packet": p.get("number"),
                    "ts": p.get("ts"),
                    "method": p["http_method"],
                    "host": p.get("http_host", ""),
                    "uri": p.get("http_uri", ""),
                    "src": p.get("src", ""),
                }
            )
        if p.get("src") and p.get("dst") and p.get("src_port") and p.get("dst_port"):
            a = (p["src"], p["src_port"])
            b = (p["dst"], p["dst_port"])
            key = (min(a, b), max(a, b), p.get("protocol", ""))
            conv = convs.setdefault(
                key, {"a": f"{a[0]}:{a[1]}", "b": f"{b[0]}:{b[1]}", "protocol": p.get("protocol", ""), "packets": 0, "bytes": 0}
            )
            conv["packets"] += 1
            conv["bytes"] += p.get("length") or 0
    ts_list = [p["ts"] for p in packets if p.get("ts")]
    return {
        "engine": engine,
        "packet_count": len(packets),
        "truncated": len(packets) >= MAX_PACKETS,
        "first_ts": min(ts_list) if ts_list else None,
        "last_ts": max(ts_list) if ts_list else None,
        "protocol_distribution": dict(protocols.most_common()),
        "top_sources": dict(src_ips.most_common(20)),
        "top_destinations": dict(dst_ips.most_common(20)),
        "top_ports": {str(k): v for k, v in ports.most_common(25)},
        "dns_queries": dict(dns_queries.most_common(100)),
        "http_requests": http_requests[:300],
        "conversations": sorted(convs.values(), key=lambda c: c["bytes"], reverse=True)[:100],
        "packets": packets[:500],
    }


def analyze_pcap(path: str, limit: int = MAX_PACKETS) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError("Capture file not found.")
    size = p.stat().st_size
    if size > MAX_PCAP_BYTES:
        raise RuntimeError("Capture file exceeds the 100 MB analysis limit.")
    limit = max(1, min(int(limit), MAX_PACKETS))
    if find_tshark():
        try:
            return _analyze_with_tshark(str(p), limit)
        except Exception as exc:  # noqa: BLE001 - fall back to built-in reader
            data = p.read_bytes()[:4]
            if data == b"\x0a\x0d\x0d\x0a":
                raise RuntimeError(f"PCAPNG requires TShark, which failed: {exc}") from exc
    data = p.read_bytes()
    packets = _parse_classic_pcap(data, limit)
    return _summarize(packets, engine="builtin_classic_pcap")


def parse_imported_inventory(text: str, filename: str) -> dict[str, Any]:
    """Import an existing network inventory report (Nmap XML or text list)."""
    from ..evidence_importers import importers

    fmt = importers.detect_format(filename, text)
    if fmt == "nmap_xml":
        return importers.parse_nmap_xml(text)
    entries = []
    for line in text.splitlines()[:5000]:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        host = line.split()[0]
        if host:
            entries.append({"address": host, "ports": []})
    return {"hosts": entries, "host_count": len(entries), "source": "imported_inventory"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
