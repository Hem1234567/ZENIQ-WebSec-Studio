# Tool Compatibility Matrix

ZENIQ never auto-downloads or auto-installs external tools. Install them yourself, then register the executable path in **Tool Manager** (health checks run on demand and at startup). Tools marked "import only" are run by the analyst outside ZENIQ; ZENIQ only parses their saved reports as inert, unverified evidence.

| Tool | Integration in ZENIQ | Execution by ZENIQ | Notes |
| --- | --- | --- | --- |
| OWASP ZAP | Import JSON report (Vulnerability Lab, Auto Analyzer) | Never | Alerts stored as `Imported/Unverified` with source and SHA-256. |
| Burp Suite Community | Import HAR or raw HTTP records (HTTP Inspector) | Never | Proxy interception and request replay are not automated. |
| Nmap | Import XML (Network Analysis inventory, Auto Analyzer) | Never | Passively parses the report; never launches scans. |
| FFUF | Import JSON/CSV (Content Inventory) | Never | Directory brute force is prohibited in ZENIQ. |
| Gobuster | Import text output (Content Inventory) | Never | Import/filter only. |
| Nikto | Import text report (Vulnerability Lab, Auto Analyzer) | Never | Alerts stored as `Imported/Unverified`. |
| SQLMap | Documentation only | Never | No automated execution or import. |
| WhatWeb | Documentation only | Never | No automated execution or import. |
| Wireshark / TShark | Optional PCAP/PCAPNG parser (Network Analysis) | Parser on local file only | Built-in classic PCAP parser is the fallback. TShark is never pointed at a live interface via ZENIQ. |
| YARA | Optional local rule matching (Forensics) | Local evidence file only | Requires `yara` on PATH and a local `.yar` rules file. |
| ExifTool | Optional metadata helper (image inspection) | Local evidence file only | Built-in Pillow metadata/exif fallback is used when absent. |
| Python-evtx | Optional EVTX log parsing (Forensics) | Local file only | Not bundled; EVTX logs report a clear limitation until installed. |
| Playwright (Python) | Optional offline headless rendering (Browser Inspector) | Local fixture only, offline | Not bundled in the frozen executable. |
| Ollama | Optional local LLM (AI Assistant) | User-invoked explanation calls | Default endpoint `http://127.0.0.1:11434`. |
| OpenAI-compatible API | Optional cloud/local endpoint (AI Assistant) | User-invoked explanation calls only | Always receives redacted content; never required. |

## Health checks

Tool Manager stores per-tool records: name, category, description, integration type, runtime, license, source URL, docs URL, configured path, installed state, version and last error. Health checks only run version commands on the configured executable — never against a target.
