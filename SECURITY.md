# Security and Responsible Use

## Intended use

ZENIQ WebSec Studio is a **defensive** workstation for authorised security testing, incident response, digital forensics, CTF study and training. You must have explicit authorisation before you point any lookup or retrieval feature at a system you do not own.

The Auto Web Analyzer records your authorization reference and confirmation as an **operator assertion**. ZENIQ does not independently verify target ownership.

## Built-in execution boundary

ZENIQ intentionally does **not** include and will not add:

- active vulnerability scanning or exploit execution
- directory/file brute force or fuzzing
- port scanning or host discovery
- authentication attacks, password cracking or hash cracking
- WAF bypass automation
- automatic target expansion (subdomain enumeration, crawling beyond the approved origin, redirects to new origins)

External tools are optional helpers that the analyst runs **outside** ZENIQ and imports reports from (ZAP, Burp, Nmap, FFUF, Gobuster, Nikto), or passive analysis engines invoked on local evidence only (TShark parser, YARA, exiftool fallback). SQLMap and WhatWeb are documentation-only.

## Local security model

- The backend binds to `127.0.0.1` and requires `X-ZENIQ-Token` on every API route except `/api/system/health`. The WebSocket requires the same token as a query parameter.
- In packaged mode Electron generates a random token per launch. `ZENIQ_DEV_NO_AUTH=1` is only for local browser development and is never set by Electron.
- CORS allows only localhost/127.0.0.1 origins and `file://`/`null`.
- Electron: `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, strict CSP in `index.html`, external navigation blocked and opened in the system browser.
- Evidence and reports stay in the local data folder (`%LOCALAPPDATA%\ZENIQ-WebSec-Studio` or portable `ZENIQ-Data`).
- AI provider API keys are encrypted at rest with a local Fernet key (`ai_key.bin`, generated on first use) and never stored in the database or logs.
- AI output is explanation-only. Provider prompts wrap pasted evidence as untrusted data. Cloud providers always receive redacted content.

## Reporting a vulnerability

This is a local desktop application. If you find a security defect in ZENIQ itself, open a private security advisory in the GitHub repository or contact the maintainer directly. Do not include third-party data in reports.

## Data handling notes

- Redaction removes common secret patterns (Authorization/Cookie headers, password/token fields, keys) before storage, display and AI calls. Redaction is best-effort and cannot guarantee every secret in arbitrary evidence is detected — handle sensitive evidence accordingly.
- Imported scanner reports are stored as evidence with SHA-256 and shown as **Imported/Unverified** until an analyst reviews them.
