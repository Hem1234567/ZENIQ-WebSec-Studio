# User Manual

## Getting started

1. Start ZENIQ WebSec Studio. The backend starts automatically and the dashboard opens.
2. Choose or create a project in the top bar (Project Manager). Findings, evidence, jobs and reports attach to the active project.
3. Run the Auto Web Analyzer for a full defensive assessment, or use individual modules.

## Auto Web Analyzer (11 stages)

1. Select the project, enter an **authorised target URL** (`http://` or `https://`) and an **authorization reference**.
2. Tick the operator confirmation. For isolated tests, tick **fixture mode** (loopback targets only).
3. Choose a profile: `quick`, `standard`, `comprehensive`, or `custom` (choose stages 3, 4, 5, 6, 7, 8, 10).
4. Optionally select imported evidence, a local source folder (read-only static review), and an AI provider for stage 10.
5. Click **Preview plan** to see the exact stages, checks, approved scope and limits. Nothing is sent yet.
6. Click **Start Analysis**. Watch the stage table and live sanitized console; use **Stop Analysis** for cooperative cancellation.
7. Review tabs: **Stages & console**, **Findings**, **Evidence**, **Coverage** (including skipped checks with reasons), and **Report & export** (HTML, PDF, JSON, CSV, Markdown).

Finding states: `Observed`, `Imported/Unverified`, `Hypothesis`, `Corroborated`, `Analyst Verified`, `Rejected`, `Remediated`. Imported scanner alerts start as `Imported/Unverified` and you change them in the Vulnerability Lab after review.

## Reconnaissance

Enter an approved URL and authorization reference. Enable **Retrieve page** and/or **DNS records**, optionally save the sanitized observation as evidence. Results show HTTP status, headers, redirect chain (each hop scope-checked), technology indicators, TLS certificate details and ordinary DNS records.

## Content Inventory (import only)

Upload a FFUF JSON/CSV, Gobuster text, sitemap XML or endpoint list, then click **Import selected report**. Filter by status class/query and sort by path, status or length; export filtered rows as JSON.

## HTTP Inspector

Upload a HAR export or raw HTTP text file, parse it, and open records from the history list. Headers, cookies, bodies and URLs are stored redacted. Add analyst notes. The **Local fixture request** panel sends requests only to loopback mock servers and strips sensitive headers.

## Vulnerability Lab

- Import ZAP JSON or Nikto text as evidence and parse alerts.
- Filter by severity/state/project; click a row to review and update validation state, severity, remediation and analyst notes.
- Open **OWASP / CWE mapping** for the defensive classification reference.

## Browser Inspector

Pick a bundled local fixture or paste HTML, then inspect. Static analysis lists title, forms and inputs, links, scripts, iframes, meta tags and comments. Optional Playwright rendering runs offline in a headless browser and never submits forms or reads storage values.

## Payload Laboratory

Single transforms (Base64, URL, HTML, hex, hashing, etc. — list is loaded from the backend), batch transforms (one item per line, max 500) and hash type identifier. All offline; nothing is sent to a target.

## CTF Assistant

Create a challenge, attach files, and use **Search flag candidates** to scan attached files with the challenge regex or default CTF patterns. Candidates are unverified; click **Confirm** only after validating on the challenge platform. Keep notes, hypotheses and a timeline. Use Forensics / Network tools for deeper file analysis.

## Digital Forensics

Select evidence in the left panel, then run tools in the **Analysis toolbox**: hashes (integrity check against recorded SHA-256), image metadata, log analysis, strings, hex view, YARA (local rules file, needs `yara`), and compare two files. Create cases to attach evidence, add notes and chain-of-custody events, update status and export case JSON.

## Network Analysis

- **PCAP analysis**: upload/select a capture and analyze. Shows protocol distribution, top sources/destinations/ports, DNS queries, plaintext HTTP requests, conversations and packet list. Classic PCAP is parsed by the built-in engine; PCAPNG needs TShark.
- **Imported host inventory**: parse Nmap XML or a host list from an already-authorised scan.
- **DNS lookup**: ordinary record lookup for one hostname.

## AI Assistant

Add a provider (local Ollama or optional OpenAI-compatible endpoint with API key stored encrypted). Use **Chat** for defensive questions or **Explain evidence** to interpret a finding, headers, logs or encoded text. Redaction is always on for cloud providers. AI output is explanation-only: it cannot run tools, change scope or mark findings verified.

## Reports

Choose report kind (assessment, recon, vulnerability, project, ctf, forensics, network), format and scope (project, analyzer job, case, challenge), then generate. Stored reports can be previewed, downloaded or deleted.

## Settings and data management

Set theme, accent colour, font size, density, defaults, AI privacy options and security defaults. Use **Back up database** to write a backup into the exports folder and **Restore database** with a backup path (a safety backup is created first; evidence files are untouched). Tool Manager registers external tool paths and runs health checks. Project Manager exports/imports projects as JSON.
