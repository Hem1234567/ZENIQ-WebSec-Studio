import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { useAppStore } from "../store/appStore";
import { Badge, Card, Section } from "../components/ui";

interface HealthInfo {
  status: string;
  app: string;
  version: string;
  auth_required: boolean;
  data_dir?: string;
  db_ok?: boolean;
  platform?: string;
  python?: string;
}

export default function About() {
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [appInfo, setAppInfo] = useState<{ version: string; electron: string; chrome: string; node: string; platform: string; arch: string; packaged: boolean } | null>(null);
  const backendVersion = useAppStore((s) => s.backendVersion);

  useEffect(() => {
    void api.get<HealthInfo>("/system/info").then(setHealth).catch(() => undefined);
    if (window.zeniq) void window.zeniq.getAppInfo().then(setAppInfo).catch(() => undefined);
  }, []);

  return (
    <Section title="About ZENIQ WebSec Studio" description="Application identity, version information and policy summary.">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <div className="flex items-start gap-4">
            <div className="rounded-lg border border-accent/40 bg-accent/10 p-3 text-accent"><ShieldCheck size={40} aria-hidden /></div>
            <div>
              <h2 className="text-xl font-semibold">ZENIQ WebSec Studio</h2>
              <p className="mt-1 text-sm text-muted">An integrated Windows defensive web security, CTF study and digital forensics workstation.</p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Badge tone="accent">Version {backendVersion || "1.0.0"}</Badge>
                <Badge tone="neutral">Windows 10 / 11 x64</Badge>
                <Badge tone="ok">Offline-first</Badge>
              </div>
            </div>
          </div>
          <div className="mt-5 grid grid-cols-2 gap-2 text-xs">
            <div><span className="text-muted">Backend: </span>{health?.status || "unknown"}</div>
            <div><span className="text-muted">Database: </span>{health?.db_ok === false ? "error" : "SQLite (local)"}</div>
            <div><span className="text-muted">Python: </span>{health?.python || "-"}</div>
            <div><span className="text-muted">Platform: </span>{health?.platform || appInfo?.platform || "-"}</div>
            <div><span className="text-muted">Electron: </span>{appInfo?.electron || "browser preview"}</div>
            <div><span className="text-muted">Chromium: </span>{appInfo?.chrome || "-"}</div>
            <div><span className="text-muted">Packaged: </span>{appInfo ? (appInfo.packaged ? "yes" : "no (development)") : "-"}</div>
            <div><span className="text-muted">Local access token: </span>{health?.auth_required === false ? "disabled (dev mode)" : "required"}</div>
            <div className="col-span-2 break-all"><span className="text-muted">Data folder: </span><span className="mono">{health?.data_dir || "-"}</span></div>
          </div>
        </Card>

        <Card title="Scope and responsible use">
          <ul className="list-disc space-y-2 pl-4 text-sm text-muted">
            <li>ZENIQ performs read-only defensive observations only inside an approved scope. The backend enforces the scope, not just the interface.</li>
            <li>No active vulnerability scanning, directory brute force, port probing, exploit execution or automated target expansion is built in.</li>
            <li>Existing reports from ZAP, Burp, Nmap, FFUF, Gobuster and Nikto are parsed as inert evidence and marked as imported / unverified.</li>
            <li>AI providers are optional and explanation-only. They cannot run tools, change scope or mark findings as confirmed.</li>
            <li>Scope ownership is asserted by the operator and is not independently verified.</li>
          </ul>
        </Card>

        <Card title="Credits and licenses">
          <p className="text-sm text-muted">ZENIQ WebSec Studio is built with open-source software:</p>
          <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-muted">
            <li>Electron, React, Vite, Tailwind CSS, Lucide icons, Zustand, React Router (MIT / ISC / Apache-2.0).</li>
            <li>FastAPI, Uvicorn, Starlette, Pydantic, SQLAlchemy, httpx, dnspython, Cryptography, Pillow, ReportLab, pytest, PyInstaller.</li>
            <li>Optional local tools (ExifTool, TShark/Wireshark, YARA, Playwright, Ollama) keep their own licenses and are not bundled.</li>
          </ul>
          <p className="mt-3 text-xs text-muted">Application license: MIT. ZENIQ artwork is original and contains no third-party branding.</p>
        </Card>

        <Card title="Version history">
          <ul className="space-y-2 text-sm">
            <li><span className="font-semibold">1.0.0</span> <span className="text-muted">– first complete release: Electron desktop app, FastAPI backend, 11-stage Auto Web Analyzer, forensics, CTF workspace, passive network analysis, AI assistant, reports and Windows packaging.</span></li>
          </ul>
          <p className="mt-3 text-xs text-muted">See CHANGELOG.md in the repository for details and known limitations.</p>
        </Card>
      </div>
    </Section>
  );
}
