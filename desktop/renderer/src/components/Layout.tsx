import { useEffect, useMemo, useRef, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  Bot,
  Braces,
  Briefcase,
  Bug,
  FileSearch,
  FileText,
  FolderKanban,
  Globe,
  HardDriveDownload,
  LayoutDashboard,
  ListTree,
  Moon,
  Network,
  Radio,
  Search,
  Settings as SettingsIcon,
  ShieldCheck,
  Sun,
  Wrench,
  Bell,
} from "lucide-react";
import clsx from "clsx";
import { api, errorMessage } from "../lib/api";
import { timeAgo } from "../lib/format";
import { useAppStore } from "../store/appStore";
import { Badge, ToastHost } from "./ui";

const NAV_ITEMS = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/analyzer", label: "AUTO WEB ANALYZER", icon: ShieldCheck, highlight: true },
  { to: "/recon", label: "Reconnaissance", icon: Globe },
  { to: "/content", label: "Content Inventory", icon: ListTree },
  { to: "/http", label: "HTTP Inspector", icon: Braces },
  { to: "/vuln-lab", label: "Vulnerability Lab", icon: Bug },
  { to: "/browser", label: "Browser Inspector", icon: Radio },
  { to: "/payloads", label: "Payload Laboratory", icon: FileSearch },
  { to: "/ctf", label: "CTF Assistant", icon: Briefcase },
  { to: "/forensics", label: "Digital Forensics", icon: HardDriveDownload },
  { to: "/network", label: "Network Analysis", icon: Network },
  { to: "/ai", label: "AI Assistant", icon: Bot },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/tools", label: "Tool Manager", icon: Wrench },
  { to: "/projects", label: "Project Manager", icon: FolderKanban },
  { to: "/settings", label: "Settings", icon: SettingsIcon },
];

interface SearchResults {
  projects: { id: number; name: string }[];
  findings: { id: number; title: string; severity: string; job_id: string | null }[];
  evidence: { id: number; filename: string }[];
  challenges: { id: number; name: string }[];
  cases: { id: number; name: string; case_number: string }[];
}

function TopBar() {
  const navigate = useNavigate();
  const projects = useAppStore((s) => s.projects);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const setCurrentProject = useAppStore((s) => s.setCurrentProject);
  const activeJobs = useAppStore((s) => s.activeJobs);
  const toast = useAppStore((s) => s.toast);
  const setTheme = useAppStore((s) => s.setTheme);
  const [theme, setThemeState] = useState<"dark" | "light">(() => (localStorage.getItem("zeniq.theme") === "light" ? "light" : "dark"));
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SearchResults | null>(null);
  const [showActivity, setShowActivity] = useState(false);
  const [activity, setActivity] = useState<{ id: number; action: string; target: string; ts: string }[]>([]);
  const boxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) {
        setResults(null);
        setShowActivity(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  useEffect(() => {
    if (query.trim().length < 2) {
      setResults(null);
      return;
    }
    const handle = window.setTimeout(async () => {
      try {
        const res = await api.get<SearchResults>(`/search?q=${encodeURIComponent(query.trim())}`);
        setResults(res);
      } catch {
        setResults(null);
      }
    }, 250);
    return () => window.clearTimeout(handle);
  }, [query]);

  const totalResults = useMemo(() => {
    if (!results) return 0;
    return results.projects.length + results.findings.length + results.evidence.length + results.challenges.length + results.cases.length;
  }, [results]);

  const currentProject = projects.find((p) => p.id === currentProjectId);

  const openActivity = async () => {
    setShowActivity((v) => !v);
    try {
      setActivity(await api.get<{ id: number; action: string; target: string; ts: string }[]>("/audit?limit=10"));
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  return (
    <header className="relative z-30 flex h-13 shrink-0 items-center gap-3 border-b border-border bg-bg1 px-4 py-2">
      <div className="flex items-center gap-2">
        <img src="./logo.svg" alt="" className="h-7 w-7" onError={(e) => ((e.target as HTMLImageElement).style.display = "none")} />
        <div className="leading-tight">
          <div className="text-sm font-semibold tracking-wide">ZENIQ</div>
          <div className="text-[10px] uppercase tracking-widest text-muted">WebSec Studio</div>
        </div>
      </div>
      <div className="ml-2 hidden items-center gap-2 lg:flex">
        <span className="text-xs text-muted">Workspace</span>
        <Badge tone="accent">{currentProject ? currentProject.name : "No project selected"}</Badge>
      </div>

      <div className="relative ml-auto w-64 max-w-[28vw] min-w-[160px]" ref={boxRef}>
        <Search size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" aria-hidden />
        <input
          className="input pl-8"
          placeholder="Search projects, findings, evidence…"
          aria-label="Global search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        {results && (
          <div className="absolute right-0 top-full z-40 mt-1 max-h-96 w-[420px] overflow-auto rounded-md border border-border bg-panel p-2 shadow-xl">
            {totalResults === 0 && <div className="p-2 text-sm text-muted">No matches.</div>}
            {results.projects.map((p) => (
              <button key={`p${p.id}`} type="button" className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-panel2" onClick={() => { setCurrentProject(p.id); setResults(null); setQuery(""); navigate("/projects"); }}>
                <span className="mr-2 text-[10px] uppercase text-muted">Project</span>
                {p.name}
              </button>
            ))}
            {results.findings.map((f) => (
              <button key={`f${f.id}`} type="button" className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-panel2" onClick={() => { setResults(null); setQuery(""); navigate(f.job_id ? `/vuln-lab?job=${f.job_id}` : "/vuln-lab"); }}>
                <span className="mr-2 text-[10px] uppercase text-muted">Finding · {f.severity}</span>
                {f.title}
              </button>
            ))}
            {results.evidence.map((e) => (
              <button key={`e${e.id}`} type="button" className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-panel2" onClick={() => { setResults(null); setQuery(""); navigate("/forensics"); }}>
                <span className="mr-2 text-[10px] uppercase text-muted">Evidence</span>
                {e.filename}
              </button>
            ))}
            {results.challenges.map((c) => (
              <button key={`c${c.id}`} type="button" className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-panel2" onClick={() => { setResults(null); setQuery(""); navigate("/ctf"); }}>
                <span className="mr-2 text-[10px] uppercase text-muted">Challenge</span>
                {c.name}
              </button>
            ))}
            {results.cases.map((c) => (
              <button key={`case${c.id}`} type="button" className="block w-full rounded px-2 py-1.5 text-left text-sm hover:bg-panel2" onClick={() => { setResults(null); setQuery(""); navigate("/forensics"); }}>
                <span className="mr-2 text-[10px] uppercase text-muted">Case</span>
                {c.case_number} · {c.name}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="flex items-center gap-1.5">
        <NavLink to="/analyzer" className="btn btn-sm" title="Active assessment jobs">
          <Activity size={13} aria-hidden />
          <span>{activeJobs.length} active</span>
        </NavLink>
        <div className="relative">
          <button type="button" className="btn btn-sm" onClick={openActivity} aria-label="Recent activity" title="Recent activity">
            <Bell size={13} aria-hidden />
          </button>
          {showActivity && (
            <div className="absolute right-0 top-full z-40 mt-1 w-80 rounded-md border border-border bg-panel p-2 shadow-xl">
              <div className="px-1 pb-1 text-xs font-semibold uppercase tracking-wide text-muted">Recent activity</div>
              {activity.length === 0 && <div className="p-2 text-sm text-muted">No activity yet.</div>}
              {activity.map((a) => (
                <div key={a.id} className="rounded px-2 py-1 text-xs">
                  <span className="text-ink">{a.action}</span> <span className="text-muted">{a.target}</span>
                  <div className="text-[10px] text-muted">{timeAgo(a.ts)}</div>
                </div>
              ))}
            </div>
          )}
        </div>
        <button
          type="button"
          className="btn btn-sm"
          aria-label="Toggle theme"
          title="Toggle light / dark theme"
          onClick={() => {
            const next = theme === "dark" ? "light" : "dark";
            setTheme(next);
            setThemeState(next);
          }}
        >
          {theme === "dark" ? <Moon size={13} aria-hidden /> : <Sun size={13} aria-hidden />}
        </button>
        <NavLink to="/settings" className="btn btn-sm" aria-label="Open settings" title="Settings">
          <SettingsIcon size={13} aria-hidden />
        </NavLink>
      </div>
    </header>
  );
}

function Sidebar() {
  return (
    <nav className="flex w-56 shrink-0 flex-col border-r border-border bg-bg1" aria-label="Main navigation">
      <div className="flex-1 overflow-y-auto py-2">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            className={({ isActive }) =>
              clsx(
                "mx-2 mb-0.5 flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] transition-colors",
                isActive ? "bg-accent/15 font-medium text-accent" : "text-muted hover:bg-panel2 hover:text-ink",
                item.highlight && "font-semibold"
              )
            }
          >
            <item.icon size={15} aria-hidden className="shrink-0" />
            <span className="truncate">{item.label}</span>
          </NavLink>
        ))}
      </div>
      <div className="border-t border-border px-3 py-2 text-[10px] leading-relaxed text-muted">
        Read-only defensive checks only.
        <br />
        No active scanning or exploitation.
      </div>
    </nav>
  );
}

function StatusBar() {
  const status = useAppStore((s) => s.systemStatus);
  const connected = useAppStore((s) => s.backendConnected);
  const wsConnected = useAppStore((s) => s.wsConnected);
  const activeJobs = useAppStore((s) => s.activeJobs);
  const refreshStatus = useAppStore((s) => s.refreshStatus);
  const refreshActiveJobs = useAppStore((s) => s.refreshActiveJobs);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshStatus();
      void refreshActiveJobs();
    }, 15000);
    void refreshActiveJobs();
    return () => window.clearInterval(timer);
  }, [refreshStatus, refreshActiveJobs]);

  const mem = status?.memory;
  return (
    <footer className="flex h-7 shrink-0 items-center gap-4 border-t border-border bg-bg1 px-3 text-[11px] text-muted" role="status" aria-label="System status">
      <span className="flex items-center gap-1">
        <span className={clsx("inline-block h-2 w-2 rounded-full", connected ? "bg-ok" : "bg-danger")} />
        Backend {connected ? "connected" : "disconnected"}
        {wsConnected && connected ? " · live" : ""}
      </span>
      <span>Database: {status?.db === "connected" ? "ok" : "unknown"}</span>
      <span>
        Tools: {status ? `${status.tools_installed}/${status.tools_total} ready` : "-"}
      </span>
      <span>Active jobs: {activeJobs.length}</span>
      <span>CPU: {mem?.cpu_percent !== null && mem?.cpu_percent !== undefined ? `${mem.cpu_percent.toFixed(0)}%` : "n/a"}</span>
      <span>Memory: {mem?.used_percent !== null && mem?.used_percent !== undefined ? `${mem.used_percent.toFixed(0)}%` : "n/a"}</span>
      <span className="ml-auto">v{status?.version || "1.0.0"}</span>
    </footer>
  );
}

export function Layout() {
  return (
    <div className="flex h-full flex-col">
      <TopBar />
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <main className="min-w-0 flex-1 overflow-auto bg-bg0 p-5">
          <Outlet />
        </main>
      </div>
      <StatusBar />
      <ToastHost />
    </div>
  );
}
