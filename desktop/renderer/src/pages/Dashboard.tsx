import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, AlertTriangle, Bug, FolderKanban, Play, RefreshCw, ShieldCheck, Wrench } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatDate, statusTone, timeAgo } from "../lib/format";
import { useAppStore } from "../store/appStore";
import { Badge, Button, Card, EmptyState, ErrorBox, ProgressBar, Section, Spinner, StatCard, TableWrap } from "../components/ui";

interface DashboardData {
  stats: {
    total_jobs: number;
    completed_jobs: number;
    completed_with_warnings: number;
    failed_jobs: number;
    cancelled_jobs: number;
    running_jobs: number;
    interrupted_jobs: number;
    total_findings: number;
    severity: Record<string, number>;
    finding_states: Record<string, number>;
    tools_installed: number;
    tools_total: number;
    evidence_count: number;
    project_count: number;
    completion_rate: number | null;
    coverage: Record<string, number>;
    last_job_coverage: { job_id: string; target: string; status: string; counts: Record<string, number>; total: number } | null;
  };
  activity: { date: string; total: number; completed: number; failed: number }[];
  active_jobs: { id: string; target: string; status: string; progress: number; profile: string }[];
  recent_projects: { id: number; name: string; category: string; updated_at: string | null }[];
  recent_targets: { id: number | null; url: string; created_at: string | null }[];
  recent_challenges: { id: number; name: string; category: string; status: string }[];
  recent_cases: { id: number; name: string; case_number: string; status: string }[];
  recent_reports: { id: number; title: string; fmt: string; kind: string; created_at: string | null }[];
  recent_activity: { id: number; ts: string | null; action: string; target: string }[];
  tool_health: { name: string; category: string; integration: string; installed: boolean; version: string; last_error: string }[];
}

const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];

export default function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const toast = useAppStore((s) => s.toast);
  const refreshActiveJobs = useAppStore((s) => s.refreshActiveJobs);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setData(await api.get<DashboardData>("/dashboard"));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(timer);
  }, [load]);

  const cancelJob = async (id: string) => {
    try {
      await api.post(`/jobs/${id}/cancel`);
      toast("ok", "Cancellation requested.");
      void refreshActiveJobs();
      void load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  if (loading && !data) return <Spinner label="Loading dashboard…" />;
  if (error && !data) return <ErrorBox message={error} onRetry={() => void load()} />;
  if (!data) return null;
  const s = data.stats;
  const maxActivity = Math.max(1, ...data.activity.map((a) => a.total));
  const sevTotal = Math.max(1, SEVERITIES.reduce((acc, k) => acc + (s.severity[k] || 0), 0));

  return (
    <Section
      title="Dashboard"
      description="Live statistics from the local database. No demonstration data is used."
      actions={
        <>
          <Button size="sm" onClick={() => void load()} loading={loading}>
            <RefreshCw size={13} aria-hidden /> Refresh
          </Button>
          <Link to="/analyzer" className="btn btn-primary btn-sm">
            <ShieldCheck size={13} aria-hidden /> Open Auto Web Analyzer
          </Link>
        </>
      }
    >
      {error && <div className="mb-3"><ErrorBox message={error} onRetry={() => void load()} /></div>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Assessment jobs" value={s.total_jobs} hint={`${s.completed_jobs} completed · ${s.completed_with_warnings} with warnings`} icon={<Activity size={16} />} />
        <StatCard label="Running now" value={s.running_jobs} hint={`${s.cancelled_jobs} cancelled · ${s.failed_jobs} failed`} icon={<Play size={16} />} tone={s.running_jobs > 0 ? "ok" : "neutral"} />
        <StatCard label="Total findings" value={s.total_findings} hint={`${Object.keys(s.finding_states).length} validation states in use`} icon={<Bug size={16} />} tone={s.total_findings > 0 ? "warn" : "neutral"} />
        <StatCard label="Critical / High" value={`${s.severity.Critical || 0} / ${s.severity.High || 0}`} hint={`Medium ${s.severity.Medium || 0} · Low ${s.severity.Low || 0}`} icon={<AlertTriangle size={16} />} tone={(s.severity.Critical || 0) + (s.severity.High || 0) > 0 ? "danger" : "neutral"} />
        <StatCard label="Tools ready" value={`${s.tools_installed}/${s.tools_total}`} hint={`${s.project_count} project(s) · ${s.evidence_count} evidence item(s)`} icon={<Wrench size={16} />} />
        <StatCard label="Completion rate" value={s.completion_rate === null ? "n/a" : `${s.completion_rate}%`} hint="Completed / finished or failed jobs" icon={<FolderKanban size={16} />} tone="accent" />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Assessment activity (last 14 days)" className="xl:col-span-2">
          <div className="flex h-44 items-end gap-1.5" aria-label="Assessment activity chart">
            {data.activity.map((a) => (
              <div key={a.date} className="flex flex-1 flex-col items-center gap-1" title={`${a.date}: ${a.total} started, ${a.completed} completed, ${a.failed} failed`}>
                <div className="flex h-36 w-full flex-col justify-end gap-0.5">
                  {a.failed > 0 && <div className="w-full rounded-t bg-danger/70" style={{ height: `${(a.failed / maxActivity) * 100}%` }} />}
                  <div className="w-full rounded-t bg-accent/70" style={{ height: `${((a.completed) / maxActivity) * 100}%` }} />
                  <div className="w-full rounded-t bg-muted/40" style={{ height: `${(Math.max(0, a.total - a.completed - a.failed) / maxActivity) * 100}%` }} />
                </div>
                <span className="text-[9px] text-muted">{a.date.slice(5)}</span>
              </div>
            ))}
          </div>
          <div className="mt-2 flex gap-4 text-[11px] text-muted">
            <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-accent/70" />Completed</span>
            <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-danger/70" />Failed / interrupted</span>
            <span><span className="mr-1 inline-block h-2 w-2 rounded-sm bg-muted/40" />Other states</span>
          </div>
        </Card>

        <Card title="Vulnerability distribution">
          {sevTotal <= 1 && s.total_findings === 0 ? (
            <EmptyState title="No findings yet" hint="Run an Auto Web Analyzer assessment or import an existing report." />
          ) : (
            <div className="space-y-2.5">
              {SEVERITIES.map((sev) => {
                const count = s.severity[sev] || 0;
                return (
                  <div key={sev}>
                    <div className="mb-1 flex justify-between text-xs">
                      <span>{sev}</span>
                      <span className="text-muted">{count}</span>
                    </div>
                    <div className="h-2 overflow-hidden rounded-full bg-bg0">
                      <div className={`h-full rounded-full ${sev === "Critical" || sev === "High" ? "bg-danger" : sev === "Medium" ? "bg-warn" : sev === "Low" ? "bg-info" : "bg-muted"}`} style={{ width: `${(count / sevTotal) * 100}%` }} />
                    </div>
                  </div>
                );
              })}
              <div className="flex flex-wrap gap-1 pt-2">
                {Object.entries(s.finding_states).map(([k, v]) => (
                  <Badge key={k} tone="neutral">{k}: {v}</Badge>
                ))}
              </div>
            </div>
          )}
        </Card>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Active jobs">
          {data.active_jobs.length === 0 ? (
            <EmptyState title="No active jobs" hint="Start an assessment from the Auto Web Analyzer." icon={<Play size={22} aria-hidden />} />
          ) : (
            <div className="space-y-3">
              {data.active_jobs.map((j) => (
                <div key={j.id} className="rounded-md border border-border bg-bg0 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate text-sm font-medium">{j.target}</div>
                      <div className="text-[11px] text-muted">{j.profile || "job"} · {j.id}</div>
                    </div>
                    <Button size="sm" variant="danger" onClick={() => void cancelJob(j.id)}>Stop</Button>
                  </div>
                  <div className="mt-2"><ProgressBar value={j.progress} indeterminate={j.progress === 0} /></div>
                  <div className="mt-1 flex justify-between text-[11px] text-muted"><Badge tone={statusTone(j.status)}>{j.status}</Badge><span>{j.progress.toFixed(0)}%</span></div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title="Coverage summary">
          {s.last_job_coverage ? (
            <div>
              <div className="mb-1 text-xs text-muted">Latest assessment: <span className="text-ink">{s.last_job_coverage.target}</span></div>
              <div className="mb-3 text-[11px] text-muted">Job {s.last_job_coverage.job_id} · status <Badge tone={statusTone(s.last_job_coverage.status)}>{s.last_job_coverage.status}</Badge></div>
              <div className="space-y-2">
                {Object.entries(s.last_job_coverage.counts).map(([k, v]) => (
                  <div key={k} className="flex items-center justify-between text-sm">
                    <span className="capitalize">{k.replace("_", " ")}</span>
                    <span className="text-muted">{v}</span>
                  </div>
                ))}
              </div>
              <div className="mt-3 text-[11px] text-muted">Checks that were skipped, unsupported or not applicable are always shown in the job report.</div>
              <Link to="/analyzer" className="btn btn-sm mt-3">Open analyzer</Link>
            </div>
          ) : (
            <EmptyState title="No assessment coverage yet" hint="The first Auto Web Analyzer job will populate this panel." />
          )}
        </Card>

        <Card title="Quick launch">
          <div className="grid grid-cols-2 gap-2">
            {[
              { to: "/analyzer", label: "Auto Web Analyzer" },
              { to: "/recon", label: "Reconnaissance" },
              { to: "/vuln-lab", label: "Vulnerability Lab" },
              { to: "/forensics", label: "Digital Forensics" },
              { to: "/ctf", label: "CTF Assistant" },
              { to: "/http", label: "HTTP Inspector" },
              { to: "/network", label: "Network Analysis" },
              { to: "/reports", label: "Reports" },
            ].map((q) => (
              <Link key={q.to} to={q.to} className="btn justify-start">{q.label}</Link>
            ))}
          </div>
          <h4 className="mb-1 mt-4 text-xs font-semibold uppercase tracking-wide text-muted">Recent reports</h4>
          {data.recent_reports.length === 0 ? (
            <div className="text-xs text-muted">No reports generated yet.</div>
          ) : (
            <ul className="space-y-1 text-xs">
              {data.recent_reports.map((r) => (
                <li key={r.id} className="flex justify-between gap-2">
                  <Link to="/reports" className="truncate text-accent hover:underline">{r.title}</Link>
                  <span className="shrink-0 text-muted">{r.fmt} · {timeAgo(r.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card title="Recent projects and targets">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Projects</h4>
              {data.recent_projects.length === 0 ? <div className="text-xs text-muted">None yet.</div> : (
                <ul className="space-y-1 text-sm">
                  {data.recent_projects.map((p) => (
                    <li key={p.id} className="flex justify-between gap-2"><span className="truncate">{p.name}</span><span className="shrink-0 text-[11px] text-muted">{p.category}</span></li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Targets</h4>
              {data.recent_targets.length === 0 ? <div className="text-xs text-muted">None yet.</div> : (
                <ul className="space-y-1 text-xs">
                  {data.recent_targets.map((t, i) => (
                    <li key={`${t.id}-${i}`} className="truncate font-mono">{t.url}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
          <div className="mt-4 grid grid-cols-2 gap-4">
            <div>
              <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">CTF challenges</h4>
              {data.recent_challenges.length === 0 ? <div className="text-xs text-muted">None yet.</div> : (
                <ul className="space-y-1 text-sm">
                  {data.recent_challenges.map((c) => (
                    <li key={c.id} className="flex justify-between gap-2"><span className="truncate">{c.name}</span><Badge tone={statusTone(c.status)}>{c.status}</Badge></li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Forensic cases</h4>
              {data.recent_cases.length === 0 ? <div className="text-xs text-muted">None yet.</div> : (
                <ul className="space-y-1 text-sm">
                  {data.recent_cases.map((c) => (
                    <li key={c.id} className="flex justify-between gap-2"><span className="truncate">{c.name}</span><span className="shrink-0 text-[11px] text-muted">{c.case_number}</span></li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </Card>

        <Card title="Recent activity timeline">
          {data.recent_activity.length === 0 ? (
            <EmptyState title="No activity recorded yet" />
          ) : (
            <ul className="space-y-1.5 text-xs">
              {data.recent_activity.map((a) => (
                <li key={a.id} className="flex items-start justify-between gap-3 border-b border-border/50 pb-1.5 last:border-0">
                  <div>
                    <span className="font-medium text-ink">{a.action}</span> <span className="text-muted">{a.target}</span>
                  </div>
                  <span className="shrink-0 text-muted" title={formatDate(a.ts)}>{timeAgo(a.ts)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Tool health" className="mt-4" bodyClass="p-0">
        <TableWrap className="border-0">
          <table className="table-base">
            <thead>
              <tr><th>Tool</th><th>Category</th><th>Integration</th><th>Status</th><th>Version</th><th>Note</th></tr>
            </thead>
            <tbody>
              {data.tool_health.map((t) => (
                <tr key={t.name}>
                  <td className="font-medium">{t.name}</td>
                  <td className="text-muted">{t.category}</td>
                  <td><Badge tone={t.integration === "import_only" ? "neutral" : "info"}>{t.integration}</Badge></td>
                  <td><Badge tone={t.installed ? "ok" : "warn"}>{t.installed ? "ready" : "missing (optional)"}</Badge></td>
                  <td className="mono">{t.version || "-"}</td>
                  <td className="text-xs text-muted">{t.last_error || "OK"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      </Card>
    </Section>
  );
}
