import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Download, FolderOpen, Play, ShieldCheck, Square, Upload } from "lucide-react";
import { api, downloadWithAuth, errorMessage } from "../lib/api";
import { choosePath, pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { onJobEvent, useAppStore } from "../store/appStore";
import type { AIProvider, AnalyzerJobDetail, AnalyzerPlan, Coverage, EvidenceItem, Finding, Job, JobEvent } from "../types";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Modal, ProgressBar, Section, Select, Spinner, TableWrap, Tabs } from "../components/ui";
import { formatBytes, formatDate, safePercent, severityTone, stateTone, statusTone } from "../lib/format";

interface ProfileInfo {
  key: string;
  name: string;
  description: string;
  stages: number[];
  stages_detail: { no: number; key: string; name: string; included: boolean }[];
}

const CUSTOM_STAGE_OPTIONS = [
  { no: 3, name: "Read-only target observations" },
  { no: 4, name: "Network evidence import" },
  { no: 5, name: "Content inventory import" },
  { no: 6, name: "Application inspection" },
  { no: 7, name: "Passive security review" },
  { no: 8, name: "Defensive verification (local source)" },
  { no: 10, name: "AI explanation (needs provider)" },
];

export default function AutoAnalyzer() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const projects = useAppStore((s) => s.projects);
  const refreshActiveJobs = useAppStore((s) => s.refreshActiveJobs);

  const [profiles, setProfiles] = useState<ProfileInfo[]>([]);
  const [evidenceList, setEvidenceList] = useState<EvidenceItem[]>([]);
  const [providers, setProviders] = useState<AIProvider[]>([]);
  const [history, setHistory] = useState<Job[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState<number[]>([]);
  const [customStages, setCustomStages] = useState<number[]>([3, 6, 7, 9]);
  const [form, setForm] = useState({
    target_url: "",
    authorization_ref: "",
    operator_confirmed: false,
    profile: "standard",
    fixture_mode: false,
    retrieve: true,
    dns: true,
    local_source_dir: "",
    ai_provider_id: "",
    ai_consent_cloud: false,
    exclusions: "",
  });
  const [limits, setLimits] = useState({ max_requests: 5, timeout_s: 10, max_response_bytes: 524288, max_redirects: 3 });
  const [plan, setPlan] = useState<AnalyzerPlan | null>(null);
  const [planError, setPlanError] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const [detail, setDetail] = useState<AnalyzerJobDetail | null>(null);
  const [liveEvents, setLiveEvents] = useState<(JobEvent & { job_id?: string })[]>([]);
  const [starting, setStarting] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [tab, setTab] = useState("stages");
  const [exporting, setExporting] = useState("");
  const [findingDetail, setFindingDetail] = useState<Finding | null>(null);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);
  const consoleRef = useRef<HTMLDivElement>(null);

  const loadReference = useCallback(async () => {
    try {
      const [p, ev, prov, hist] = await Promise.all([
        api.get<ProfileInfo[]>("/analyzer/profiles"),
        api.get<EvidenceItem[]>(currentProjectId ? `/evidence?project_id=${currentProjectId}` : "/evidence"),
        api.get<AIProvider[]>("/ai/providers"),
        api.get<Job[]>(`/jobs?module=auto_analyzer${currentProjectId ? `&project_id=${currentProjectId}` : ""}`),
      ]);
      setProfiles(p);
      setEvidenceList(ev);
      setProviders(prov.filter((x) => x.enabled));
      setHistory(hist);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  }, [currentProjectId, toast]);

  useEffect(() => {
    void loadReference();
    setSelectedEvidence([]);
  }, [loadReference]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const d = await api.get<AnalyzerJobDetail>(`/analyzer/jobs/${id}`);
      setDetail(d);
      setLiveEvents((prev) => {
        const map = new Map<number, JobEvent>();
        d.events.forEach((e) => map.set(e.seq, e));
        prev.filter((e) => e.seq > (d.events.length ? d.events[d.events.length - 1].seq - 50 : 0)).forEach((e) => map.set(e.seq, e));
        return [...map.values()].sort((a, b) => a.seq - b.seq);
      });
      return d;
    } catch (err) {
      toast("err", errorMessage(err));
      return null;
    }
  }, [toast]);

  // Live WebSocket events for the active job
  useEffect(() => {
    return onJobEvent((ev) => {
      if (ev.job_id !== jobId) return;
      setLiveEvents((prev) => (prev.some((e) => e.seq === ev.seq) ? prev : [...prev, ev]));
      setDetail((prev) => (prev && prev.id === ev.job_id ? { ...prev, status: ev.status && ev.event_type === "status" ? ev.status : prev.status, progress: ev.progress ?? prev.progress } : prev));
    });
  }, [jobId]);

  // Poll while the job is active (also replays events after reconnects)
  useEffect(() => {
    if (!jobId) return;
    let cancelled = false;
    let timer: number | undefined;
    const tick = async () => {
      const d = await loadDetail(jobId);
      if (cancelled) return;
      if (d && ["queued", "running", "paused"].includes(d.status)) {
        timer = window.setTimeout(tick, 1500);
      } else {
        void refreshActiveJobs();
        void loadReference();
      }
    };
    void tick();
    return () => {
      cancelled = true;
      if (timer) window.clearTimeout(timer);
    };
  }, [jobId, loadDetail, refreshActiveJobs, loadReference]);

  useEffect(() => {
    if (consoleRef.current) consoleRef.current.scrollTop = consoleRef.current.scrollHeight;
  }, [liveEvents]);

  const activeProfile = profiles.find((p) => p.key === form.profile);
  const status = detail?.status || "idle";
  const isActive = ["queued", "running", "paused"].includes(status);

  const buildPayload = () => {
    const payload: Record<string, unknown> = {
      project_id: currentProjectId,
      target_url: form.target_url.trim(),
      authorization_ref: form.authorization_ref.trim(),
      operator_confirmed: form.operator_confirmed,
      profile: form.profile,
      evidence_ids: selectedEvidence,
      fixture_mode: form.fixture_mode,
      retrieve: form.retrieve,
      dns: form.dns,
      limits,
      exclusions: form.exclusions.split(",").map((s) => s.trim()).filter(Boolean),
    };
    if (form.profile === "custom") payload.custom_stages = customStages;
    if (form.local_source_dir.trim()) payload.local_source_dir = form.local_source_dir.trim();
    if (form.ai_provider_id) payload.ai_provider_id = Number(form.ai_provider_id);
    payload.ai_consent_cloud = form.ai_consent_cloud;
    return payload;
  };

  const previewPlan = async () => {
    setPreviewing(true);
    setPlanError("");
    try {
      const res = await api.post<AnalyzerPlan>("/analyzer/plan", buildPayload());
      setPlan(res);
    } catch (err) {
      setPlan(null);
      setPlanError(errorMessage(err));
    } finally {
      setPreviewing(false);
    }
  };

  const startAnalysis = async () => {
    setStarting(true);
    setPlanError("");
    try {
      const res = await api.post<{ job_id: string; status: string; plan: AnalyzerPlan }>("/analyzer/jobs", buildPayload());
      setPlan(res.plan);
      setLiveEvents([]);
      setDetail(null);
      setTab("stages");
      setJobId(res.job_id);
      setSelectedHistoryId(res.job_id);
      toast("ok", `Assessment job ${res.job_id} started.`);
      void refreshActiveJobs();
    } catch (err) {
      setPlanError(errorMessage(err));
    } finally {
      setStarting(false);
    }
  };

  const stopAnalysis = async () => {
    if (!jobId) return;
    try {
      await api.post(`/jobs/${jobId}/cancel`);
      toast("ok", "Stop requested. The job will stop at the next safe point and is marked cancelled.");
      await loadDetail(jobId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const openHistoryJob = (id: string) => {
    setJobId(id);
    setSelectedHistoryId(id);
    setDetail(null);
    setLiveEvents([]);
    setPlan(null);
    setTab("stages");
  };

  const exportReport = async (fmt: string) => {
    if (!jobId) return;
    setExporting(fmt);
    try {
      const rep = await api.post<{ id: number; filename: string; fmt: string }>(`/analyzer/jobs/${jobId}/report`, { fmt });
      toast("ok", `Report generated: ${rep.filename}`);
      await downloadWithAuth(`/reports/${rep.id}/download`, rep.filename);
      await loadReference();
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setExporting("");
    }
  };

  const uploadEvidence = async () => {
    const file = await pickLocalFile();
    if (!file) return;
    try {
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category: "Assessment evidence" });
      toast("ok", `Evidence imported: ${ev.filename}`);
      await loadReference();
      setSelectedEvidence((prev) => [...prev, ev.id]);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const chooseSource = async () => {
    const dir = await choosePath("directory");
    if (dir) setForm((f) => ({ ...f, local_source_dir: dir }));
  };

  const events = useMemo(() => {
    if (!detail) return liveEvents;
    const map = new Map<number, JobEvent>();
    detail.events.forEach((e) => map.set(e.seq, e));
    liveEvents.filter((e) => e.job_id === undefined || e.job_id === detail.id).forEach((e) => map.set(e.seq, e));
    return [...map.values()].sort((a, b) => a.seq - b.seq);
  }, [detail, liveEvents]);

  const elapsed = useMemo(() => {
    if (!detail?.started_at) return "-";
    const start = new Date(`${detail.started_at}Z`).getTime();
    const end = detail.ended_at ? new Date(`${detail.ended_at}Z`).getTime() : Date.now();
    const sec = Math.max(0, Math.round((end - start) / 1000));
    return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  }, [detail]);

  const coverageGroups = useMemo(() => {
    const out: Record<string, Coverage[]> = {};
    (detail?.coverage || []).forEach((c) => {
      const k = c.stage || "other";
      (out[k] = out[k] || []).push(c);
    });
    return out;
  }, [detail]);

  return (
    <Section
      title="AUTO WEB ANALYZER"
      description="Read-only defensive assessment with scope enforcement, local source review, imported evidence correlation and real reports. Active scanning, directory guessing, port probing and exploitation are not available by design."
      actions={<Badge tone="accent">11 stages · 4 profiles · evidence correlation</Badge>}
    >
      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-[440px_1fr]">
        {/* Configuration column */}
        <div className="space-y-4">
          <Card title="1 · Target, authorization and scope">
            <div className="space-y-3">
              <Field label="Project" hint="Findings, evidence and reports are attached to this project.">
                <Select
                  value={String(currentProjectId ?? "")}
                  onChange={(e) => useAppStore.getState().setCurrentProject(e.target.value ? Number(e.target.value) : null)}
                  options={[{ value: "", label: "No project (unassigned)" }, ...projects.map((p) => ({ value: String(p.id), label: p.name }))]}
                />
              </Field>
              <Field label="Target URL (http/https only)" hint="Redirects and DNS results never expand the approved scope.">
                <Input value={form.target_url} onChange={(e) => setForm({ ...form, target_url: e.target.value })} placeholder="https://own-target.example/ or http://127.0.0.1:8080/ for a local fixture" />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Authorization reference" hint="Required. Recorded with the scope revision.">
                  <Input value={form.authorization_ref} onChange={(e) => setForm({ ...form, authorization_ref: e.target.value })} placeholder="Ticket / engagement ID" />
                </Field>
                <Field label="Exclusions (comma separated)" hint="Optional path prefixes inside the origin.">
                  <Input value={form.exclusions} onChange={(e) => setForm({ ...form, exclusions: e.target.value })} placeholder="/logout, /admin" />
                </Field>
              </div>
              <label className="flex items-start gap-2 rounded-md border border-border bg-bg0 p-2.5 text-xs">
                <input type="checkbox" className="mt-0.5" checked={form.operator_confirmed} onChange={(e) => setForm({ ...form, operator_confirmed: e.target.checked })} />
                <span>
                  I confirm I am authorized to perform read-only defensive observations on this target. ZENIQ records this as an operator assertion; it is not independent ownership verification.
                </span>
              </label>
              <label className="flex items-start gap-2 rounded-md border border-border bg-bg0 p-2.5 text-xs">
                <input type="checkbox" className="mt-0.5" checked={form.fixture_mode} onChange={(e) => setForm({ ...form, fixture_mode: e.target.checked })} />
                <span>
                  Isolated local fixture mode. Loopback targets only (localhost / 127.0.0.1 / ::1). No external network access is permitted in this mode.
                </span>
              </label>
            </div>
          </Card>

          <Card title="2 · Profile, retrieval limits and evidence">
            <div className="space-y-3">
              <Field label="Assessment profile">
                <Select value={form.profile} onChange={(e) => setForm({ ...form, profile: e.target.value })} options={profiles.map((p) => ({ value: p.key, label: p.name }))} />
              </Field>
              {activeProfile && <p className="text-xs text-muted">{activeProfile.description}</p>}
              {form.profile === "custom" && (
                <div className="rounded-md border border-border bg-bg0 p-2.5">
                  <div className="label">Custom stages (validation, scope, correlation and report always run)</div>
                  <div className="grid grid-cols-1 gap-1">
                    {CUSTOM_STAGE_OPTIONS.map((s) => (
                      <label key={s.no} className="flex items-center gap-2 text-xs">
                        <input
                          type="checkbox"
                          checked={customStages.includes(s.no)}
                          onChange={(e) => setCustomStages((prev) => (e.target.checked ? [...prev, s.no] : prev.filter((x) => x !== s.no)))}
                        />
                        <span>{s.no}. {s.name}</span>
                      </label>
                    ))}
                  </div>
                </div>
              )}
              <div className="grid grid-cols-2 gap-2 text-xs">
                <label className="flex items-center gap-2"><input type="checkbox" checked={form.retrieve} onChange={(e) => setForm({ ...form, retrieve: e.target.checked })} /> Ordinary page retrieval</label>
                <label className="flex items-center gap-2"><input type="checkbox" checked={form.dns} onChange={(e) => setForm({ ...form, dns: e.target.checked })} /> Ordinary DNS lookup</label>
              </div>
              <div className="grid grid-cols-4 gap-2">
                <Field label="Requests"><Input type="number" min={1} max={30} value={limits.max_requests} onChange={(e) => setLimits({ ...limits, max_requests: Number(e.target.value) || 1 })} /></Field>
                <Field label="Timeout s"><Input type="number" min={1} max={30} value={limits.timeout_s} onChange={(e) => setLimits({ ...limits, timeout_s: Number(e.target.value) || 1 })} /></Field>
                <Field label="Max bytes"><Input type="number" min={1024} max={5242880} step={1024} value={limits.max_response_bytes} onChange={(e) => setLimits({ ...limits, max_response_bytes: Number(e.target.value) || 1024 })} /></Field>
                <Field label="Redirects"><Input type="number" min={0} max={10} value={limits.max_redirects} onChange={(e) => setLimits({ ...limits, max_redirects: Number(e.target.value) || 0 })} /></Field>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="label mb-0">Imported evidence for this job</span>
                  <Button size="sm" onClick={() => void uploadEvidence()}><Upload size={12} aria-hidden /> Import file</Button>
                </div>
                {evidenceList.length === 0 ? (
                  <div className="rounded-md border border-dashed border-border p-2 text-xs text-muted">No evidence in this project yet. Import a Nmap XML, ZAP JSON, Nikto text, FFUF JSON/CSV, Gobuster, sitemap, HAR, raw HTTP, HTML or endpoint list.</div>
                ) : (
                  <div className="max-h-36 space-y-1 overflow-auto rounded-md border border-border bg-bg0 p-2">
                    {evidenceList.map((ev) => (
                      <label key={ev.id} className="flex items-center gap-2 text-xs">
                        <input
                          type="checkbox"
                          checked={selectedEvidence.includes(ev.id)}
                          onChange={(e) => setSelectedEvidence((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((x) => x !== ev.id)))}
                        />
                        <span className="truncate">{ev.filename}</span>
                        <span className="ml-auto shrink-0 text-muted">{formatBytes(ev.size)}</span>
                      </label>
                    ))}
                  </div>
                )}
              </div>

              <Field label="Local source folder (comprehensive / custom with stage 8)" hint="Read-only static review of user-supplied source, configuration and dependency manifests. Never executed.">
                <div className="flex gap-2">
                  <Input value={form.local_source_dir} onChange={(e) => setForm({ ...form, local_source_dir: e.target.value })} placeholder="C:\\src\\my-app" />
                  <Button size="sm" onClick={() => void chooseSource()}><FolderOpen size={13} aria-hidden /> Browse</Button>
                </div>
              </Field>

              <div className="grid grid-cols-2 gap-2">
                <Field label="AI explanation provider (optional)">
                  <Select
                    value={form.ai_provider_id}
                    onChange={(e) => setForm({ ...form, ai_provider_id: e.target.value })}
                    options={[{ value: "", label: "None (skip stage 10)" }, ...providers.map((p) => ({ value: String(p.id), label: `${p.name} (${p.kind})` }))]}
                  />
                </Field>
                <label className="flex items-end gap-2 pb-2 text-xs">
                  <input type="checkbox" checked={form.ai_consent_cloud} onChange={(e) => setForm({ ...form, ai_consent_cloud: e.target.checked })} />
                  Allow cloud provider (sanitized summaries only)
                </label>
              </div>

              <div className="flex flex-wrap gap-2">
                <Button onClick={() => void previewPlan()} loading={previewing} disabled={starting}>Preview plan</Button>
                <Button variant="primary" onClick={() => void startAnalysis()} loading={starting} disabled={isActive}><Play size={13} aria-hidden /> Start Analysis</Button>
                <Button variant="danger" onClick={() => void stopAnalysis()} disabled={!isActive || !jobId}><Square size={12} aria-hidden /> Stop Analysis</Button>
              </div>
              {planError && <ErrorBox message={planError} />}
              <div className="text-[11px] text-muted">
                Policy: read-only observations only. No active vulnerability scanning, directory brute force, port probing or exploit execution. User consent cannot enable prohibited operations.
              </div>
            </div>
          </Card>

          {plan && (
            <Card title={`Planned work — ${plan.profile_name}`}>
              <div className="space-y-3 text-xs">
                <div>
                  <span className="label">Approved scope (not yet enforced until the job starts)</span>
                  <div className="mono rounded border border-border bg-bg0 p-2">
                    <div>allowed origin: {plan.scope.allowed_origins.join(", ")}</div>
                    <div>fixture mode: {String(plan.scope.fixture_mode)} · ownership independently verified: {String(plan.scope.ownership_verified)}</div>
                    <div>limits: requests {plan.scope.limits.max_requests} · timeout {plan.scope.limits.timeout_s}s · max {plan.scope.limits.max_response_bytes} bytes · redirects {plan.scope.limits.max_redirects}</div>
                  </div>
                </div>
                {plan.warnings.length > 0 && <div className="rounded border border-warn/40 bg-warn/10 p-2 text-warn">{plan.warnings.join(" ")}</div>}
                <div>
                  <span className="label">Stages</span>
                  <div className="space-y-1">
                    {plan.stages.map((s) => (
                      <div key={s.no} className="flex items-start gap-2">
                        <Badge tone={s.planned ? "ok" : "neutral"}>{s.planned ? "planned" : "skipped"}</Badge>
                        <span className="flex-1">{s.no}. {s.name}{s.reason ? <span className="text-muted"> — {s.reason}</span> : null}</span>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <span className="label">Checks</span>
                  <div className="space-y-1">
                    {plan.checks.map((c) => (
                      <div key={c.key} className="flex items-start gap-2">
                        <Badge tone={c.planned ? "info" : "neutral"}>{c.planned ? "planned" : "skip"}</Badge>
                        <span className="flex-1">{c.name}{!c.planned && c.reason ? <span className="text-muted"> — {c.reason}</span> : null}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </Card>
          )}
        </div>

        {/* Job workspace */}
        <div className="min-w-0 space-y-4">
          {!jobId ? (
            <Card title="Assessment workspace">
              <EmptyState
                icon={<ShieldCheck size={28} aria-hidden />}
                title="No assessment loaded"
                hint="Fill the form, preview the deterministic plan, then start the analysis. Live progress, findings, evidence, coverage and report export appear here."
              />
              <div className="mt-4">
                <div className="label">Assessment history{currentProjectId ? " (current project)" : ""}</div>
                {history.length === 0 ? <div className="text-xs text-muted">No analyzer jobs yet.</div> : (
                  <TableWrap>
                    <table className="table-base">
                      <thead><tr><th>Job</th><th>Target</th><th>Profile</th><th>Status</th><th>Findings</th><th>Created</th></tr></thead>
                      <tbody>
                        {history.map((j) => (
                          <tr key={j.id} className="cursor-pointer" onClick={() => openHistoryJob(j.id)}>
                            <td className="mono">{j.id.slice(0, 8)}</td>
                            <td className="max-w-[220px] truncate font-mono text-xs">{j.target}</td>
                            <td>{j.profile}</td>
                            <td><Badge tone={statusTone(j.status)}>{j.status}</Badge></td>
                            <td>{j.finding_count ?? 0}</td>
                            <td className="text-[11px] text-muted">{formatDate(j.created_at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </TableWrap>
                )}
              </div>
            </Card>
          ) : (
            <>
              <Card
                title={
                  <span className="flex flex-wrap items-center gap-2">
                    Assessment {detail?.id || jobId}
                    <Badge tone={statusTone(status)}>{status}</Badge>
                    {detail?.profile && <Badge tone="neutral">{detail.profile}</Badge>}
                    {detail?.scope?.scope && (detail.scope.scope as { fixture_mode?: boolean }).fixture_mode ? <Badge tone="info">fixture mode</Badge> : null}
                  </span>
                }
                actions={
                  <>
                    <Button size="sm" onClick={() => void loadDetail(jobId)}>Refresh</Button>
                    <Button size="sm" variant="danger" onClick={() => void stopAnalysis()} disabled={!isActive}><Square size={12} aria-hidden /> Stop</Button>
                  </>
                }
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap justify-between gap-2 text-xs text-muted">
                    <span className="font-mono text-ink">{detail?.target || "-"}</span>
                    <span>Elapsed {elapsed} · Active stage: {detail?.stages.find((s) => s.status === "running")?.name || (isActive ? "starting…" : "-")}</span>
                  </div>
                  <ProgressBar value={safePercent(detail?.progress)} indeterminate={isActive && !detail?.progress} />
                  <div className="flex flex-wrap gap-4 text-xs">
                    <span>Progress: <span className="text-ink">{safePercent(detail?.progress).toFixed(0)}%</span></span>
                    <span>Findings: <span className="text-ink">{detail?.findings.length ?? 0}</span></span>
                    <span>Evidence: <span className="text-ink">{detail?.evidence.length ?? 0}</span></span>
                    <span>Checks recorded: <span className="text-ink">{detail?.coverage.length ?? 0}</span></span>
                    {detail?.error && <span className="text-danger">{detail.error}</span>}
                  </div>
                </div>
              </Card>

              <div className="card overflow-hidden">
                <div className="px-4 pt-2">
                  <Tabs
                    tabs={[
                      { key: "stages", label: "Stages & console" },
                      { key: "findings", label: `Findings (${detail?.findings.length ?? 0})` },
                      { key: "evidence", label: `Evidence (${detail?.evidence.length ?? 0})` },
                      { key: "coverage", label: "Coverage" },
                      { key: "report", label: "Report & export" },
                    ]}
                    active={tab}
                    onChange={setTab}
                  />
                </div>
                <div className="p-4">
                  {tab === "stages" && (
                    <div className="space-y-4">
                      <TableWrap>
                        <table className="table-base">
                          <thead><tr><th>#</th><th>Stage</th><th>Status</th><th>Detail</th></tr></thead>
                          <tbody>
                            {(detail?.stages || []).map((s) => (
                              <tr key={s.key}>
                                <td>{s.stage_no}</td>
                                <td className="font-medium">{s.name}</td>
                                <td><Badge tone={statusTone(s.status)}>{s.status}</Badge></td>
                                <td className="max-w-[420px] text-xs text-muted">{s.message || "-"}</td>
                              </tr>
                            ))}
                            {!detail && <tr><td colSpan={4}><Spinner label="Waiting for stage data…" /></td></tr>}
                          </tbody>
                        </table>
                      </TableWrap>
                      <div>
                        <div className="label">Live sanitized console</div>
                        <div ref={consoleRef} className="mono h-56 overflow-auto rounded-md border border-border bg-bg0 p-3" aria-live="polite">
                          {events.length === 0 ? <span className="text-muted">No events yet.</span> : events.map((e) => (
                            <div key={e.seq} className="flex gap-2">
                              <span className="shrink-0 text-muted">#{e.seq}</span>
                              <span className={e.event_type === "status" && (e.status === "failed" || e.status === "cancelled") ? "text-danger" : e.event_type === "status" ? "text-accent2" : ""}>
                                [{e.stage || "job"}] {e.event_type === "stage" ? `${e.status}: ` : ""}{e.message}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}

                  {tab === "findings" && (
                    <div>
                      {!detail || detail.findings.length === 0 ? (
                        <EmptyState title="No findings recorded" hint={isActive ? "Findings are recorded as the passive review and correlation stages complete." : "No findings were recorded for this job. See the coverage tab for skipped or unsupported checks."} />
                      ) : (
                        <TableWrap>
                          <table className="table-base">
                            <thead><tr><th>Severity</th><th>Title</th><th>State</th><th>Confidence</th><th>Category</th><th>Source</th><th>Affected</th></tr></thead>
                            <tbody>
                              {detail.findings.map((f) => (
                                <tr key={f.id} className="cursor-pointer" onClick={() => setFindingDetail(f)}>
                                  <td><Badge tone={severityTone(f.severity)}>{f.severity}</Badge></td>
                                  <td className="font-medium">{f.title}</td>
                                  <td><Badge tone={stateTone(f.validation_state)}>{f.validation_state}</Badge></td>
                                  <td className="text-xs">{f.confidence}</td>
                                  <td className="text-xs text-muted">{f.category}</td>
                                  <td className="max-w-[160px] truncate text-xs text-muted" title={f.source}>{f.source}</td>
                                  <td className="max-w-[200px] truncate font-mono text-[11px]">{f.affected}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </TableWrap>
                      )}
                    </div>
                  )}

                  {tab === "evidence" && (
                    <div className="space-y-4">
                      <div>
                        <div className="label">Evidence register for this job</div>
                        {!detail || detail.evidence.length === 0 ? <div className="text-xs text-muted">No evidence stored for this job.</div> : (
                          <TableWrap>
                            <table className="table-base">
                              <thead><tr><th>ID</th><th>File</th><th>Source</th><th>SHA-256</th><th>Size</th><th>Stored (UTC)</th></tr></thead>
                              <tbody>
                                {detail.evidence.map((e) => (
                                  <tr key={e.id}>
                                    <td>{e.id}</td><td>{e.filename}</td><td className="text-xs text-muted">{e.source}</td>
                                    <td className="mono">{e.sha256.slice(0, 20)}…</td><td>{formatBytes(e.size)}</td><td className="text-[11px] text-muted">{formatDate(e.created_at)}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </TableWrap>
                        )}
                      </div>
                      <div>
                        <div className="label">Imported reports and provenance</div>
                        {!detail || detail.imported_reports.length === 0 ? <div className="text-xs text-muted">No external reports were parsed in this job.</div> : (
                          <TableWrap>
                            <table className="table-base">
                              <thead><tr><th>File</th><th>Format</th><th>Summary</th><th>SHA-256</th></tr></thead>
                              <tbody>
                                {detail.imported_reports.map((r) => (
                                  <tr key={r.id}><td>{r.filename}</td><td><Badge tone="neutral">{r.format}</Badge></td><td className="text-xs text-muted">{JSON.stringify(r.summary)}</td><td className="mono">{r.sha256.slice(0, 20)}…</td></tr>
                                ))}
                              </tbody>
                            </table>
                          </TableWrap>
                        )}
                      </div>
                    </div>
                  )}

                  {tab === "coverage" && (
                    <div className="space-y-4">
                      {Object.keys(coverageGroups).length === 0 ? <EmptyState title="Coverage is recorded as stages complete" /> : Object.entries(coverageGroups).map(([stage, rows]) => (
                        <div key={stage}>
                          <div className="label">{stage.replace(/_/g, " ")}</div>
                          <TableWrap>
                            <table className="table-base">
                              <thead><tr><th>Check</th><th>Status</th><th>Reason / detail</th></tr></thead>
                              <tbody>
                                {rows.map((c) => (
                                  <tr key={c.check_key}>
                                    <td>{c.name}</td>
                                    <td><Badge tone={statusTone(c.status)}>{c.status.replace("_", " ")}</Badge></td>
                                    <td className="text-xs text-muted">{c.reason || JSON.stringify(c.detail || {})}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </TableWrap>
                        </div>
                      ))}
                    </div>
                  )}

                  {tab === "report" && (
                    <div className="space-y-4">
                      {detail?.scope && (
                        <div>
                          <div className="label">Authorization and scope revision</div>
                          <CodeBlock>{JSON.stringify({ revision: detail.scope.revision, authorization_ref: detail.scope.authorization_ref, confirmed_at: detail.scope.confirmed_at, scope: detail.scope.scope }, null, 2)}</CodeBlock>
                        </div>
                      )}
                      <div>
                        <div className="label">Export final report (generated from persisted records)</div>
                        <div className="flex flex-wrap gap-2">
                          {["html", "pdf", "json", "csv", "markdown"].map((fmt) => (
                            <Button key={fmt} size="sm" variant={fmt === "html" ? "primary" : "default"} loading={exporting === fmt} disabled={isActive || !detail} onClick={() => void exportReport(fmt)}>
                              <Download size={12} aria-hidden /> {fmt.toUpperCase()}
                            </Button>
                          ))}
                        </div>
                        {isActive && <div className="mt-2 text-xs text-warn">Reports are available after the job finishes.</div>}
                        <div className="mt-2 text-[11px] text-muted">Every export includes stage results, coverage matrix, skipped checks, finding provenance, confidence, limitations and the evidence register. Generated reports are also listed under Reports.</div>
                      </div>
                      <div>
                        <div className="label">Findings summary by state</div>
                        <div className="flex flex-wrap gap-1">
                          {Object.entries(detail?.findings.reduce<Record<string, number>>((acc, f) => { acc[f.validation_state] = (acc[f.validation_state] || 0) + 1; return acc; }, {}) || {}).map(([k, v]) => (
                            <Badge key={k} tone={stateTone(k)}>{k}: {v}</Badge>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <Card title="Assessment history">
                <TableWrap>
                  <table className="table-base">
                    <thead><tr><th>Job</th><th>Target</th><th>Profile</th><th>Status</th><th>Findings</th><th>Created</th></tr></thead>
                    <tbody>
                      {history.map((j) => (
                        <tr key={j.id} className={`cursor-pointer ${selectedHistoryId === j.id ? "bg-accent/10" : ""}`} onClick={() => openHistoryJob(j.id)}>
                          <td className="mono">{j.id.slice(0, 8)}</td>
                          <td className="max-w-[220px] truncate font-mono text-xs">{j.target}</td>
                          <td>{j.profile}</td>
                          <td><Badge tone={statusTone(j.status)}>{j.status}</Badge></td>
                          <td>{j.finding_count ?? 0}</td>
                          <td className="text-[11px] text-muted">{formatDate(j.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </TableWrap>
              </Card>
            </>
          )}
        </div>
      </div>

      <Modal open={findingDetail !== null} title={findingDetail ? `${findingDetail.severity} · ${findingDetail.title}` : "Finding"} onClose={() => setFindingDetail(null)} wide footer={<Button onClick={() => setFindingDetail(null)}>Close</Button>}>
        {findingDetail && (
          <div className="space-y-3 text-sm">
            <div className="flex flex-wrap gap-2">
              <Badge tone={severityTone(findingDetail.severity)}>{findingDetail.severity}</Badge>
              <Badge tone={stateTone(findingDetail.validation_state)}>{findingDetail.validation_state}</Badge>
              <Badge tone="neutral">Confidence: {findingDetail.confidence}</Badge>
              {findingDetail.cwe && <Badge tone="info">{findingDetail.cwe}</Badge>}
              {findingDetail.owasp && <Badge tone="info">{findingDetail.owasp}</Badge>}
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div><span className="text-muted">Category: </span>{findingDetail.category}</div>
              <div><span className="text-muted">Detection source: </span>{findingDetail.source}</div>
              <div className="col-span-2 break-all"><span className="text-muted">Affected: </span><span className="mono">{findingDetail.affected}</span></div>
              {findingDetail.parameter && <div><span className="text-muted">Parameter: </span>{findingDetail.parameter}</div>}
            </div>
            <div><div className="label">Description</div><p className="whitespace-pre-wrap">{findingDetail.description}</p></div>
            {findingDetail.remediation && <div><div className="label">Remediation</div><p className="whitespace-pre-wrap">{findingDetail.remediation}</p></div>}
            {findingDetail.evidence_links && findingDetail.evidence_links.length > 0 && (
              <div>
                <div className="label">Evidence links</div>
                <ul className="list-disc pl-4 text-xs text-muted">
                  {findingDetail.evidence_links.map((l, i) => (
                    <li key={i}>{l.evidence_ref || `Evidence #${l.evidence_id}`} {l.note ? `— ${l.note}` : ""}</li>
                  ))}
                </ul>
              </div>
            )}
            {findingDetail.references.length > 0 && (
              <div><div className="label">References</div><ul className="list-disc pl-4 text-xs text-muted">{findingDetail.references.map((r, i) => <li key={i} className="break-all">{r}</li>)}</ul></div>
            )}
            <div className="text-[11px] text-muted">Findings labelled Imported/Unverified or Hypothesis need analyst review. Change the validation state in the Vulnerability Lab.</div>
          </div>
        )}
      </Modal>
    </Section>
  );
}
