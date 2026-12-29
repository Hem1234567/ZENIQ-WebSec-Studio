import { useCallback, useEffect, useState } from "react";
import { Download, FolderOpen, Plus, Trash2, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatDate } from "../lib/format";
import { useAppStore } from "../store/appStore";
import type { Project } from "../types";
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Input, Modal, Section, Spinner, TableWrap, Tabs } from "../components/ui";

interface ProjectDetail extends Project {
  targets: { id: number; url: string; host: string; notes: string; created_at: string | null }[];
  findings: { id: number; title: string; severity: string; validation_state: string; category: string }[];
  evidence: { id: number; filename: string; sha256: string; size: number; category: string }[];
  jobs: { id: string; target: string; status: string; profile: string; created_at: string | null }[];
  reports: { id: number; title: string; fmt: string; created_at: string | null }[];
}

export default function ProjectManager() {
  const toast = useAppStore((s) => s.toast);
  const projects = useAppStore((s) => s.projects);
  const loadProjects = useAppStore((s) => s.loadProjects);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const setCurrentProject = useAppStore((s) => s.setCurrentProject);
  const [detail, setDetail] = useState<ProjectDetail | null>(null);
  const [tab, setTab] = useState("overview");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);
  const [form, setForm] = useState({ name: "", description: "", category: "General" });
  const [targetUrl, setTargetUrl] = useState("");
  const [targetNotes, setTargetNotes] = useState("");
  const [deleteId, setDeleteId] = useState<number | null>(null);
  const [query, setQuery] = useState("");

  const loadDetail = useCallback(async (id: number) => {
    setLoading(true);
    try {
      setDetail(await api.get<ProjectDetail>(`/projects/${id}`));
      setError("");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (currentProjectId) void loadDetail(currentProjectId);
    else setDetail(null);
  }, [currentProjectId, loadDetail]);

  const openCreate = () => {
    setEditing(null);
    setForm({ name: "", description: "", category: "General" });
    setModalOpen(true);
  };
  const openEdit = (p: Project) => {
    setEditing(p);
    setForm({ name: p.name, description: p.description, category: p.category });
    setModalOpen(true);
  };
  const save = async () => {
    if (!form.name.trim()) {
      toast("err", "Project name is required.");
      return;
    }
    try {
      if (editing) {
        await api.put(`/projects/${editing.id}`, form);
        toast("ok", "Project updated.");
      } else {
        const created = await api.post<Project>("/projects", form);
        setCurrentProject(created.id);
        toast("ok", "Project created.");
      }
      setModalOpen(false);
      await loadProjects();
      if (currentProjectId) await loadDetail(currentProjectId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const confirmDelete = async () => {
    if (!deleteId) return;
    try {
      await api.del(`/projects/${deleteId}?confirm=true`);
      toast("ok", "Project deleted. Evidence files were preserved.");
      if (currentProjectId === deleteId) setCurrentProject(null);
      setDeleteId(null);
      await loadProjects();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const addTarget = async () => {
    if (!currentProjectId || !targetUrl.trim()) return;
    try {
      await api.post(`/projects/${currentProjectId}/targets`, { url: targetUrl.trim(), notes: targetNotes });
      setTargetUrl("");
      setTargetNotes("");
      toast("ok", "Target saved.");
      await loadDetail(currentProjectId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const exportProject = async () => {
    if (!currentProjectId) return;
    try {
      const res = await api.get<{ path: string; filename: string; data: unknown }>(`/projects/${currentProjectId}/export`);
      const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = res.filename;
      a.click();
      URL.revokeObjectURL(url);
      toast("ok", `Project bundle saved: ${res.filename}`);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const importProject = async () => {
    try {
      const file = await new Promise<File | null>((resolve) => {
        const input = document.createElement("input");
        input.type = "file";
        input.accept = ".json,application/json";
        input.onchange = () => resolve(input.files && input.files[0] ? input.files[0] : null);
        input.click();
      });
      if (!file) return;
      const bundle = JSON.parse(await file.text());
      const created = await api.post<Project>("/projects/import", bundle);
      await loadProjects();
      setCurrentProject(created.id);
      toast("ok", `Imported project: ${created.name}`);
    } catch (err) {
      toast("err", `Import failed: ${errorMessage(err)}`);
    }
  };

  const filtered = projects.filter((p) => !query || p.name.toLowerCase().includes(query.toLowerCase()) || p.category.toLowerCase().includes(query.toLowerCase()));

  return (
    <Section
      title="Project Manager"
      description="Projects keep targets, scope, findings, evidence and reports separated. Evidence files are never deleted when a project is removed."
      actions={
        <>
          <Button size="sm" onClick={() => void importProject()}><Upload size={13} aria-hidden /> Import bundle</Button>
          <Button size="sm" variant="primary" onClick={openCreate}><Plus size={13} aria-hidden /> New project</Button>
        </>
      }
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[340px_1fr]">
        <Card title="Projects" actions={<Input placeholder="Filter…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Filter projects" className="max-w-[150px] py-1 text-xs" />} bodyClass="p-2">
          {filtered.length === 0 ? (
            <EmptyState title="No projects" hint="Create a project to group assessment work." action={<Button size="sm" variant="primary" onClick={openCreate}>New project</Button>} />
          ) : (
            <div className="space-y-1">
              {filtered.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setCurrentProject(p.id)}
                  className={`w-full rounded-md border p-2.5 text-left transition-colors ${currentProjectId === p.id ? "border-accent/60 bg-accent/10" : "border-transparent hover:bg-panel2"}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-sm font-medium">{p.name}</span>
                    <Badge tone="neutral">{p.category}</Badge>
                  </div>
                  <div className="mt-1 flex gap-3 text-[11px] text-muted">
                    <span>{p.finding_count ?? 0} findings</span>
                    <span>{p.evidence_count ?? 0} evidence</span>
                    <span>{p.job_count ?? 0} jobs</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </Card>

        <div className="min-w-0">
          {!currentProjectId ? (
            <Card><EmptyState title="No project selected" hint="Select a project on the left or create a new one." icon={<FolderOpen size={24} aria-hidden />} /></Card>
          ) : loading && !detail ? (
            <Spinner />
          ) : detail ? (
            <Card
              title={
                <span className="flex items-center gap-2">{detail.name} <Badge tone="accent">{detail.category}</Badge></span>
              }
              actions={
                <>
                  <Button size="sm" onClick={() => openEdit(detail)}>Edit</Button>
                  <Button size="sm" onClick={() => void exportProject()}><Download size={13} aria-hidden /> Export</Button>
                  <Button size="sm" variant="danger" onClick={() => setDeleteId(detail.id)}><Trash2 size={13} aria-hidden /> Delete</Button>
                </>
              }
              bodyClass="p-0"
            >
              <div className="px-4 pt-2">
                <Tabs
                  tabs={[
                    { key: "overview", label: "Overview" },
                    { key: "targets", label: `Targets (${detail.targets.length})` },
                    { key: "findings", label: `Findings (${detail.findings.length})` },
                    { key: "evidence", label: `Evidence (${detail.evidence.length})` },
                    { key: "jobs", label: `Jobs (${detail.jobs.length})` },
                    { key: "reports", label: `Reports (${detail.reports.length})` },
                  ]}
                  active={tab}
                  onChange={setTab}
                />
              </div>
              <div className="p-4">
                {tab === "overview" && (
                  <div className="space-y-2 text-sm">
                    <p className="text-muted">{detail.description || "No description."}</p>
                    <div className="text-xs text-muted">Created {formatDate(detail.created_at)} · Updated {formatDate(detail.updated_at)}</div>
                    <p className="text-xs text-muted">Scope rules and authorization are recorded per assessment in the Auto Web Analyzer. The analyzer enforces them in the backend.</p>
                  </div>
                )}
                {tab === "targets" && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="Target URL" className="min-w-[240px] flex-1"><Input value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} placeholder="https://example.test/" /></Field>
                      <Field label="Notes" className="min-w-[160px] flex-1"><Input value={targetNotes} onChange={(e) => setTargetNotes(e.target.value)} placeholder="Optional" /></Field>
                      <Button variant="primary" onClick={() => void addTarget()} disabled={!targetUrl.trim()}>Add target</Button>
                    </div>
                    {detail.targets.length === 0 ? <EmptyState title="No targets in this project" /> : (
                      <TableWrap>
                        <table className="table-base">
                          <thead><tr><th>URL</th><th>Host</th><th>Notes</th><th>Added</th></tr></thead>
                          <tbody>
                            {detail.targets.map((t) => (
                              <tr key={t.id}><td className="font-mono text-xs">{t.url}</td><td>{t.host}</td><td className="text-muted">{t.notes || "-"}</td><td className="text-xs text-muted">{formatDate(t.created_at)}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      </TableWrap>
                    )}
                  </div>
                )}
                {tab === "findings" && (detail.findings.length === 0 ? <EmptyState title="No findings yet" /> : (
                  <TableWrap>
                    <table className="table-base">
                      <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>State</th></tr></thead>
                      <tbody>
                        {detail.findings.map((f) => (
                          <tr key={f.id}><td>{f.severity}</td><td>{f.title}</td><td className="text-muted">{f.category}</td><td>{f.validation_state}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </TableWrap>
                ))}
                {tab === "evidence" && (detail.evidence.length === 0 ? <EmptyState title="No evidence in this project" hint="Import evidence from the Auto Web Analyzer, HTTP Inspector or Digital Forensics." /> : (
                  <TableWrap>
                    <table className="table-base">
                      <thead><tr><th>File</th><th>Category</th><th>SHA-256</th><th>Size</th></tr></thead>
                      <tbody>
                        {detail.evidence.map((e) => (
                          <tr key={e.id}><td>{e.filename}</td><td className="text-muted">{e.category}</td><td className="mono">{e.sha256.slice(0, 24)}…</td><td>{e.size}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </TableWrap>
                ))}
                {tab === "jobs" && (detail.jobs.length === 0 ? <EmptyState title="No jobs for this project" /> : (
                  <TableWrap>
                    <table className="table-base">
                      <thead><tr><th>Job</th><th>Target</th><th>Profile</th><th>Status</th><th>Created</th></tr></thead>
                      <tbody>
                        {detail.jobs.map((j) => (
                          <tr key={j.id}><td className="mono">{j.id}</td><td className="font-mono text-xs">{j.target}</td><td>{j.profile}</td><td>{j.status}</td><td className="text-xs text-muted">{formatDate(j.created_at)}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </TableWrap>
                ))}
                {tab === "reports" && (detail.reports.length === 0 ? <EmptyState title="No reports for this project" /> : (
                  <TableWrap>
                    <table className="table-base">
                      <thead><tr><th>Title</th><th>Format</th><th>Created</th></tr></thead>
                      <tbody>
                        {detail.reports.map((r) => (
                          <tr key={r.id}><td>{r.title}</td><td>{r.fmt}</td><td className="text-xs text-muted">{formatDate(r.created_at)}</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </TableWrap>
                ))}
              </div>
            </Card>
          ) : null}
        </div>
      </div>

      <Modal
        open={modalOpen}
        title={editing ? "Edit project" : "New project"}
        onClose={() => setModalOpen(false)}
        footer={<><Button onClick={() => setModalOpen(false)}>Cancel</Button><Button variant="primary" onClick={() => void save()}>{editing ? "Save" : "Create"}</Button></>}
      >
        <div className="space-y-3">
          <Field label="Name"><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoFocus /></Field>
          <Field label="Category"><Input value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} /></Field>
          <Field label="Description"><textarea className="input min-h-24" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
        </div>
      </Modal>

      <Modal
        open={deleteId !== null}
        title="Delete project"
        onClose={() => setDeleteId(null)}
        footer={<><Button onClick={() => setDeleteId(null)}>Cancel</Button><Button variant="danger" onClick={() => void confirmDelete()}>Delete project</Button></>}
      >
        <p className="text-sm">Delete this project and its finding records? Evidence files stay in the evidence store. This cannot be undone.</p>
      </Modal>
    </Section>
  );
}
