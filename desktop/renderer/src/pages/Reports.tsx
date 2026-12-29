import { useCallback, useEffect, useState } from "react";
import { Download, Eye, FileText, Trash2 } from "lucide-react";
import { api, downloadWithAuth, errorMessage } from "../lib/api";
import { formatDate, prettyJson } from "../lib/format";
import { useAppStore } from "../store/appStore";
import type { Job, ReportInfo } from "../types";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Modal, Section, Select, TableWrap } from "../components/ui";

const FORMATS = ["html", "pdf", "json", "csv", "markdown"];

export default function Reports() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const projects = useAppStore((s) => s.projects);
  const [kinds, setKinds] = useState<Record<string, string>>({});
  const [reports, setReports] = useState<ReportInfo[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [cases, setCases] = useState<{ id: number; case_number: string; name: string }[]>([]);
  const [challenges, setChallenges] = useState<{ id: number; name: string }[]>([]);
  const [form, setForm] = useState({ kind: "assessment", fmt: "html", project_id: "", job_id: "", case_id: "", challenge_id: "", title: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [preview, setPreview] = useState<{ title: string; fmt: string; pdf: boolean; text: string; id: number; filename: string } | null>(null);
  const [onlyProject, setOnlyProject] = useState(false);

  const load = useCallback(async () => {
    try {
      const [k, reps, j, cs, chs] = await Promise.all([
        api.get<{ kinds: Record<string, string> }>("/reports/kinds"),
        api.get<ReportInfo[]>(`/reports?limit=200${onlyProject && currentProjectId ? `&project_id=${currentProjectId}` : ""}`),
        api.get<Job[]>("/jobs?module=auto_analyzer"),
        api.get<{ id: number; case_number: string; name: string }[]>("/forensics/cases"),
        api.get<{ id: number; name: string }[]>("/ctf/challenges"),
      ]);
      setKinds(k.kinds);
      setReports(reps);
      setJobs(j);
      setCases(cs);
      setChallenges(chs);
      setError("");
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [onlyProject, currentProjectId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (form.project_id === "" && currentProjectId) {
      setForm((f) => ({ ...f, project_id: String(currentProjectId) }));
    }
  }, [currentProjectId, form.project_id]);

  const generate = async () => {
    setBusy(true);
    setError("");
    try {
      const body: Record<string, unknown> = { kind: form.kind, fmt: form.fmt, title: form.title.trim() };
      if (form.project_id) body.project_id = Number(form.project_id);
      if (form.job_id) body.job_id = form.job_id;
      if (form.case_id) body.case_id = Number(form.case_id);
      if (form.challenge_id) body.challenge_id = Number(form.challenge_id);
      const rep = await api.post<ReportInfo>("/reports", body, 120000);
      toast("ok", `Report generated: ${rep.filename}`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const openPreview = async (r: ReportInfo) => {
    try {
      const p = await api.get<{ id: number; fmt: string; filename: string; pdf: boolean; text: string }>(`/reports/${r.id}/preview`, 60000);
      setPreview({ ...p, title: r.title });
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const download = async (r: ReportInfo) => {
    try {
      await downloadWithAuth(`/reports/${r.id}/download`, r.filename);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const remove = async (r: ReportInfo) => {
    if (!window.confirm(`Delete report "${r.filename}" and its stored file?`)) return;
    try {
      await api.del(`/reports/${r.id}`);
      toast("ok", "Report deleted.");
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const pdfPreviewUrl = preview && preview.pdf ? "/api" : "";

  return (
    <Section
      title="Reports"
      description="Generate and export professional defensive reports from stored, verified data: assessments, recon, vulnerabilities, project summaries, forensics cases, CTF write-ups and network analysis. Formats: HTML, PDF, JSON, CSV, Markdown."
      actions={<label className="flex items-center gap-2 text-xs text-muted"><input type="checkbox" checked={onlyProject} disabled={!currentProjectId} onChange={(e) => setOnlyProject(e.target.checked)} /> Current project only</label>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <Card title="Generate report">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <Field label="Report kind">
            <Select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })} options={Object.entries(kinds).map(([k, v]) => ({ value: k, label: v }))} />
          </Field>
          <Field label="Format">
            <Select value={form.fmt} onChange={(e) => setForm({ ...form, fmt: e.target.value })} options={FORMATS.map((f) => ({ value: f, label: f.toUpperCase() }))} />
          </Field>
          <Field label="Project">
            <Select value={form.project_id} onChange={(e) => setForm({ ...form, project_id: e.target.value })} options={[{ value: "", label: "No project" }, ...projects.map((p) => ({ value: String(p.id), label: p.name }))]} />
          </Field>
          <Field label="Analyzer job" hint={form.kind === "assessment" ? "Pick a completed job." : "Optional"}>
            <Select value={form.job_id} onChange={(e) => setForm({ ...form, job_id: e.target.value })} options={[{ value: "", label: "Latest / none" }, ...jobs.map((j) => ({ value: j.id, label: `${j.id.slice(0, 8)} · ${j.status} · ${j.target.slice(0, 28)}` }))]} />
          </Field>
          <Field label="Forensics case" hint={form.kind === "forensics" ? "Required for case report." : "Optional"}>
            <Select value={form.case_id} onChange={(e) => setForm({ ...form, case_id: e.target.value })} options={[{ value: "", label: "None" }, ...cases.map((c) => ({ value: String(c.id), label: `${c.case_number} · ${c.name}` }))]} />
          </Field>
          <Field label="CTF challenge" hint={form.kind === "ctf" ? "Required for CTF report." : "Optional"}>
            <Select value={form.challenge_id} onChange={(e) => setForm({ ...form, challenge_id: e.target.value })} options={[{ value: "", label: "None" }, ...challenges.map((c) => ({ value: String(c.id), label: c.name }))]} />
          </Field>
        </div>
        <div className="mt-3 flex flex-wrap items-end gap-3">
          <Field label="Title (optional)" className="min-w-[260px] flex-1"><Input value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} placeholder="Custom report title" /></Field>
          <Button variant="primary" onClick={() => void generate()} loading={busy}><FileText size={13} aria-hidden /> Generate report</Button>
        </div>
        <p className="mt-2 text-[11px] text-muted">Reports are generated from persisted records only. They include scope, authorization reference, method limitations, finding provenance, confidence and validation state, the evidence register with SHA-256 hashes, and skipped-check coverage. PDF files are saved to the local reports folder.</p>
      </Card>

      <Card className="mt-4" title={`Stored reports (${reports.length})`} bodyClass="p-0">
        {reports.length === 0 ? (
          <div className="p-4"><EmptyState icon={<FileText size={24} aria-hidden />} title="No reports yet" hint="Run an assessment, then export HTML, PDF, JSON, CSV or Markdown here." /></div>
        ) : (
          <TableWrap className="border-0">
            <table className="table-base">
              <thead><tr><th>ID</th><th>Title</th><th>Kind</th><th>Format</th><th>File</th><th>Scope</th><th>Created</th><th>Actions</th></tr></thead>
              <tbody>
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td>{r.id}</td>
                    <td className="font-medium">{r.title}</td>
                    <td className="text-xs">{kinds[r.kind] || r.kind}</td>
                    <td><Badge tone="neutral">{r.fmt}</Badge></td>
                    <td className="mono max-w-[260px] truncate text-[11px]" title={r.filename}>{r.filename}</td>
                    <td className="text-[11px] text-muted">{r.job_id ? `job ${r.job_id.slice(0, 8)}` : r.project_id ? `project ${r.project_id}` : "-"}</td>
                    <td className="text-[11px] text-muted">{formatDate(r.created_at)}</td>
                    <td>
                      <div className="flex gap-1">
                        <Button size="sm" onClick={() => void openPreview(r)} title="Preview"><Eye size={12} aria-hidden /></Button>
                        <Button size="sm" onClick={() => void download(r)} title="Download"><Download size={12} aria-hidden /></Button>
                        <Button size="sm" variant="danger" onClick={() => void remove(r)} title="Delete"><Trash2 size={12} aria-hidden /></Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>

      <Modal open={preview !== null} title={preview ? `Preview: ${preview.title} (${preview.fmt})` : "Preview"} onClose={() => setPreview(null)} wide footer={preview ? <><Button onClick={() => setPreview(null)}>Close</Button><Button variant="primary" onClick={() => void download({ id: preview.id, filename: preview.filename } as ReportInfo)}><Download size={13} aria-hidden /> Download</Button></> : undefined}>
        {preview && (
          preview.pdf ? (
            <div className="space-y-3">
              <div className="text-xs text-muted">PDF reports open in your default viewer. If the embedded view is blank in this environment, use Download.</div>
              {pdfPreviewUrl && (
                <iframe title="PDF report preview" className="h-[65vh] w-full rounded-md border border-border bg-white" src={`${pdfPreviewUrl}/reports/${preview.id}/download`} />
              )}
              <div className="text-[11px] text-muted">The embedded preview may not carry the local access token in the desktop app. Download is the reliable path for PDF.</div>
            </div>
          ) : preview.fmt === "html" ? (
            <iframe title="HTML report preview" sandbox="" className="h-[65vh] w-full rounded-md border border-border bg-white" srcDoc={preview.text} />
          ) : preview.fmt === "json" ? (
            <CodeBlock className="max-h-[65vh]">{(() => { try { return prettyJson(JSON.parse(preview.text)); } catch { return preview.text; } })()}</CodeBlock>
          ) : (
            <CodeBlock className="max-h-[65vh]">{preview.text}</CodeBlock>
          )
        )}
      </Modal>
    </Section>
  );
}
