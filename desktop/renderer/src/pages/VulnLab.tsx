import { useCallback, useEffect, useMemo, useState } from "react";
import { ShieldAlert, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDate, severityTone, stateTone } from "../lib/format";
import { pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import type { EvidenceItem, Finding } from "../types";
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Input, Modal, Section, Select, TableWrap } from "../components/ui";

interface Mapping {
  version: string;
  note: string;
  owasp: { id: string; name: string; example_cwes: string[] }[];
  categories_covered: string[];
}

const STATES = ["Observed", "Imported/Unverified", "Hypothesis", "Corroborated", "Analyst Verified", "Rejected", "Remediated"];
const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational", "Unknown"];

export default function VulnLab() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const [items, setItems] = useState<Finding[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [mappings, setMappings] = useState<Mapping | null>(null);
  const [selectedEvidence, setSelectedEvidence] = useState("");
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState("");
  const [onlyProject, setOnlyProject] = useState(true);
  const [severity, setSeverity] = useState("");
  const [stateFilter, setStateFilter] = useState("");
  const [query, setQuery] = useState("");
  const [active, setActive] = useState<Finding | null>(null);
  const [detail, setDetail] = useState<Finding | null>(null);
  const [edit, setEdit] = useState({ validation_state: "", severity: "", remediation: "", analyst_note: "" });
  const [saving, setSaving] = useState(false);
  const [showMappings, setShowMappings] = useState(false);

  const load = useCallback(async () => {
    try {
      const qs = new URLSearchParams();
      if (onlyProject && currentProjectId) qs.set("project_id", String(currentProjectId));
      if (severity) qs.set("severity", severity);
      if (stateFilter) qs.set("state", stateFilter);
      if (query.trim()) qs.set("q", query.trim());
      const [f, ev, m] = await Promise.all([
        api.get<Finding[]>(`/vulnerabilities?${qs.toString()}`),
        api.get<EvidenceItem[]>(currentProjectId ? `/evidence?project_id=${currentProjectId}` : "/evidence"),
        mappings ? Promise.resolve(mappings) : api.get<Mapping>("/vulnerabilities/mappings"),
      ]);
      setItems(f);
      setEvidence(ev);
      if (!mappings) setMappings(m);
      setError("");
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [onlyProject, currentProjectId, severity, stateFilter, query, mappings]);

  useEffect(() => {
    void load();
  }, [load]);

  const uploadFile = async () => {
    const file = await pickLocalFile(".json,.txt,.xml");
    if (!file) return;
    try {
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category: "Vulnerability report" });
      toast("ok", `Imported evidence: ${ev.filename}`);
      await load();
      setSelectedEvidence(String(ev.id));
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const importSelected = async () => {
    if (!selectedEvidence) return;
    setImporting(true);
    setError("");
    try {
      const res = await api.post<{ imported: number; format: string; note: string }>("/vulnerabilities/import", { evidence_id: Number(selectedEvidence), project_id: currentProjectId });
      toast("ok", `Imported ${res.imported} alert(s) from ${res.format}. ${res.note}`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setImporting(false);
    }
  };

  const openDetail = async (f: Finding) => {
    setActive(f);
    setDetail(f);
    setEdit({ validation_state: f.validation_state, severity: f.severity, remediation: f.remediation || "", analyst_note: "" });
    try {
      const d = await api.get<Finding>(`/vulnerabilities/${f.id}`);
      setDetail(d);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const saveDetail = async () => {
    if (!detail) return;
    setSaving(true);
    try {
      const body: Record<string, unknown> = { validation_state: edit.validation_state, severity: edit.severity, remediation: edit.remediation };
      if (edit.analyst_note.trim()) body.analyst_note = edit.analyst_note.trim();
      const res = await api.patch<Finding>(`/vulnerabilities/${detail.id}`, body);
      setDetail(res);
      setActive(res);
      toast("ok", "Finding updated.");
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const counts = useMemo(() => {
    const byState: Record<string, number> = {};
    const bySev: Record<string, number> = {};
    items.forEach((f) => {
      byState[f.validation_state] = (byState[f.validation_state] || 0) + 1;
      bySev[f.severity] = (bySev[f.severity] || 0) + 1;
    });
    return { byState, bySev };
  }, [items]);

  return (
    <Section
      title="Vulnerability Lab"
      description="Central findings register. Imported ZAP JSON and Nikto reports become unverified records until an analyst validates them. ZENIQ maps each finding to OWASP Top 10 2021 and CWE categories for defensive reporting."
      actions={<Button size="sm" onClick={() => setShowMappings(true)}><ShieldAlert size={13} aria-hidden /> OWASP / CWE mapping</Button>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <Card title="Import external scanner report (inert, unverified)">
        <div className="flex flex-wrap items-end gap-3">
          <label className="block min-w-[280px] flex-1">
            <span className="label">Evidence (ZAP JSON, Nikto text)</span>
            <Select
              value={selectedEvidence}
              onChange={(e) => setSelectedEvidence(e.target.value)}
              options={[{ value: "", label: evidence.length ? "Select evidence…" : "No evidence in project" }, ...evidence.map((ev) => ({ value: String(ev.id), label: `${ev.filename} (${formatBytes(ev.size)})` }))]}
            />
          </label>
          <Button onClick={() => void uploadFile()}><Upload size={13} aria-hidden /> Upload report file</Button>
          <Button variant="primary" onClick={() => void importSelected()} loading={importing} disabled={!selectedEvidence}>Import alerts</Button>
        </div>
        <p className="mt-2 text-[11px] text-muted">ZENIQ never executes the scanner. Imported alerts keep the source file name and SHA-256. SQLMap, WhatWeb and other tools without a safe report format are documentation-only. Findings can also originate from the Auto Web Analyzer.</p>
      </Card>

      <div className="mt-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <div className="card p-3"><div className="label">Findings shown</div><div className="text-2xl font-semibold">{items.length}</div></div>
        <div className="card p-3"><div className="label">Imported / unverified</div><div className="text-2xl font-semibold text-warn">{counts.byState["Imported/Unverified"] || 0}</div></div>
        <div className="card p-3"><div className="label">High + Critical</div><div className="text-2xl font-semibold text-danger">{(counts.bySev["High"] || 0) + (counts.bySev["Critical"] || 0)}</div></div>
        <div className="card p-3"><div className="label">Verified / corroborated</div><div className="text-2xl font-semibold text-ok">{(counts.byState["Analyst Verified"] || 0) + (counts.byState["Corroborated"] || 0)}</div></div>
      </div>

      <Card
        className="mt-4"
        title="Findings register"
        actions={
          <>
            <Input className="max-w-[200px] py-1 text-xs" placeholder="Search title…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search findings" />
            <select className="input w-auto py-1 text-xs" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity filter">
              <option value="">All severities</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <select className="input w-auto py-1 text-xs" value={stateFilter} onChange={(e) => setStateFilter(e.target.value)} aria-label="State filter">
              <option value="">All states</option>
              {STATES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <label className="flex items-center gap-1.5 text-xs text-muted"><input type="checkbox" checked={onlyProject} disabled={!currentProjectId} onChange={(e) => setOnlyProject(e.target.checked)} /> Current project only</label>
          </>
        }
        bodyClass="p-0"
      >
        {items.length === 0 ? (
          <div className="p-4"><EmptyState title="No findings match" hint="Run the Auto Web Analyzer or import a scanner report. Adjust filters to show more." /></div>
        ) : (
          <TableWrap className="border-0">
            <table className="table-base">
              <thead><tr><th>Severity</th><th>Title</th><th>Validation state</th><th>Confidence</th><th>CWE / OWASP</th><th>Source</th><th>Created</th></tr></thead>
              <tbody>
                {items.map((f) => (
                  <tr key={f.id} className="cursor-pointer" onClick={() => void openDetail(f)}>
                    <td><Badge tone={severityTone(f.severity)}>{f.severity}</Badge></td>
                    <td className="font-medium">{f.title}</td>
                    <td><Badge tone={stateTone(f.validation_state)}>{f.validation_state}</Badge></td>
                    <td className="text-xs">{f.confidence}</td>
                    <td className="text-xs text-muted">{f.cwe || "-"}{f.owasp ? ` · ${f.owasp}` : ""}</td>
                    <td className="max-w-[200px] truncate text-xs text-muted" title={f.source}>{f.source}</td>
                    <td className="text-[11px] text-muted">{formatDate(f.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>

      <Modal
        open={active !== null}
        title={detail ? `Finding #${detail.id} · ${detail.title}` : "Finding"}
        onClose={() => { setActive(null); setDetail(null); }}
        wide
        footer={<><Button onClick={() => { setActive(null); setDetail(null); }}>Close</Button><Button variant="primary" loading={saving} onClick={() => void saveDetail()}>Save changes</Button></>}
      >
        {detail && (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap gap-2">
              <Badge tone={severityTone(detail.severity)}>{detail.severity}</Badge>
              <Badge tone={stateTone(detail.validation_state)}>{detail.validation_state}</Badge>
              <Badge tone="neutral">Confidence: {detail.confidence}</Badge>
              {detail.cwe && <Badge tone="info">{detail.cwe}</Badge>}
              {detail.owasp && <Badge tone="info">{detail.owasp}</Badge>}
            </div>
            <div className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs md:grid-cols-2">
              <div><span className="text-muted">Category: </span>{detail.category}</div>
              <div><span className="text-muted">Source: </span>{detail.source}</div>
              <div className="md:col-span-2 break-all"><span className="text-muted">Affected: </span><span className="mono">{detail.affected}</span></div>
              {detail.parameter && <div><span className="text-muted">Parameter: </span>{detail.parameter}</div>}
              <div><span className="text-muted">Recorded: </span>{formatDate(detail.created_at)}</div>
            </div>
            <div><div className="label">Description</div><p className="whitespace-pre-wrap rounded-md border border-border bg-bg0 p-3 text-xs">{detail.description || "-"}</p></div>
            {detail.evidence_links && detail.evidence_links.length > 0 && (
              <div>
                <div className="label">Evidence links</div>
                <ul className="list-disc pl-4 text-xs text-muted">
                  {detail.evidence_links.map((l, i) => <li key={i}>{l.evidence_ref || `Evidence #${l.evidence_id}`}{l.note ? ` — ${l.note}` : ""}</li>)}
                </ul>
              </div>
            )}
            {detail.references.length > 0 && (
              <div><div className="label">References</div><ul className="list-disc pl-4 text-xs text-muted">{detail.references.map((r, i) => <li key={i} className="break-all">{r}</li>)}</ul></div>
            )}
            <div className="rounded-md border border-border p-3">
              <div className="label">Analyst review</div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <Field label="Validation state" hint="Imported alerts must be marked 'Analyst Verified' or 'Corroborated' only after evidence is checked.">
                  <Select value={edit.validation_state} onChange={(e) => setEdit({ ...edit, validation_state: e.target.value })} options={STATES.map((s) => ({ value: s, label: s }))} />
                </Field>
                <Field label="Severity">
                  <Select value={edit.severity} onChange={(e) => setEdit({ ...edit, severity: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: s }))} />
                </Field>
              </div>
              <Field label="Remediation" className="mt-3"><textarea className="input min-h-20" value={edit.remediation} onChange={(e) => setEdit({ ...edit, remediation: e.target.value })} /></Field>
              <Field label="Add analyst note (appended to description)" className="mt-3"><textarea className="input min-h-16" value={edit.analyst_note} onChange={(e) => setEdit({ ...edit, analyst_note: e.target.value })} /></Field>
            </div>
          </div>
        )}
      </Modal>

      <Modal open={showMappings} title="Defensive mapping — OWASP Top 10 2021 and CWE" onClose={() => setShowMappings(false)} wide footer={<Button onClick={() => setShowMappings(false)}>Close</Button>}>
        {mappings && (
          <div className="space-y-3 text-sm">
            <p className="text-xs text-muted">{mappings.note} (mapping version {mappings.version})</p>
            <TableWrap>
              <table className="table-base">
                <thead><tr><th>OWASP Top 10:2021</th><th>Category</th><th>Example CWEs</th></tr></thead>
                <tbody>{mappings.owasp.map((o) => <tr key={o.id}><td className="mono">{o.id}</td><td>{o.name}</td><td className="mono text-xs">{o.example_cwes.join(", ")}</td></tr>)}</tbody>
              </table>
            </TableWrap>
            <div className="flex flex-wrap gap-1.5">{mappings.categories_covered.map((c) => <Badge key={c} tone="neutral">{c}</Badge>)}</div>
          </div>
        )}
      </Modal>
    </Section>
  );
}
