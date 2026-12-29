import { useCallback, useEffect, useState } from "react";
import { Fingerprint, FolderPlus, Plus, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import { choosePath, pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import type { EvidenceItem } from "../types";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Modal, Section, Select, TableWrap, Tabs } from "../components/ui";

interface CaseRow {
  id: number;
  case_number: string;
  name: string;
  description: string;
  analyst: string;
  status: string;
  evidence_count?: number;
  created_at: string | null;
  evidence?: EvidenceItem[];
  notes?: { id: number; title: string; content: string; kind: string; status: string; created_at: string | null }[];
  timeline?: { id: number; ts: string | null; event: string; detail: string }[];
}

const CASE_STATUSES = ["Open", "In Review", "Closed"];

export default function Forensics() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const [tab, setTab] = useState("toolbox");
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState("");
  const [compareA, setCompareA] = useState("");
  const [compareB, setCompareB] = useState("");
  const [error, setError] = useState("");
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [stringsMin, setStringsMin] = useState(4);
  const [hexOffset, setHexOffset] = useState(0);
  const [hexLength, setHexLength] = useState(512);
  const [yaraPath, setYaraPath] = useState("");

  const [cases, setCases] = useState<CaseRow[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<number | null>(null);
  const [caseDetail, setCaseDetail] = useState<CaseRow | null>(null);
  const [caseModal, setCaseModal] = useState(false);
  const [caseForm, setCaseForm] = useState({ name: "", description: "", analyst: "" });
  const [caseSaving, setCaseSaving] = useState(false);
  const [caseNote, setCaseNote] = useState({ title: "", content: "", kind: "note" as "note" | "hypothesis" | "finding" });
  const [caseTimeline, setCaseTimeline] = useState("");
  const [caseStatus, setCaseStatus] = useState("Open");

  const load = useCallback(async () => {
    try {
      const [ev, cs] = await Promise.all([
        api.get<EvidenceItem[]>(currentProjectId ? `/evidence?project_id=${currentProjectId}` : "/evidence"),
        api.get<CaseRow[]>("/forensics/cases"),
      ]);
      setEvidence(ev);
      setCases(cs);
      setSelectedEvidence((prev) => prev || (ev.length ? String(ev[0].id) : ""));
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [currentProjectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadCase = useCallback(async (id: number) => {
    try {
      const d = await api.get<CaseRow>(`/forensics/cases/${id}`);
      setCaseDetail(d);
      setCaseStatus(d.status);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  }, [toast]);

  useEffect(() => {
    if (selectedCaseId) void loadCase(selectedCaseId);
    else setCaseDetail(null);
  }, [selectedCaseId, loadCase]);

  const uploadFile = async (accept?: string) => {
    const file = await pickLocalFile(accept);
    if (!file) return;
    try {
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category: "Forensic evidence" });
      toast("ok", `Evidence imported: ${ev.filename} (SHA-256 recorded).`);
      await load();
      setSelectedEvidence(String(ev.id));
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const runTool = async (tool: string, path: string, body: Record<string, unknown>) => {
    if (!selectedEvidence && body.evidence_id === undefined) return;
    setBusy(tool);
    setError("");
    try {
      const res = await api.post<Record<string, unknown>>(path, body, 60000);
      setResult({ tool, ...res });
      toast("ok", `${tool} completed.`);
    } catch (err) {
      setError(errorMessage(err));
      setResult(null);
    } finally {
      setBusy(null);
    }
  };

  const eid = selectedEvidence ? Number(selectedEvidence) : undefined;

  const createCase = async () => {
    if (!caseForm.name.trim()) return;
    setCaseSaving(true);
    try {
      const c = await api.post<CaseRow>("/forensics/cases", { name: caseForm.name.trim(), description: caseForm.description, analyst: caseForm.analyst });
      toast("ok", `Case ${c.case_number} created.`);
      setCaseModal(false);
      setCaseForm({ name: "", description: "", analyst: "" });
      await load();
      setSelectedCaseId(c.id);
      setTab("cases");
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setCaseSaving(false);
    }
  };

  const attachToCase = async () => {
    if (!selectedCaseId || !eid) return;
    try {
      await api.post(`/forensics/cases/${selectedCaseId}/evidence`, { evidence_id: eid });
      toast("ok", "Evidence attached to case.");
      await loadCase(selectedCaseId);
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const addCaseNote = async () => {
    if (!selectedCaseId || (!caseNote.title.trim() && !caseNote.content.trim())) return;
    try {
      await api.post(`/forensics/cases/${selectedCaseId}/notes`, caseNote);
      setCaseNote({ title: "", content: "", kind: "note" });
      toast("ok", "Note added.");
      await loadCase(selectedCaseId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const addCaseTimeline = async () => {
    if (!selectedCaseId || !caseTimeline.trim()) return;
    try {
      await api.post(`/forensics/cases/${selectedCaseId}/timeline`, { event: caseTimeline.trim(), detail: "" });
      setCaseTimeline("");
      await loadCase(selectedCaseId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const updateCaseStatus = async () => {
    if (!selectedCaseId) return;
    try {
      await api.put(`/forensics/cases/${selectedCaseId}`, { status: caseStatus });
      toast("ok", "Case status updated.");
      await loadCase(selectedCaseId);
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const exportCase = async () => {
    if (!selectedCaseId) return;
    try {
      const res = await api.post<{ filename: string; path: string }>(`/forensics/cases/${selectedCaseId}/export`, {});
      toast("ok", `Case exported: ${res.filename}`);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const deleteCase = async () => {
    if (!selectedCaseId || !caseDetail) return;
    if (!window.confirm(`Delete case ${caseDetail.case_number}? Evidence files are preserved and detached.`)) return;
    try {
      await api.del(`/forensics/cases/${selectedCaseId}?confirm=true`);
      toast("ok", "Case deleted.");
      setSelectedCaseId(null);
      setCaseDetail(null);
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const pickYara = async () => {
    const p = await choosePath("file");
    if (p) setYaraPath(p);
  };

  const ev = evidence.find((e) => String(e.id) === selectedEvidence);

  return (
    <Section
      title="Digital Forensics"
      description="Offline analysis of files you import: SHA-256 evidence integrity, strings, hex view, image metadata, file comparison, log analysis (auth/syslog, JSON, CSV, EVTX via optional python-evtx) and optional YARA matching. Cases keep a chain-of-custody timeline. Nothing is executed or sent to a network."
      actions={<><Button size="sm" variant="primary" onClick={() => setCaseModal(true)}><FolderPlus size={13} aria-hidden /> New case</Button><Button size="sm" onClick={() => void uploadFile()}><Upload size={13} aria-hidden /> Import evidence</Button></>}
    >
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[380px_1fr]">
        <div className="space-y-4">
          <Card title="Evidence selection">
            <div className="space-y-2">
              <Select
                value={selectedEvidence}
                onChange={(e) => { setSelectedEvidence(e.target.value); setResult(null); }}
                options={[{ value: "", label: evidence.length ? "Select evidence…" : "No evidence in project" }, ...evidence.map((e) => ({ value: String(e.id), label: `#${e.id} ${e.filename} (${formatBytes(e.size)})` }))]}
              />
              {ev && (
                <div className="space-y-1 rounded-md border border-border bg-bg0 p-2 text-[11px] text-muted">
                  <div>SHA-256: <span className="mono break-all text-ink">{ev.sha256}</span></div>
                  <div>Size {formatBytes(ev.size)} · type {ev.mime || "-"} · category {ev.category}</div>
                  <div>Imported {formatDate(ev.created_at)} · source {ev.source || "-"}</div>
                </div>
              )}
            </div>
          </Card>

          <Card title={`Cases (${cases.length})`} bodyClass="p-2">
            {cases.length === 0 ? <EmptyState icon={<Fingerprint size={22} aria-hidden />} title="No cases yet" hint="Create a case to group evidence, notes and a chain-of-custody timeline." /> : (
              <div className="max-h-80 space-y-1 overflow-auto">
                {cases.map((c) => (
                  <button key={c.id} type="button" onClick={() => { setSelectedCaseId(c.id); setTab("cases"); }} className={`w-full rounded-md border p-2 text-left text-xs ${selectedCaseId === c.id ? "border-accent/60 bg-accent/10" : "border-transparent hover:bg-panel2"}`}>
                    <div className="flex items-center gap-2"><span className="mono">{c.case_number}</span><span className="truncate font-medium text-ink">{c.name}</span><Badge tone={c.status === "Closed" ? "neutral" : c.status === "In Review" ? "warn" : "ok"}>{c.status}</Badge></div>
                    <div className="mt-0.5 text-[10px] text-muted">{c.evidence_count ?? 0} evidence · {c.analyst || "unassigned"} · {formatDate(c.created_at)}</div>
                  </button>
                ))}
              </div>
            )}
          </Card>

          <Card title="Compare two evidence files (hash + first difference)">
            <div className="space-y-2">
              <Select value={compareA} onChange={(e) => setCompareA(e.target.value)} options={[{ value: "", label: "File A" }, ...evidence.map((e) => ({ value: String(e.id), label: `#${e.id} ${e.filename}` }))]} />
              <Select value={compareB} onChange={(e) => setCompareB(e.target.value)} options={[{ value: "", label: "File B" }, ...evidence.map((e) => ({ value: String(e.id), label: `#${e.id} ${e.filename}` }))]} />
              <Button onClick={() => void runTool("compare", "/forensics/compare", { a: Number(compareA), b: Number(compareB) })} loading={busy === "compare"} disabled={!compareA || !compareB}>Compare files</Button>
            </div>
          </Card>
        </div>

        <div className="card overflow-hidden">
          <div className="px-4 pt-2">
            <Tabs
              tabs={[{ key: "toolbox", label: "Analysis toolbox" }, { key: "cases", label: "Case workspace" }, { key: "result", label: "Result" }]}
              active={tab}
              onChange={setTab}
            />
          </div>
          <div className="p-4">
            {tab === "toolbox" && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="rounded-md border border-border p-3">
                    <div className="label">Integrity and metadata</div>
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" variant="primary" disabled={!eid} loading={busy === "hashes"} onClick={() => { setTab("result"); void runTool("hashes", "/forensics/hashes", { evidence_id: eid }); }}>Compute MD5/SHA-1/SHA-256</Button>
                      <Button size="sm" disabled={!eid} loading={busy === "image"} onClick={() => { setTab("result"); void runTool("image", "/forensics/image", { evidence_id: eid }); }}>Image metadata</Button>
                    </div>
                    <p className="mt-2 text-[11px] text-muted">Hashes are recomputed from the stored copy and compared with the recorded SHA-256 to detect tampering. Image inspection supports PNG, JPEG, GIF, BMP, TIFF, WebP and EXIF/GPS fields.</p>
                  </div>
                  <div className="rounded-md border border-border p-3">
                    <div className="label">Log analysis</div>
                    <div className="flex flex-wrap gap-2">
                      <Button size="sm" variant="primary" disabled={!eid} loading={busy === "logs"} onClick={() => { setTab("result"); void runTool("logs", "/forensics/logs", { evidence_id: eid }); }}>Analyze log file</Button>
                    </div>
                    <p className="mt-2 text-[11px] text-muted">Auth/syslog-style text, JSON lines and CSV. Flags failed logins, sudo failures, service failures and suspicious patterns. EVTX needs the optional python-evtx package.</p>
                  </div>
                  <div className="rounded-md border border-border p-3">
                    <div className="label">Strings extraction</div>
                    <div className="flex items-end gap-2">
                      <Field label="Minimum length" className="w-28"><Input type="number" min={4} max={16} value={stringsMin} onChange={(e) => setStringsMin(Number(e.target.value) || 4)} /></Field>
                      <Button size="sm" variant="primary" disabled={!eid} loading={busy === "strings"} onClick={() => { setTab("result"); void runTool("strings", "/forensics/strings", { evidence_id: eid, min_len: stringsMin }); }}>Extract strings</Button>
                    </div>
                  </div>
                  <div className="rounded-md border border-border p-3">
                    <div className="label">Hex view</div>
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="Offset" className="w-28"><Input type="number" min={0} value={hexOffset} onChange={(e) => setHexOffset(Number(e.target.value) || 0)} /></Field>
                      <Field label="Length" className="w-24"><Input type="number" min={16} max={4096} value={hexLength} onChange={(e) => setHexLength(Number(e.target.value) || 512)} /></Field>
                      <Button size="sm" variant="primary" disabled={!eid} loading={busy === "hex"} onClick={() => { setTab("result"); void runTool("hex", "/forensics/hex", { evidence_id: eid, offset: hexOffset, length: hexLength }); }}>Read bytes</Button>
                    </div>
                  </div>
                  <div className="rounded-md border border-border p-3 md:col-span-2">
                    <div className="label">YARA rules (optional external engine)</div>
                    <div className="flex flex-wrap items-end gap-2">
                      <Field label="Local YARA rules file" className="min-w-[260px] flex-1"><Input value={yaraPath} onChange={(e) => setYaraPath(e.target.value)} placeholder="C:\\rules\\malware.yar" /></Field>
                      <Button size="sm" onClick={() => void pickYara()}>Browse</Button>
                      <Button size="sm" variant="primary" disabled={!eid || !yaraPath.trim()} loading={busy === "yara"} onClick={() => { setTab("result"); void runTool("yara", "/forensics/yara", { evidence_id: eid, rules_path: yaraPath.trim() }); }}>Run YARA</Button>
                    </div>
                    <p className="mt-2 text-[11px] text-muted">YARA is invoked only on the stored evidence file when yara.exe is installed and its path is configured in Tool Manager. Rules come from a local file you supply.</p>
                  </div>
                </div>
                {error && <ErrorBox message={error} />}
                {busy && <div className="text-xs text-muted">Running {busy}…</div>}
              </div>
            )}

            {tab === "cases" && (
              !caseDetail ? <EmptyState title="Select or create a case" hint="Cases group evidence, analyst notes, hypotheses and an append-only chain-of-custody timeline, and can be exported as JSON." /> : (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="mono text-sm">{caseDetail.case_number}</span>
                        <span className="text-base font-semibold">{caseDetail.name}</span>
                        <Badge tone={caseDetail.status === "Closed" ? "neutral" : caseDetail.status === "In Review" ? "warn" : "ok"}>{caseDetail.status}</Badge>
                      </div>
                      {caseDetail.description && <p className="mt-1 text-xs text-muted">{caseDetail.description}</p>}
                      <div className="mt-1 text-[11px] text-muted">Analyst: {caseDetail.analyst || "unassigned"} · created {formatDate(caseDetail.created_at)}</div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Select className="w-auto py-1 text-xs" value={caseStatus} onChange={(e) => setCaseStatus(e.target.value)} options={CASE_STATUSES.map((s) => ({ value: s, label: s }))} />
                      <Button size="sm" onClick={() => void updateCaseStatus()}>Set status</Button>
                      <Button size="sm" onClick={() => void exportCase()}>Export case JSON</Button>
                      <Button size="sm" variant="danger" onClick={() => void deleteCase()}>Delete</Button>
                    </div>
                  </div>

                  <div className="rounded-md border border-border p-3">
                    <div className="label">Attach evidence to this case</div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="neutral">{ev ? `#${ev.id} ${ev.filename}` : "Select evidence in the left panel"}</Badge>
                      <Button size="sm" variant="primary" disabled={!eid} onClick={() => void attachToCase()}>Attach selected evidence</Button>
                    </div>
                  </div>

                  <div>
                    <div className="label">Case evidence ({caseDetail.evidence?.length ?? 0})</div>
                    {(caseDetail.evidence || []).length === 0 ? <div className="text-xs text-muted">No evidence attached yet.</div> : (
                      <TableWrap>
                        <table className="table-base">
                          <thead><tr><th>ID</th><th>File</th><th>Size</th><th>SHA-256</th><th>Added</th></tr></thead>
                          <tbody>
                            {(caseDetail.evidence || []).map((e) => (
                              <tr key={e.id}><td>{e.id}</td><td>{e.filename}</td><td>{formatBytes(e.size)}</td><td className="mono">{e.sha256.slice(0, 28)}…</td><td className="text-[11px] text-muted">{formatDate(e.created_at)}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      </TableWrap>
                    )}
                  </div>

                  <div className="grid grid-cols-1 gap-4 xl:grid-cols-[340px_1fr]">
                    <div className="space-y-3 rounded-md border border-border p-3">
                      <div className="label">Add analyst note / hypothesis / finding</div>
                      <Field label="Kind"><Select value={caseNote.kind} onChange={(e) => setCaseNote({ ...caseNote, kind: e.target.value as "note" | "hypothesis" | "finding" })} options={[{ value: "note", label: "Note" }, { value: "hypothesis", label: "Hypothesis" }, { value: "finding", label: "Finding" }]} /></Field>
                      <Field label="Title"><Input value={caseNote.title} onChange={(e) => setCaseNote({ ...caseNote, title: e.target.value })} /></Field>
                      <Field label="Content"><textarea className="input min-h-20" value={caseNote.content} onChange={(e) => setCaseNote({ ...caseNote, content: e.target.value })} /></Field>
                      <Button size="sm" variant="primary" onClick={() => void addCaseNote()}>Save note</Button>
                    </div>
                    <div className="max-h-64 space-y-2 overflow-auto">
                      {(caseDetail.notes || []).length === 0 ? <div className="text-xs text-muted">No notes yet.</div> : (caseDetail.notes || []).map((n) => (
                        <div key={n.id} className="rounded-md border border-border bg-bg0 p-2.5 text-xs">
                          <div className="flex flex-wrap items-center gap-2"><Badge tone={n.kind === "finding" ? "ok" : n.kind === "hypothesis" ? "warn" : "neutral"}>{n.kind}</Badge><span className="font-medium text-ink">{n.title || "(untitled)"}</span><span className="ml-auto text-[10px] text-muted">{formatDate(n.created_at)}</span></div>
                          <p className="mt-1 whitespace-pre-wrap">{n.content}</p>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <div className="label">Chain-of-custody timeline</div>
                    <div className="mb-2 flex flex-wrap gap-2">
                      <Input className="max-w-[360px]" value={caseTimeline} onChange={(e) => setCaseTimeline(e.target.value)} placeholder="Add timeline event (e.g. received USB image, verified hash)" />
                      <Button size="sm" onClick={() => void addCaseTimeline()} disabled={!caseTimeline.trim()}><Plus size={12} aria-hidden /> Add event</Button>
                    </div>
                    <div className="max-h-64 space-y-1 overflow-auto">
                      {(caseDetail.timeline || []).length === 0 ? <div className="text-xs text-muted">No timeline entries yet.</div> : (caseDetail.timeline || []).map((t) => (
                        <div key={t.id} className="flex gap-3 rounded-md border border-border bg-bg0 p-2 text-xs">
                          <span className="shrink-0 text-muted">{formatDate(t.ts)}</span>
                          <span>{t.event}{t.detail ? <span className="text-muted"> — {t.detail}</span> : null}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )
            )}

            {tab === "result" && (
              <div className="space-y-3">
                {!result ? <EmptyState title="No tool result yet" hint="Pick a tool in the Analysis toolbox tab and run it on the selected evidence." /> : (
                  <>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <Badge tone="accent">{String(result.tool)}</Badge>
                      {result.filename ? <span className="mono text-muted">{String(result.filename)}</span> : null}
                      {result.matches_record !== undefined && <Badge tone={result.matches_record ? "ok" : "danger"}>{result.matches_record ? "integrity: recorded SHA-256 matches" : "integrity: MISMATCH — stored file differs from recorded hash"}</Badge>}
                      {result.identical !== undefined && <Badge tone={result.identical ? "ok" : "warn"}>{result.identical ? "files are identical" : "files differ"}</Badge>}
                      {result.first_difference_offset !== undefined && result.first_difference_offset !== null && <Badge tone="neutral">first difference at offset {String(result.first_difference_offset)}</Badge>}
                    </div>

                    {result.tool === "hashes" && (
                      <TableWrap>
                        <table className="table-base">
                          <thead><tr><th>Algorithm</th><th>Value</th></tr></thead>
                          <tbody>
                            {["md5", "sha1", "sha256", "sha512"].map((k) => <tr key={k}><td className="uppercase">{k}</td><td className="mono break-all">{String(result[k] ?? "-")}</td></tr>)}
                            <tr><td>Recorded SHA-256</td><td className="mono break-all">{String(result.recorded_sha256 ?? "-")}</td></tr>
                          </tbody>
                        </table>
                      </TableWrap>
                    )}

                    {result.tool === "strings" && (
                      <CodeBlock className="max-h-[520px]">{Array.isArray(result.strings) ? (result.strings as string[]).join("\n") || "(no printable strings found)" : "-"}</CodeBlock>
                    )}

                    {result.tool === "hex" && (
                      <>
                        <div className="text-xs text-muted">Offset {String(result.offset)} · length {String(result.length)}</div>
                        <CodeBlock className="max-h-[520px]">{String(result.hex ?? "")}</CodeBlock>
                      </>
                    )}

                    {result.tool === "image" && (
                      <div className="space-y-3 text-xs">
                        {result.available ? (
                          <>
                            <div className="flex flex-wrap gap-2">
                              <Badge tone="ok">{String(result.format)}</Badge>
                              <Badge tone="neutral">{String(result.width)} × {String(result.height)}</Badge>
                              <Badge tone="neutral">mode {String(result.mode)}</Badge>
                            </div>
                            <div><div className="label">Metadata</div><CodeBlock className="max-h-80">{JSON.stringify({ exif: result.exif ?? {}, info: result.info ?? {}, gps: result.gps ?? null }, null, 2)}</CodeBlock></div>
                          </>
                        ) : <ErrorBox message={String(result.error || result.note || "Image format not supported or file is not an image.")} />}
                      </div>
                    )}

                    {result.tool === "compare" && (
                      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                        {(["a", "b"] as const).map((side) => {
                          const s = (result[side] || {}) as Record<string, unknown>;
                          return (
                            <div key={side} className="rounded-md border border-border bg-bg0 p-3 text-xs">
                              <div className="label">{side.toUpperCase()}: #{String(s.evidence_id)} {String(s.filename)}</div>
                              <div className="mono break-all">SHA-256 {String(s.sha256)}</div>
                              <div className="mono break-all">MD5 {String(s.md5)}</div>
                              <div className="text-muted">{formatBytes(Number(s.size))}</div>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {result.tool === "logs" && (
                      <div className="space-y-3 text-xs">
                        <div className="flex flex-wrap gap-2">
                          <Badge tone={result.supported ? "ok" : "warn"}>{String(result.format)}</Badge>
                          <Badge tone="neutral">{String(result.line_count ?? 0)} lines</Badge>
                          <Badge tone="neutral">{String(result.timestamped ?? 0)} timestamped</Badge>
                          <Badge tone={Array.isArray(result.suspicious) && result.suspicious.length > 0 ? "danger" : "neutral"}>{Array.isArray(result.suspicious) ? result.suspicious.length : 0} suspicious indicators</Badge>
                        </div>
                        {!!result.note && <div className="text-warn">{String(result.note)}</div>}
                        {Array.isArray(result.suspicious) && result.suspicious.length > 0 && (
                          <div>
                            <div className="label">Suspicious indicators</div>
                            <TableWrap>
                              <table className="table-base">
                                <thead><tr><th>Line</th><th>Time</th><th>Indicator</th><th>Excerpt</th></tr></thead>
                                <tbody>{(result.suspicious as { line: number; timestamp?: string; indicator: string; excerpt: string }[]).map((s, i) => <tr key={i}><td>{s.line}</td><td className="text-[11px] text-muted">{s.timestamp || "-"}</td><td><Badge tone="danger">{s.indicator}</Badge></td><td className="mono max-w-[420px] break-all text-[11px]">{s.excerpt}</td></tr>)}</tbody>
                              </table>
                            </TableWrap>
                          </div>
                        )}
                        {!!result.top_timestamps && typeof result.top_timestamps === "object" && Object.keys(result.top_timestamps as object).length > 0 && (
                          <div>
                            <div className="label">Activity by hour (top buckets)</div>
                            <div className="flex flex-wrap gap-1.5">{Object.entries(result.top_timestamps as Record<string, number>).map(([k, v]) => <Badge key={k} tone="info">{k}: {v}</Badge>)}</div>
                          </div>
                        )}
                        {Array.isArray(result.events) && result.events.length > 0 && (
                          <details>
                            <summary className="cursor-pointer text-accent">Parsed events ({String((result.events as unknown[]).length)})</summary>
                            <TableWrap className="mt-2">
                              <table className="table-base">
                                <thead><tr><th>Line</th><th>Timestamp</th><th>Text</th></tr></thead>
                                <tbody>{(result.events as { line: number; timestamp?: string; text: string }[]).slice(0, 300).map((e, i) => <tr key={i}><td>{e.line}</td><td className="text-[11px] text-muted">{e.timestamp || "-"}</td><td className="mono break-all text-[11px]">{e.text}</td></tr>)}</tbody>
                              </table>
                            </TableWrap>
                          </details>
                        )}
                      </div>
                    )}

                    {result.tool === "yara" && (
                      <div className="space-y-2 text-xs">
                        <div className="flex flex-wrap gap-2">
                          <Badge tone={Array.isArray(result.matches) && result.matches.length > 0 ? "danger" : "ok"}>{Array.isArray(result.matches) ? result.matches.length : 0} rule match(es)</Badge>
                          <Badge tone="neutral">engine: {String(result.engine || "yara")}</Badge>
                        </div>
                        {!!result.note && <div className="text-muted">{String(result.note)}</div>}
                        <CodeBlock className="max-h-80">{JSON.stringify(result.matches ?? [], null, 2)}</CodeBlock>
                      </div>
                    )}

                    <details>
                      <summary className="cursor-pointer text-xs text-accent">Raw result JSON</summary>
                      <CodeBlock className="mt-2 max-h-80">{JSON.stringify(result, null, 2)}</CodeBlock>
                    </details>
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      <Modal
        open={caseModal}
        title="New forensics case"
        onClose={() => setCaseModal(false)}
        footer={<><Button onClick={() => setCaseModal(false)}>Cancel</Button><Button variant="primary" loading={caseSaving} disabled={!caseForm.name.trim()} onClick={() => void createCase()}>Create case</Button></>}
      >
        <div className="space-y-3">
          <Field label="Case name *"><Input value={caseForm.name} onChange={(e) => setCaseForm({ ...caseForm, name: e.target.value })} placeholder="Workstation intrusion review" /></Field>
          <Field label="Description"><textarea className="input min-h-20" value={caseForm.description} onChange={(e) => setCaseForm({ ...caseForm, description: e.target.value })} /></Field>
          <Field label="Analyst"><Input value={caseForm.analyst} onChange={(e) => setCaseForm({ ...caseForm, analyst: e.target.value })} /></Field>
          <p className="text-[11px] text-muted">A case number is assigned automatically (e.g. CASE-2026-0001) and recorded in the chain-of-custody timeline.</p>
        </div>
      </Modal>
    </Section>
  );
}
