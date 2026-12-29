import { useCallback, useEffect, useState } from "react";
import { Flag, Plus, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import { pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import type { EvidenceItem } from "../types";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Modal, Section, Select, TableWrap, Tabs } from "../components/ui";

interface Challenge {
  id: number;
  name: string;
  description: string;
  category: string;
  difficulty: string;
  target: string;
  scope: string;
  status: string;
  notes: string;
  tags: string;
  flag_regex: string;
  evidence_count?: number;
  created_at?: string | null;
}

interface Overview {
  challenge: Challenge;
  evidence: EvidenceItem[];
  notes: { id: number; title: string; content: string; kind: string; status: string; created_at: string | null }[];
  timeline: { id: number; ts: string | null; event: string; detail: string }[];
  flag_candidates: FlagCandidate[];
}

interface FlagCandidate {
  value: string;
  evidence_id: number;
  filename: string;
  context: string;
  line: number;
  state: string;
}

const CATEGORIES = ["Web", "Cryptography", "Forensics", "Reverse Engineering", "Pwn", "Miscellaneous", "OSINT"];
const DIFFICULTIES = ["Easy", "Medium", "Hard", "Insane"];
const STATUSES = ["Open", "In Progress", "Stuck", "Solved"];

const EMPTY_FORM = { name: "", description: "", category: "Web", difficulty: "Medium", target: "", scope: "", tags: "", flag_regex: "", status: "Open" };

export default function CtfAssistant() {
  const toast = useAppStore((s) => s.toast);
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [tab, setTab] = useState("overview");
  const [error, setError] = useState("");
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Challenge | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState({ title: "", content: "", kind: "note" });
  const [timelineEvent, setTimelineEvent] = useState("");
  const [scanNote, setScanNote] = useState("");
  const [flagValue, setFlagValue] = useState("");
  const [flagNote, setFlagNote] = useState("");
  const [scanBusy, setScanBusy] = useState(false);

  const loadList = useCallback(async () => {
    try {
      setChallenges(await api.get<Challenge[]>(`/ctf/challenges${query ? `?q=${encodeURIComponent(query)}` : ""}`));
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [query]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  const loadOverview = useCallback(async (id: number) => {
    try {
      setOverview(await api.get<Overview>(`/ctf/challenges/${id}/overview`));
    } catch (err) {
      toast("err", errorMessage(err));
    }
  }, [toast]);

  useEffect(() => {
    if (selectedId) void loadOverview(selectedId);
    else setOverview(null);
  }, [selectedId, loadOverview]);

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
    setModalOpen(true);
  };

  const openEdit = (c: Challenge) => {
    setEditing(c);
    setForm({ name: c.name, description: c.description, category: c.category, difficulty: c.difficulty, target: c.target, scope: c.scope, tags: c.tags, flag_regex: c.flag_regex, status: c.status });
    setModalOpen(true);
  };

  const saveChallenge = async () => {
    if (!form.name.trim()) return;
    setSaving(true);
    try {
      if (editing) {
        await api.put(`/ctf/challenges/${editing.id}`, form);
        toast("ok", "Challenge updated.");
      } else {
        const c = await api.post<Challenge>("/ctf/challenges", form);
        setSelectedId(c.id);
        toast("ok", "Challenge created.");
      }
      setModalOpen(false);
      await loadList();
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const deleteChallenge = async () => {
    if (!editing) return;
    if (!window.confirm(`Delete challenge "${editing.name}"? Attached files stay in the evidence library but are detached. This cannot be undone.`)) return;
    try {
      await api.del(`/ctf/challenges/${editing.id}?confirm=true`);
      toast("ok", "Challenge deleted.");
      setModalOpen(false);
      if (selectedId === editing.id) setSelectedId(null);
      await loadList();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const uploadEvidence = async () => {
    if (!selectedId) return;
    setBusy(true);
    try {
      const file = await pickLocalFile();
      if (!file) return;
      const ev = await uploadEvidenceFile(file, { challenge_id: selectedId, category: "CTF challenge file" });
      toast("ok", `Attached ${ev.filename} (SHA-256 recorded).`);
      await loadOverview(selectedId);
      await loadList();
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const scanFlags = async () => {
    if (!selectedId) return;
    setScanBusy(true);
    setScanNote("");
    try {
      const res = await api.post<{ candidates: FlagCandidate[]; note: string }>(`/ctf/challenges/${selectedId}/scan-flags`, {});
      setScanNote(res.note);
      toast("ok", `${res.candidates.length} candidate(s) found.`);
      await loadOverview(selectedId);
      setTab("flags");
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setScanBusy(false);
    }
  };

  const confirmFlag = async (value: string, evidenceId?: number) => {
    if (!selectedId || !value.trim()) return;
    try {
      await api.post(`/ctf/challenges/${selectedId}/confirm-flag`, { value: value.trim(), evidence_id: evidenceId, note: flagNote.trim() || undefined });
      toast("ok", "Flag confirmed and challenge marked Solved.");
      setFlagValue("");
      setFlagNote("");
      await loadOverview(selectedId);
      await loadList();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const addNote = async () => {
    if (!selectedId || (!note.title.trim() && !note.content.trim())) return;
    try {
      await api.post(`/ctf/challenges/${selectedId}/notes`, note);
      setNote({ title: "", content: "", kind: note.kind });
      toast("ok", "Note saved.");
      await loadOverview(selectedId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const addTimeline = async () => {
    if (!selectedId || !timelineEvent.trim()) return;
    try {
      await api.post(`/ctf/challenges/${selectedId}/timeline`, { event: timelineEvent.trim(), detail: "" });
      setTimelineEvent("");
      await loadOverview(selectedId);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const c = overview?.challenge;

  return (
    <Section
      title="CTF Assistant"
      description="Workspace for authorised CTF challenges and training labs: challenge board, file analysis, note taking, timeline, flag-candidate search and write-up material. ZENIQ never attacks a remote CTF target; all actions are local analysis of files you supply."
      actions={<Button variant="primary" size="sm" onClick={openCreate}><Plus size={13} aria-hidden /> New challenge</Button>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[340px_1fr]">
        <Card title={`Challenges (${challenges.length})`} actions={<Input className="max-w-[150px] py-1 text-xs" placeholder="Search…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search challenges" />} bodyClass="p-2">
          {challenges.length === 0 ? <EmptyState icon={<Flag size={24} aria-hidden />} title="No challenges yet" hint="Create a challenge to track files, notes, hypotheses and flag checks." /> : (
            <div className="max-h-[620px] space-y-1 overflow-auto">
              {challenges.map((ch) => (
                <button key={ch.id} type="button" onClick={() => { setSelectedId(ch.id); setTab("overview"); }} className={`w-full rounded-md border p-2 text-left text-xs ${selectedId === ch.id ? "border-accent/60 bg-accent/10" : "border-transparent hover:bg-panel2"}`}>
                  <div className="flex items-center gap-2">
                    <span className="truncate font-medium text-ink">{ch.name}</span>
                    <Badge tone={ch.status === "Solved" ? "ok" : ch.status === "Stuck" ? "danger" : ch.status === "In Progress" ? "warn" : "neutral"}>{ch.status}</Badge>
                  </div>
                  <div className="mt-1 text-[10px] text-muted">{ch.category} · {ch.difficulty} · {ch.evidence_count ?? 0} file(s)</div>
                </button>
              ))}
            </div>
          )}
        </Card>

        <div>
          {!c || !overview ? (
            <Card><EmptyState icon={<Flag size={26} aria-hidden />} title="Select or create a challenge" hint="Attach files, inspect them with Forensics / Network / HTTP tools, and track hypotheses here." /></Card>
          ) : (
            <div className="space-y-4">
              <Card
                title={<span className="flex flex-wrap items-center gap-2">{c.name}<Badge tone={c.status === "Solved" ? "ok" : c.status === "Stuck" ? "danger" : c.status === "In Progress" ? "warn" : "neutral"}>{c.status}</Badge><Badge tone="neutral">{c.category}</Badge><Badge tone="neutral">{c.difficulty}</Badge></span>}
                actions={<><Button size="sm" onClick={() => openEdit(c)}>Edit</Button><Button size="sm" variant="danger" onClick={() => openEdit(c)}>Delete</Button></>}
              >
                {c.description && <p className="whitespace-pre-wrap text-sm">{c.description}</p>}
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                  {c.target && <span>Target: <span className="mono text-ink">{c.target}</span></span>}
                  {c.scope && <span>Scope: {c.scope}</span>}
                  {c.tags && <span>Tags: {c.tags}</span>}
                  <span>Flag regex: <span className="mono">{c.flag_regex || "default patterns"}</span></span>
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  <Button onClick={() => void uploadEvidence()} loading={busy}><Upload size={13} aria-hidden /> Attach file</Button>
                  <Button variant="primary" onClick={() => void scanFlags()} loading={scanBusy}><Flag size={13} aria-hidden /> Search flag candidates</Button>
                </div>
                {scanNote && <div className="mt-2 text-xs text-warn">{scanNote}</div>}
              </Card>

              <div className="card overflow-hidden">
                <div className="px-4 pt-2">
                  <Tabs
                    tabs={[
                      { key: "overview", label: `Files (${overview.evidence.length})` },
                      { key: "flags", label: `Flag candidates (${overview.flag_candidates.length})` },
                      { key: "notes", label: `Notes & hypotheses (${overview.notes.length})` },
                      { key: "timeline", label: `Timeline (${overview.timeline.length})` },
                    ]}
                    active={tab}
                    onChange={setTab}
                  />
                </div>
                <div className="space-y-4 p-4">
                  {tab === "overview" && (
                    <>
                      {overview.evidence.length === 0 ? <EmptyState title="No files attached" hint="Attach challenge files (archives, images, PCAPs, logs, source) to analyse them with hashes, strings, hex, image, log and network tools." /> : (
                        <TableWrap>
                          <table className="table-base">
                            <thead><tr><th>ID</th><th>File</th><th>Size</th><th>SHA-256</th><th>Added</th></tr></thead>
                            <tbody>
                              {overview.evidence.map((ev) => (
                                <tr key={ev.id}><td>{ev.id}</td><td>{ev.filename}</td><td>{formatBytes(ev.size)}</td><td className="mono">{ev.sha256.slice(0, 24)}…</td><td className="text-[11px] text-muted">{formatDate(ev.created_at)}</td></tr>
                              ))}
                            </tbody>
                          </table>
                        </TableWrap>
                      )}
                      <p className="text-[11px] text-muted">Tip: use Forensics for hashes, strings, hex, image metadata, log analysis and file comparison. Use Network Analysis for PCAP files. Files stay in the shared evidence library.</p>
                    </>
                  )}

                  {tab === "flags" && (
                    <>
                      <div className="rounded-md border border-border bg-bg0 p-3">
                        <div className="label">Confirm a flag (analyst validated)</div>
                        <div className="flex flex-wrap items-end gap-2">
                          <Field label="Flag value" className="min-w-[240px] flex-1"><Input value={flagValue} onChange={(e) => setFlagValue(e.target.value)} placeholder="flag{...}" /></Field>
                          <Field label="Confirmation note (optional)" className="min-w-[200px] flex-1"><Input value={flagNote} onChange={(e) => setFlagNote(e.target.value)} /></Field>
                          <Button variant="primary" disabled={!flagValue.trim()} onClick={() => void confirmFlag(flagValue)}>Confirm flag</Button>
                        </div>
                      </div>
                      {overview.flag_candidates.length === 0 ? <EmptyState title="No candidates yet" hint="Click 'Search flag candidates' to scan the attached files with the challenge regex (or default CTF flag patterns). Candidates are unverified." /> : (
                        <TableWrap>
                          <table className="table-base">
                            <thead><tr><th>Candidate</th><th>Source</th><th>Context</th><th>State</th><th /></tr></thead>
                            <tbody>
                              {overview.flag_candidates.map((f, i) => (
                                <tr key={`${f.value}-${i}`}>
                                  <td className="mono break-all">{f.value}</td>
                                  <td className="text-xs text-muted">{f.filename}:{f.line}</td>
                                  <td className="mono max-w-[220px] truncate text-xs text-muted">{f.context}</td>
                                  <td><Badge tone="warn">{f.state}</Badge></td>
                                  <td><Button size="sm" onClick={() => void confirmFlag(f.value, f.evidence_id)}>Confirm</Button></td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </TableWrap>
                      )}
                    </>
                  )}

                  {tab === "notes" && (
                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-[320px_1fr]">
                      <div className="space-y-2 rounded-md border border-border p-3">
                        <div className="label">Add note / hypothesis / finding</div>
                        <Field label="Kind"><Select value={note.kind} onChange={(e) => setNote({ ...note, kind: e.target.value })} options={[{ value: "note", label: "Note" }, { value: "hypothesis", label: "Hypothesis" }, { value: "finding", label: "Finding" }]} /></Field>
                        <Field label="Title"><Input value={note.title} onChange={(e) => setNote({ ...note, title: e.target.value })} /></Field>
                        <Field label="Content"><textarea className="input min-h-24" value={note.content} onChange={(e) => setNote({ ...note, content: e.target.value })} /></Field>
                        <Button variant="primary" size="sm" onClick={() => void addNote()}>Save note</Button>
                      </div>
                      <div className="max-h-[460px] space-y-2 overflow-auto">
                        {overview.notes.length === 0 ? <div className="text-xs text-muted">No notes yet.</div> : overview.notes.map((n) => (
                          <div key={n.id} className="rounded-md border border-border bg-bg0 p-3 text-xs">
                            <div className="flex flex-wrap items-center gap-2"><Badge tone={n.kind === "finding" ? "ok" : n.kind === "hypothesis" ? "warn" : "neutral"}>{n.kind}</Badge><span className="font-medium text-ink">{n.title || "(untitled)"}</span><Badge tone="neutral">{n.status}</Badge><span className="ml-auto text-[10px] text-muted">{formatDate(n.created_at)}</span></div>
                            <p className="mt-1 whitespace-pre-wrap">{n.content}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {tab === "timeline" && (
                    <>
                      <div className="flex flex-wrap gap-2">
                        <Input className="max-w-[360px]" value={timelineEvent} onChange={(e) => setTimelineEvent(e.target.value)} placeholder="Add timeline event (e.g. decoded Base64 layer 2)" />
                        <Button onClick={() => void addTimeline()} disabled={!timelineEvent.trim()}>Add event</Button>
                      </div>
                      {overview.timeline.length === 0 ? <div className="text-xs text-muted">No timeline entries yet.</div> : (
                        <div className="space-y-1.5">
                          {overview.timeline.map((t) => (
                            <div key={t.id} className="flex gap-3 rounded-md border border-border bg-bg0 p-2 text-xs">
                              <span className="shrink-0 text-muted">{formatDate(t.ts)}</span>
                              <span>{t.event}{t.detail ? <span className="text-muted"> — {t.detail}</span> : null}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      <CodeBlock className="max-h-40">{overview.timeline.map((t) => `${t.ts || ""}  ${t.event}${t.detail ? ` — ${t.detail}` : ""}`).join("\n") || "Timeline preview"}</CodeBlock>
                    </>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      <Modal
        open={modalOpen}
        title={editing ? `Edit challenge: ${editing.name}` : "New challenge"}
        onClose={() => setModalOpen(false)}
        wide
        footer={<>{editing && <Button variant="danger" onClick={() => void deleteChallenge()}>Delete challenge</Button>}<Button onClick={() => setModalOpen(false)}>Cancel</Button><Button variant="primary" loading={saving} disabled={!form.name.trim()} onClick={() => void saveChallenge()}>{editing ? "Save changes" : "Create challenge"}</Button></>}
      >
        <div className="space-y-3">
          <Field label="Name *"><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
          <Field label="Description / objective"><textarea className="input min-h-20" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
          <div className="grid grid-cols-3 gap-3">
            <Field label="Category"><Select value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} options={CATEGORIES.map((x) => ({ value: x, label: x }))} /></Field>
            <Field label="Difficulty"><Select value={form.difficulty} onChange={(e) => setForm({ ...form, difficulty: e.target.value })} options={DIFFICULTIES.map((x) => ({ value: x, label: x }))} /></Field>
            <Field label="Status"><Select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })} options={STATUSES.map((x) => ({ value: x, label: x }))} /></Field>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Provided target / host (optional)" hint="Informational only. CTF targets are never contacted by ZENIQ."><Input value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} placeholder="ctf.example.local" /></Field>
            <Field label="Scope / rules"><Input value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value })} placeholder="Local files only" /></Field>
            <Field label="Tags"><Input value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} placeholder="forensics, base64" /></Field>
            <Field label="Custom flag regex (optional)"><Input value={form.flag_regex} onChange={(e) => setForm({ ...form, flag_regex: e.target.value })} placeholder="flag\\{[^}]+\\}" /></Field>
          </div>
        </div>
      </Modal>
    </Section>
  );
}
