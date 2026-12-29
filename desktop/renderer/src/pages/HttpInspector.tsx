import { useCallback, useEffect, useState } from "react";
import { Braces, Send, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDate, prettyJson } from "../lib/format";
import { pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import type { EvidenceItem } from "../types";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Section, Select, Spinner, TableWrap, Tabs } from "../components/ui";

interface HistoryRow {
  id: number;
  method: string;
  url: string;
  status: number | null;
  content_type: string;
  duration_ms: number | null;
  source: string;
  notes: string;
  created_at: string | null;
}

interface HistoryDetail extends HistoryRow {
  req_headers: Record<string, string>;
  req_body: string;
  resp_headers: Record<string, string>;
  resp_body: string;
}

interface FixtureResponse {
  mode: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  duration_ms: number;
  note: string;
}

export default function HttpInspector() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState("");
  const [history, setHistory] = useState<HistoryRow[]>([]);
  const [active, setActive] = useState<HistoryDetail | null>(null);
  const [tab, setTab] = useState("response");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [query, setQuery] = useState("");
  const [notes, setNotes] = useState("");
  const [method, setMethod] = useState("GET");
  const [fixtureUrl, setFixtureUrl] = useState("http://127.0.0.1:8765/api/system/health");
  const [fixtureHeaders, setFixtureHeaders] = useState('{"Accept": "application/json"}');
  const [fixtureBody, setFixtureBody] = useState("");
  const [fixtureResult, setFixtureResult] = useState<FixtureResponse | null>(null);
  const [fixtureError, setFixtureError] = useState("");
  const [fixtureBusy, setFixtureBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [ev, hist] = await Promise.all([
        api.get<EvidenceItem[]>(currentProjectId ? `/evidence?project_id=${currentProjectId}` : "/evidence"),
        api.get<HistoryRow[]>(`/http/history${currentProjectId ? `?project_id=${currentProjectId}` : ""}${query ? `${currentProjectId ? "&" : "?"}q=${encodeURIComponent(query)}` : ""}`),
      ]);
      setEvidence(ev);
      setHistory(hist);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [currentProjectId, query]);

  useEffect(() => {
    void load();
  }, [load]);

  const uploadFile = async () => {
    const file = await pickLocalFile(".har,.txt,.http,.json");
    if (!file) return;
    try {
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category: "HTTP record" });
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
      const res = await api.post<{ format: string; imported: number }>("/http/import", { evidence_id: Number(selectedEvidence), project_id: currentProjectId });
      toast("ok", `Parsed ${res.imported} HTTP record(s) from ${res.format}. Secrets are redacted in stored headers and bodies.`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setImporting(false);
    }
  };

  const openItem = async (id: number) => {
    setLoading(true);
    try {
      const detail = await api.get<HistoryDetail>(`/http/history/${id}`);
      setActive(detail);
      setNotes(detail.notes || "");
      setTab("response");
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  const saveNotes = async () => {
    if (!active) return;
    try {
      await api.patch(`/http/history/${active.id}`, { notes });
      toast("ok", "Note saved.");
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const removeItem = async () => {
    if (!active) return;
    try {
      await api.del(`/http/history/${active.id}`);
      setActive(null);
      toast("ok", "Record removed from history.");
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const sendFixture = async () => {
    setFixtureBusy(true);
    setFixtureError("");
    setFixtureResult(null);
    try {
      let headers: Record<string, string> = {};
      if (fixtureHeaders.trim()) {
        headers = JSON.parse(fixtureHeaders);
      }
      const res = await api.post<FixtureResponse>("/http/local-fixture", { method, url: fixtureUrl.trim(), headers, body: fixtureBody });
      setFixtureResult(res);
    } catch (err) {
      setFixtureError(errorMessage(err));
    } finally {
      setFixtureBusy(false);
    }
  };

  return (
    <Section
      title="HTTP Inspector"
      description="Import user-exported HAR or raw HTTP records as evidence. Review requests, responses, headers and cookies with secrets redacted. The local fixture sender only talks to loopback mock servers."
      actions={<Button size="sm" onClick={() => void uploadFile()}><Upload size={13} aria-hidden /> Import HAR / raw HTTP file</Button>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[420px_1fr]">
        <div className="space-y-4">
          <Card title="Evidence import">
            <div className="space-y-2">
              <Select
                value={selectedEvidence}
                onChange={(e) => setSelectedEvidence(e.target.value)}
                options={[{ value: "", label: evidence.length ? "Select evidence (HAR or raw HTTP)…" : "No evidence in project" }, ...evidence.map((ev) => ({ value: String(ev.id), label: `${ev.filename} (${formatBytes(ev.size)})` }))]}
              />
              <Button variant="primary" onClick={() => void importSelected()} loading={importing} disabled={!selectedEvidence}>Parse HTTP records</Button>
              <p className="text-[11px] text-muted">Burp Suite Community: export saved items as HAR or raw HTTP, then import here. OWASP ZAP: export a HAR or use the ZAP JSON importer in the Vulnerability Lab. ZENIQ does not automate proxy interception, external replay or request mutation.</p>
            </div>
          </Card>

          <Card title="Local fixture request (loopback only)" actions={<Badge tone="info">isolated</Badge>}>
            <div className="space-y-2">
              <div className="grid grid-cols-[110px_1fr] gap-2">
                <Field label="Method">
                  <Select value={method} onChange={(e) => setMethod(e.target.value)} options={["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => ({ value: m, label: m }))} />
                </Field>
                <Field label="Loopback fixture URL"><Input value={fixtureUrl} onChange={(e) => setFixtureUrl(e.target.value)} /></Field>
              </div>
              <Field label="Headers (JSON)" hint="Cookie, Authorization and Host headers are stripped before sending.">
                <textarea className="input mono min-h-16" value={fixtureHeaders} onChange={(e) => setFixtureHeaders(e.target.value)} />
              </Field>
              <Field label="Body"><textarea className="input mono min-h-14" value={fixtureBody} onChange={(e) => setFixtureBody(e.target.value)} /></Field>
              <Button variant="primary" onClick={() => void sendFixture()} loading={fixtureBusy}><Send size={13} aria-hidden /> Send to local fixture</Button>
              {fixtureError && <ErrorBox message={fixtureError} />}
              {fixtureResult && (
                <div className="space-y-2 text-xs">
                  <div className="flex flex-wrap gap-2"><Badge tone="ok">HTTP {fixtureResult.status}</Badge><Badge tone="neutral">{fixtureResult.duration_ms} ms</Badge><Badge tone="info">loopback only</Badge></div>
                  <CodeBlock className="max-h-40">{fixtureResult.body.slice(0, 4000)}</CodeBlock>
                  <div className="text-muted">{fixtureResult.note}</div>
                </div>
              )}
            </div>
          </Card>

          <Card title={`History (${history.length})`} actions={<Input className="max-w-[180px] py-1 text-xs" placeholder="Filter URL…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Filter HTTP history" />} bodyClass="p-2">
            {history.length === 0 ? <EmptyState title="No HTTP records" hint="Import a HAR or raw HTTP file to begin." /> : (
              <div className="max-h-[420px] space-y-1 overflow-auto">
                {history.map((h) => (
                  <button key={h.id} type="button" onClick={() => void openItem(h.id)} className={`w-full rounded-md border p-2 text-left text-xs transition-colors ${active?.id === h.id ? "border-accent/60 bg-accent/10" : "border-transparent hover:bg-panel2"}`}>
                    <div className="flex items-center gap-2">
                      <Badge tone="neutral">{h.method}</Badge>
                      <Badge tone={h.status && h.status < 400 ? "ok" : h.status ? "warn" : "neutral"}>{h.status ?? "no response"}</Badge>
                      <span className="ml-auto text-[10px] text-muted">{formatDate(h.created_at)}</span>
                    </div>
                    <div className="mono mt-1 truncate">{h.url}</div>
                    <div className="text-[10px] text-muted">{h.content_type || "-"} · {h.source}</div>
                  </button>
                ))}
              </div>
            )}
          </Card>
        </div>

        <div>
          {loading ? <Spinner /> : !active ? (
            <Card><EmptyState icon={<Braces size={26} aria-hidden />} title="Select an HTTP record" hint="Request and response details, redacted cookies, notes and comparison appear here." /></Card>
          ) : (
            <Card
              title={<span className="flex flex-wrap items-center gap-2"><Badge tone="neutral">{active.method}</Badge><span className="mono max-w-[520px] truncate text-xs">{active.url}</span><Badge tone={active.status && active.status < 400 ? "ok" : "warn"}>{active.status ?? "no response"}</Badge></span>}
              actions={<Button size="sm" variant="danger" onClick={() => void removeItem()}>Remove</Button>}
              bodyClass="p-0"
            >
              <div className="px-4 pt-2">
                <Tabs
                  tabs={[
                    { key: "response", label: "Response" },
                    { key: "request", label: "Request" },
                    { key: "headers", label: "Headers" },
                    { key: "raw", label: "Raw message" },
                  ]}
                  active={tab}
                  onChange={setTab}
                />
              </div>
              <div className="space-y-4 p-4">
                {tab === "response" && (
                  <>
                    <div className="flex flex-wrap gap-2 text-xs">
                      <Badge tone="neutral">{active.content_type || "unknown content type"}</Badge>
                      {active.duration_ms !== null && <Badge tone="neutral">{active.duration_ms} ms</Badge>}
                      <Badge tone="neutral">body {formatBytes(active.resp_body.length)}</Badge>
                    </div>
                    <CodeBlock className="max-h-[520px]">{active.resp_body || "(empty response body)"}</CodeBlock>
                  </>
                )}
                {tab === "request" && (
                  <>
                    <div className="label">Request body (redacted)</div>
                    <CodeBlock className="max-h-[520px]">{active.req_body || "(no request body)"}</CodeBlock>
                  </>
                )}
                {tab === "headers" && (
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <div>
                      <div className="label">Request headers (redacted)</div>
                      <TableWrap>
                        <table className="table-base"><thead><tr><th>Header</th><th>Value</th></tr></thead>
                          <tbody>{Object.entries(active.req_headers).map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td className="mono break-all">{v}</td></tr>)}</tbody>
                        </table>
                      </TableWrap>
                    </div>
                    <div>
                      <div className="label">Response headers (redacted)</div>
                      <TableWrap>
                        <table className="table-base"><thead><tr><th>Header</th><th>Value</th></tr></thead>
                          <tbody>{Object.entries(active.resp_headers).map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td className="mono break-all">{v}</td></tr>)}</tbody>
                        </table>
                      </TableWrap>
                    </div>
                  </div>
                )}
                {tab === "raw" && (
                  <>
                    <div className="label">Raw request / response (stored redacted)</div>
                    <CodeBlock className="max-h-[520px]">{`${active.method} ${active.url}\n${Object.entries(active.req_headers).map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${active.req_body}\n\n---- response ----\nHTTP ${active.status ?? "?"}\n${Object.entries(active.resp_headers).map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${active.resp_body}`}</CodeBlock>
                  </>
                )}
                <div className="border-t border-border pt-3">
                  <Field label="Analyst notes for this record"><textarea className="input min-h-16" value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
                  <Button className="mt-2" size="sm" onClick={() => void saveNotes()}>Save note</Button>
                </div>
                <details>
                  <summary className="cursor-pointer text-xs text-accent">Structured view (JSON)</summary>
                  <CodeBlock className="mt-2">{prettyJson({ request: { method: active.method, url: active.url, headers: active.req_headers, body: active.req_body }, response: { status: active.status, headers: active.resp_headers, body: active.resp_body.slice(0, 4000) } })}</CodeBlock>
                </details>
              </div>
            </Card>
          )}
        </div>
      </div>
    </Section>
  );
}
