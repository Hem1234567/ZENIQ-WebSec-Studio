import { useState } from "react";
import { Globe, Search } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes } from "../lib/format";
import { pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Section, TableWrap } from "../components/ui";

interface ReconResult {
  target: string;
  url: string;
  evidence_id: number | null;
  dns: { host: string; records: Record<string, string[]>; errors: string[] } | null;
  technologies: { name: string; source: string; detail: string }[];
  http: {
    requested_url: string;
    final_url: string;
    status: number | null;
    headers: Record<string, string>;
    body_size: number;
    title: string;
    content_type: string;
    duration_ms: number | null;
    redirect_chain: { url: string; status: number; location: string }[];
    tls: Record<string, unknown>;
    body_excerpt: string;
    retrieved: boolean;
    error: string;
  } | null;
}

export default function Recon() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const [url, setUrl] = useState("");
  const [authRef, setAuthRef] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [fixtureMode, setFixtureMode] = useState(false);
  const [retrieve, setRetrieve] = useState(true);
  const [dns, setDns] = useState(true);
  const [saveEvidence, setSaveEvidence] = useState(true);
  const [result, setResult] = useState<ReconResult | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [importBusy, setImportBusy] = useState(false);

  const runLookup = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await api.post<ReconResult>("/recon/lookup", {
        url: url.trim(),
        project_id: currentProjectId,
        authorization_ref: authRef.trim(),
        operator_confirmed: confirmed,
        retrieve,
        dns,
        fixture_mode: fixtureMode,
        save_evidence: saveEvidence,
      }, 60000);
      setResult(res);
      toast("ok", "Ordinary observations collected.");
    } catch (err) {
      setError(errorMessage(err));
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  const importInventory = async () => {
    setImportBusy(true);
    try {
      const file = await pickLocalFile();
      if (!file) return;
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category: "Network inventory" });
      const res = await api.post<{ host_count: number; source: string }>("/network/inventory", { evidence_id: ev.id });
      toast("ok", `Imported inventory: ${res.host_count} host(s). Review it in Network Analysis.`);
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setImportBusy(false);
    }
  };

  const http = result?.http;
  const tls = (http?.tls || {}) as Record<string, any>;

  return (
    <Section
      title="Reconnaissance"
      description="Read-only observations for one approved hostname: ordinary DNS records, a single ordinary page retrieval and TLS details. Redirect targets and DNS aliases are observations only and never become new targets."
      actions={<Button size="sm" onClick={() => void importInventory()} loading={importBusy}>Import host inventory (text / Nmap XML)</Button>}
    >
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[380px_1fr]">
        <Card title="Lookup form">
          <div className="space-y-3">
            <Field label="Approved HTTP(S) URL"><Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://own-target.example/" /></Field>
            <Field label="Authorization reference"><Input value={authRef} onChange={(e) => setAuthRef(e.target.value)} placeholder="Ticket / engagement ID" /></Field>
            <label className="flex items-start gap-2 rounded-md border border-border bg-bg0 p-2.5 text-xs">
              <input type="checkbox" className="mt-0.5" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              <span>I am authorized to retrieve this page and resolve this hostname. Ownership is an operator assertion, not verified by ZENIQ.</span>
            </label>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <label className="flex items-center gap-2"><input type="checkbox" checked={retrieve} onChange={(e) => setRetrieve(e.target.checked)} /> Retrieve page</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={dns} onChange={(e) => setDns(e.target.checked)} /> DNS records</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={fixtureMode} onChange={(e) => setFixtureMode(e.target.checked)} /> Loopback fixture mode</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={saveEvidence} onChange={(e) => setSaveEvidence(e.target.checked)} /> Save sanitized evidence</label>
            </div>
            <Button variant="primary" onClick={() => void runLookup()} loading={loading} disabled={!url.trim()}><Search size={13} aria-hidden /> Run lookup</Button>
            {error && <ErrorBox message={error} />}
            <p className="text-[11px] text-muted">No port scan, no subdomain enumeration, no crawling, no authentication attempts. Private, loopback and link-local addresses are denied unless loopback fixture mode is enabled.</p>
          </div>
        </Card>

        <div className="space-y-4">
          {!result ? (
            <Card><EmptyState icon={<Globe size={26} aria-hidden />} title="No observations yet" hint="Enter an approved URL and run a read-only lookup. Results are shown here and can be saved as evidence." /></Card>
          ) : (
            <>
              <Card title="HTTP observation" actions={http?.retrieved ? <Badge tone="ok">HTTP {http.status}</Badge> : <Badge tone="danger">not retrieved</Badge>}>
                {http ? (
                  <div className="space-y-3 text-sm">
                    {http.error && <ErrorBox message={http.error} />}
                    <div className="grid grid-cols-2 gap-2 text-xs md:grid-cols-4">
                      <div><span className="text-muted">Final URL</span><div className="mono break-all">{http.final_url}</div></div>
                      <div><span className="text-muted">Title</span><div>{http.title || "-"}</div></div>
                      <div><span className="text-muted">Content type</span><div className="break-all">{http.content_type || "-"}</div></div>
                      <div><span className="text-muted">Size / duration</span><div>{formatBytes(http.body_size)} · {http.duration_ms ?? "-"} ms</div></div>
                    </div>
                    {http.redirect_chain.length > 0 && (
                      <div>
                        <div className="label">Redirect chain (each hop checked against scope)</div>
                        <CodeBlock>{http.redirect_chain.map((r) => `${r.status} ${r.url}${r.location ? ` → ${r.location}` : ""}`).join("\n")}</CodeBlock>
                      </div>
                    )}
                    {result.technologies.length > 0 && (
                      <div>
                        <div className="label">Technology indicators (not proof of version or vulnerability)</div>
                        <div className="flex flex-wrap gap-1.5">
                          {result.technologies.map((t) => <Badge key={t.name} tone="info">{t.name} · {t.source}</Badge>)}
                        </div>
                      </div>
                    )}
                    {Object.keys(http.headers).length > 0 && (
                      <div>
                        <div className="label">Response headers (secrets redacted)</div>
                        <TableWrap>
                          <table className="table-base">
                            <thead><tr><th>Header</th><th>Value</th></tr></thead>
                            <tbody>
                              {Object.entries(http.headers).map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td className="mono break-all">{String(v)}</td></tr>)}
                            </tbody>
                          </table>
                        </TableWrap>
                      </div>
                    )}
                    {http.body_excerpt && (
                      <details>
                        <summary className="cursor-pointer text-xs text-accent">Sanitized body excerpt (first 20 KB)</summary>
                        <CodeBlock className="mt-2 max-h-72">{http.body_excerpt}</CodeBlock>
                      </details>
                    )}
                  </div>
                ) : (
                  <EmptyState title="Page retrieval was disabled for this lookup" />
                )}
              </Card>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Card title="TLS certificate and protocol">
                  {tls.available ? (
                    <div className="space-y-1 text-xs">
                      <div><span className="text-muted">Negotiated version: </span>{String(tls.tls_version || "-")} · cipher {String(tls.cipher || "-")}</div>
                      <div><span className="text-muted">Subject: </span>{JSON.stringify(tls.subject)}</div>
                      <div><span className="text-muted">Issuer: </span>{JSON.stringify(tls.issuer)}</div>
                      <div><span className="text-muted">Valid: </span>{String(tls.not_before || "-")} → {String(tls.not_after || "-")}</div>
                      <div><span className="text-muted">SAN: </span>{Array.isArray(tls.san) ? tls.san.join(", ") || "-" : "-"}</div>
                    </div>
                  ) : (
                    <div className="text-xs text-muted">{http?.error ? "TLS details were not observable." : "Target is plain HTTP or TLS observation was not available."}</div>
                  )}
                </Card>
                <Card title="Ordinary DNS records">
                  {result.dns ? (
                    Object.keys(result.dns.records).length === 0 ? <div className="text-xs text-muted">No records returned. {result.dns.errors.join("; ")}</div> : (
                      <div className="space-y-2 text-xs">
                        {Object.entries(result.dns.records).map(([type, values]) => (
                          <div key={type}>
                            <div className="label">{type}</div>
                            <div className="mono break-all">{values.join("\n")}</div>
                          </div>
                        ))}
                        {result.dns.errors.length > 0 && <div className="text-muted">Notes: {result.dns.errors.join("; ")}</div>}
                      </div>
                    )
                  ) : <div className="text-xs text-muted">DNS lookup was disabled for this run.</div>}
                </Card>
              </div>
              {result.evidence_id && <div className="text-xs text-muted">Sanitized observation saved as evidence #{result.evidence_id}.</div>}
            </>
          )}
        </div>
      </div>
    </Section>
  );
}
