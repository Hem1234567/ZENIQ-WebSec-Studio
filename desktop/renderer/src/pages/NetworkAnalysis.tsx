import { useCallback, useEffect, useState } from "react";
import { Network } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import { pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import type { EvidenceItem } from "../types";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Input, Section, Select, TableWrap, Tabs } from "../components/ui";

interface PcapResult {
  evidence_id: number;
  filename: string;
  engine: string;
  packet_count: number;
  truncated: boolean;
  first_ts: string | null;
  last_ts: string | null;
  protocol_distribution: Record<string, number>;
  top_sources: Record<string, number>;
  top_destinations: Record<string, number>;
  top_ports: Record<string, number>;
  dns_queries: Record<string, number>;
  http_requests: { packet?: number; ts?: string; method: string; host: string; uri: string; src: string }[];
  conversations: { a: string; b: string; protocol: string; packets: number; bytes: number }[];
  packets: Record<string, unknown>[];
}

interface InventoryResult {
  evidence_id: number;
  filename: string;
  source: string;
  host_count: number;
  hosts: { address?: string; hostname?: string; status?: string; ports?: { port: number; protocol: string; state: string; service: string; product: string; version?: string }[] }[];
}

interface ScanRow {
  id: number;
  kind: string;
  data: Record<string, unknown>;
  created_at: string | null;
}

export default function NetworkAnalysis() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const [tab, setTab] = useState("pcap");
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState("");
  const [pcap, setPcap] = useState<PcapResult | null>(null);
  const [pcapBusy, setPcapBusy] = useState(false);
  const [inventory, setInventory] = useState<InventoryResult | null>(null);
  const [invBusy, setInvBusy] = useState(false);
  const [error, setError] = useState("");
  const [invError, setInvError] = useState("");
  const [history, setHistory] = useState<ScanRow[]>([]);
  const [dnsHost, setDnsHost] = useState("");
  const [dnsResult, setDnsResult] = useState<{ host: string; records: Record<string, string[]>; errors: string[] } | null>(null);
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsError, setDnsError] = useState("");

  const load = useCallback(async () => {
    try {
      const [ev, res] = await Promise.all([
        api.get<EvidenceItem[]>(currentProjectId ? `/evidence?project_id=${currentProjectId}` : "/evidence"),
        api.get<ScanRow[]>(`/network/results${currentProjectId ? `?project_id=${currentProjectId}` : ""}`),
      ]);
      setEvidence(ev);
      setHistory(res);
      setSelectedEvidence((prev) => prev || (ev.length ? String(ev[0].id) : ""));
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [currentProjectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const uploadCapture = async (accept: string, category: string) => {
    const file = await pickLocalFile(accept);
    if (!file) return;
    try {
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category });
      toast("ok", `Evidence imported: ${ev.filename} (SHA-256 ${ev.sha256.slice(0, 16)}…)`);
      await load();
      setSelectedEvidence(String(ev.id));
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const analyzePcap = async () => {
    if (!selectedEvidence) return;
    setPcapBusy(true);
    setError("");
    try {
      const res = await api.post<PcapResult>("/network/analyze", { evidence_id: Number(selectedEvidence), limit: 5000 }, 120000);
      setPcap(res);
      toast("ok", `Analyzed ${res.packet_count} packets using ${res.engine}.`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
      setPcap(null);
    } finally {
      setPcapBusy(false);
    }
  };

  const analyzeInventory = async () => {
    if (!selectedEvidence) return;
    setInvBusy(true);
    setInvError("");
    try {
      const res = await api.post<InventoryResult>("/network/inventory", { evidence_id: Number(selectedEvidence) });
      setInventory(res);
      toast("ok", `Parsed ${res.host_count} host(s) from imported inventory.`);
      await load();
    } catch (err) {
      setInvError(errorMessage(err));
      setInventory(null);
    } finally {
      setInvBusy(false);
    }
  };

  const runDns = async () => {
    if (!dnsHost.trim()) return;
    setDnsBusy(true);
    setDnsError("");
    try {
      setDnsResult(await api.post("/network/dns", { host: dnsHost.trim() }, 30000));
    } catch (err) {
      setDnsError(errorMessage(err));
      setDnsResult(null);
    } finally {
      setDnsBusy(false);
    }
  };

  const openHistory = (row: ScanRow) => {
    if (row.kind === "pcap_analysis") {
      setPcap({ ...(row.data as unknown as PcapResult), packets: [] });
      setTab("pcap");
    } else {
      setInventory({ ...(row.data as unknown as InventoryResult), hosts: (row.data.hosts as InventoryResult["hosts"]) || [] });
      setTab("inventory");
    }
  };

  return (
    <Section
      title="Network Analysis (passive)"
      description="Analyze PCAP captures you provide and import existing host inventories (Nmap XML or host lists). ZENIQ is passive: it never performs port scans, host discovery, packet injection or network probing."
      actions={<Badge tone="accent">No active probing</Badge>}
    >
      <div className="card overflow-hidden">
        <div className="px-4 pt-2">
          <Tabs
            tabs={[{ key: "pcap", label: "PCAP analysis" }, { key: "inventory", label: "Imported host inventory" }, { key: "dns", label: "DNS lookup" }]}
            active={tab}
            onChange={setTab}
          />
        </div>
        <div className="p-4">
          {tab === "pcap" && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-end gap-2">
                <label className="block min-w-[280px] flex-1">
                  <span className="label">Evidence (classic PCAP; PCAPNG needs TShark installed)</span>
                  <Select
                    value={selectedEvidence}
                    onChange={(e) => setSelectedEvidence(e.target.value)}
                    options={[{ value: "", label: evidence.length ? "Select capture…" : "No evidence in project" }, ...evidence.map((ev) => ({ value: String(ev.id), label: `${ev.filename} (${formatBytes(ev.size)})` }))]}
                  />
                </label>
                <Button onClick={() => void uploadCapture(".pcap,.pcapng,.cap", "Network capture")}>Upload capture file</Button>
                <Button variant="primary" onClick={() => void analyzePcap()} loading={pcapBusy} disabled={!selectedEvidence}>Analyze capture</Button>
              </div>
              {error && <ErrorBox message={error} />}
              <p className="text-[11px] text-muted">Built-in mode reads classic PCAP (DPKT-free safe parser, up to 100 MB / 5000 packets). If Wireshark TShark is installed, it is used as the parser for PCAP and PCAPNG. TShark and Nmap are never run against a network target.</p>
              {pcap && (
                <>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge tone="ok">{pcap.packet_count} packets</Badge>
                    <Badge tone="neutral">engine: {pcap.engine}</Badge>
                    {pcap.truncated && <Badge tone="warn">truncated to packet limit</Badge>}
                    <span className="text-muted">{pcap.filename}</span>
                    <span className="text-muted">{pcap.first_ts && pcap.last_ts ? `${pcap.first_ts} → ${pcap.last_ts}` : ""}</span>
                  </div>
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                    <div><div className="label">Protocol distribution</div><div className="flex flex-wrap gap-1.5">{Object.entries(pcap.protocol_distribution).map(([k, v]) => <Badge key={k} tone="info">{k}: {v}</Badge>)}</div></div>
                    <div><div className="label">Top ports (observed only)</div><div className="flex flex-wrap gap-1.5">{Object.entries(pcap.top_ports).map(([k, v]) => <Badge key={k} tone="neutral">{k}: {v}</Badge>)}</div></div>
                    <div>
                      <div className="label">Top source addresses</div>
                      <TableWrap><table className="table-base"><tbody>{Object.entries(pcap.top_sources).map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td className="text-right">{v}</td></tr>)}</tbody></table></TableWrap>
                    </div>
                    <div>
                      <div className="label">Top destination addresses</div>
                      <TableWrap><table className="table-base"><tbody>{Object.entries(pcap.top_destinations).map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td className="text-right">{v}</td></tr>)}</tbody></table></TableWrap>
                    </div>
                  </div>
                  {Object.keys(pcap.dns_queries).length > 0 && (
                    <div>
                      <div className="label">DNS queries in capture</div>
                      <div className="flex flex-wrap gap-1.5">{Object.entries(pcap.dns_queries).map(([k, v]) => <Badge key={k} tone="accent">{k} ×{v}</Badge>)}</div>
                    </div>
                  )}
                  {pcap.http_requests && pcap.http_requests.length > 0 && (
                    <div>
                      <div className="label">Plaintext HTTP requests observed ({pcap.http_requests.length})</div>
                      <TableWrap>
                        <table className="table-base">
                          <thead><tr><th>#</th><th>Time</th><th>Source</th><th>Method</th><th>Host</th><th>URI</th></tr></thead>
                          <tbody>{pcap.http_requests.map((h, i) => <tr key={i}><td>{h.packet ?? i + 1}</td><td className="text-[11px] text-muted">{h.ts || "-"}</td><td className="mono text-xs">{h.src}</td><td><Badge tone="neutral">{h.method}</Badge></td><td className="mono text-xs">{h.host}</td><td className="mono break-all text-xs">{h.uri}</td></tr>)}</tbody>
                        </table>
                      </TableWrap>
                    </div>
                  )}
                  {pcap.conversations && pcap.conversations.length > 0 && (
                    <div>
                      <div className="label">Top conversations (by bytes)</div>
                      <TableWrap>
                        <table className="table-base">
                          <thead><tr><th>Endpoint A</th><th>Endpoint B</th><th>Protocol</th><th>Packets</th><th>Bytes</th></tr></thead>
                          <tbody>{pcap.conversations.map((c, i) => <tr key={i}><td className="mono text-xs">{c.a}</td><td className="mono text-xs">{c.b}</td><td>{c.protocol}</td><td>{c.packets}</td><td>{formatBytes(c.bytes)}</td></tr>)}</tbody>
                        </table>
                      </TableWrap>
                    </div>
                  )}
                  {pcap.packets && pcap.packets.length > 0 && (
                    <details>
                      <summary className="cursor-pointer text-xs text-accent">Packet list ({pcap.packets.length} shown in this response)</summary>
                      <TableWrap className="mt-2">
                        <table className="table-base">
                          <thead><tr><th>#</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Length</th><th>Info</th></tr></thead>
                          <tbody>{pcap.packets.slice(0, 500).map((p, i) => <tr key={i}><td>{String(p.number ?? i + 1)}</td><td className="text-[11px] text-muted">{String(p.ts ?? "-")}</td><td className="mono text-xs">{String(p.src ?? "-")}{p.src_port ? `:${String(p.src_port)}` : ""}</td><td className="mono text-xs">{String(p.dst ?? "-")}{p.dst_port ? `:${String(p.dst_port)}` : ""}</td><td>{String(p.protocol ?? "-")}</td><td>{String(p.length ?? "-")}</td><td className="max-w-[320px] truncate text-xs text-muted">{String(p.info ?? "")}</td></tr>)}</tbody>
                        </table>
                      </TableWrap>
                    </details>
                  )}
                </>
              )}
            </div>
          )}

          {tab === "inventory" && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-end gap-2">
                <label className="block min-w-[280px] flex-1">
                  <span className="label">Evidence (Nmap XML report or plain host list)</span>
                  <Select
                    value={selectedEvidence}
                    onChange={(e) => setSelectedEvidence(e.target.value)}
                    options={[{ value: "", label: evidence.length ? "Select inventory file…" : "No evidence in project" }, ...evidence.map((ev) => ({ value: String(ev.id), label: `${ev.filename} (${formatBytes(ev.size)})` }))]}
                  />
                </label>
                <Button onClick={() => void uploadCapture(".xml,.txt,.nmap,.gnmap", "Host inventory")}>Upload inventory</Button>
                <Button variant="primary" onClick={() => void analyzeInventory()} loading={invBusy} disabled={!selectedEvidence}>Import inventory</Button>
              </div>
              {invError && <ErrorBox message={invError} />}
              <p className="text-[11px] text-muted">Import an existing Nmap XML output from a scan you are authorised to have performed. ZENIQ parses and displays it; it never launches Nmap or contacts the hosts.</p>
              {inventory && (
                <>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge tone="ok">{inventory.host_count} host(s)</Badge>
                    <Badge tone="neutral">source: {inventory.source}</Badge>
                    <span className="text-muted">{inventory.filename}</span>
                  </div>
                  {inventory.hosts.length === 0 ? <div className="text-xs text-muted">No hosts found in this file.</div> : (
                    <TableWrap>
                      <table className="table-base">
                        <thead><tr><th>Host / address</th><th>Status</th><th>Observed ports (from imported report)</th></tr></thead>
                        <tbody>
                          {inventory.hosts.map((h, i) => (
                            <tr key={i}>
                              <td className="mono text-xs">{h.address || h.hostname || "-"}{h.hostname && h.address ? <div className="text-[10px] text-muted">{h.hostname}</div> : null}</td>
                              <td className="text-xs">{h.status || "-"}</td>
                              <td>
                                {!h.ports || h.ports.length === 0 ? <span className="text-xs text-muted">No port records</span> : (
                                  <div className="flex flex-wrap gap-1">
                                    {h.ports.map((p, j) => <Badge key={j} tone={p.state === "open" ? "warn" : "neutral"}>{p.port}/{p.protocol} {p.state} {p.service}{p.product ? ` · ${p.product}${p.version ? ` ${p.version}` : ""}` : ""}</Badge>)}
                                  </div>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </TableWrap>
                  )}
                </>
              )}
            </div>
          )}

          {tab === "dns" && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-end gap-2">
                <Field label="Hostname" className="min-w-[280px] flex-1"><Input value={dnsHost} onChange={(e) => setDnsHost(e.target.value)} placeholder="www.example.com" /></Field>
                <Button variant="primary" onClick={() => void runDns()} loading={dnsBusy} disabled={!dnsHost.trim()}>Resolve ordinary records</Button>
              </div>
              {dnsError && <ErrorBox message={dnsError} />}
              <p className="text-[11px] text-muted">Standard DNS record lookup (A, AAAA, MX, NS, TXT, CNAME, SOA). No subdomain brute force, zone transfer or DNS reconnaissance against unapproved hosts.</p>
              {dnsResult && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {Object.keys(dnsResult.records).length === 0 ? <div className="text-xs text-muted">No records returned. {dnsResult.errors.join("; ")}</div> : Object.entries(dnsResult.records).map(([type, vals]) => (
                    <div key={type} className="rounded-md border border-border bg-bg0 p-3">
                      <div className="label">{type}</div>
                      <CodeBlock>{vals.join("\n")}</CodeBlock>
                    </div>
                  ))}
                  {dnsResult.errors.length > 0 && <div className="text-xs text-muted md:col-span-2">Notes: {dnsResult.errors.join("; ")}</div>}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      <Card className="mt-4" title={`Saved analysis results (${history.length})`} bodyClass="p-0">
        {history.length === 0 ? <div className="p-4"><EmptyState icon={<Network size={24} aria-hidden />} title="No saved network analysis" hint="PCAP analysis and imported inventories are stored per project." /></div> : (
          <TableWrap className="border-0">
            <table className="table-base">
              <thead><tr><th>ID</th><th>Type</th><th>File</th><th>Summary</th><th>When</th><th /></tr></thead>
              <tbody>
                {history.map((row) => (
                  <tr key={row.id}>
                    <td>{row.id}</td>
                    <td><Badge tone="neutral">{row.kind === "pcap_analysis" ? "PCAP analysis" : "Inventory import"}</Badge></td>
                    <td className="text-xs">{String(row.data.filename || "-")}</td>
                    <td className="text-xs text-muted">{row.kind === "pcap_analysis" ? `${String(row.data.packet_count ?? "?")} packets · ${String(row.data.engine ?? "")}` : `${String(row.data.host_count ?? "?")} host(s)`}</td>
                    <td className="text-[11px] text-muted">{formatDate(row.created_at)}</td>
                    <td><Button size="sm" onClick={() => openHistory(row)}>Open</Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
    </Section>
  );
}
