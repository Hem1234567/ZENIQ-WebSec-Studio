import { useCallback, useEffect, useMemo, useState } from "react";
import { ListTree, Upload } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatBytes } from "../lib/format";
import { pickLocalFile, uploadEvidenceFile } from "../lib/evidence";
import { useAppStore } from "../store/appStore";
import type { EvidenceItem } from "../types";
import { Badge, Button, Card, EmptyState, ErrorBox, Input, Section, Select, TableWrap } from "../components/ui";

interface InventoryEntry {
  url?: string;
  path?: string;
  input?: string;
  status?: number | null;
  length?: number | null;
  words?: number | null;
  lines?: number | null;
  redirect?: string;
  content_type?: string;
  evidence_id?: number;
  source_format?: string;
}

const PRESETS = [
  { value: "all", label: "All imported entries" },
  { value: "2xx", label: "Status 2xx" },
  { value: "3xx", label: "Status 3xx (redirects)" },
  { value: "4xx", label: "Status 4xx" },
  { value: "5xx", label: "Status 5xx" },
  { value: "nopath", label: "Paths without recorded status" },
];

export default function ContentInventory() {
  const toast = useAppStore((s) => s.toast);
  const currentProjectId = useAppStore((s) => s.currentProjectId);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState("");
  const [entries, setEntries] = useState<InventoryEntry[]>([]);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [preset, setPreset] = useState("all");
  const [sortKey, setSortKey] = useState<"path" | "status" | "length">("path");
  const [sortAsc, setSortAsc] = useState(true);
  const [lastInfo, setLastInfo] = useState<{ format: string; filename: string; count: number; by_status: Record<string, number> } | null>(null);
  const [importedCount, setImportedCount] = useState(0);

  const load = useCallback(async () => {
    try {
      const [ev, items] = await Promise.all([
        api.get<EvidenceItem[]>(currentProjectId ? `/evidence?project_id=${currentProjectId}` : "/evidence"),
        api.get<{ count: number; entries: InventoryEntry[] }>(`/content/items${currentProjectId ? `?project_id=${currentProjectId}` : ""}`),
      ]);
      setEvidence(ev);
      setEntries(items.entries);
      setImportedCount(items.count);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [currentProjectId]);

  useEffect(() => {
    void load();
  }, [load]);

  const uploadFile = async () => {
    const file = await pickLocalFile();
    if (!file) return;
    try {
      const ev = await uploadEvidenceFile(file, { project_id: currentProjectId, category: "Content inventory" });
      toast("ok", `Imported evidence: ${ev.filename}`);
      await load();
      setSelectedEvidence(String(ev.id));
      toast("info", "Evidence uploaded. Click 'Import selected report' to parse it.");
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const importSelected = async () => {
    if (!selectedEvidence) return;
    setImporting(true);
    setError("");
    try {
      const res = await api.post<{ format: string; filename: string; count: number; by_status: Record<string, number>; evidence_id: number }>("/content/import", {
        evidence_id: Number(selectedEvidence),
        project_id: currentProjectId,
      });
      setLastInfo(res);
      toast("ok", `Parsed ${res.count} entries from ${res.filename} (${res.format}). Nothing was requested.`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setImporting(false);
    }
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    let rows = entries.filter((e) => {
      const text = `${e.path || ""} ${e.url || ""} ${e.input || ""} ${e.redirect || ""}`.toLowerCase();
      return !q || text.includes(q);
    });
    if (preset === "nopath") rows = rows.filter((e) => e.status === null || e.status === undefined);
    else if (preset !== "all") {
      const digit = preset[0];
      rows = rows.filter((e) => e.status !== null && e.status !== undefined && String(e.status).startsWith(digit));
    }
    const dir = sortAsc ? 1 : -1;
    return [...rows].sort((a, b) => {
      if (sortKey === "status") return ((a.status ?? -1) - (b.status ?? -1)) * dir;
      if (sortKey === "length") return ((a.length ?? -1) - (b.length ?? -1)) * dir;
      return String(a.path || a.url || "").localeCompare(String(b.path || b.url || "")) * dir;
    });
  }, [entries, query, preset, sortKey, sortAsc]);

  const toggleSort = (key: "path" | "status" | "length") => {
    if (sortKey === key) setSortAsc(!sortAsc);
    else {
      setSortKey(key);
      setSortAsc(true);
    }
  };

  const exportJson = () => {
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), count: filtered.length, entries: filtered }, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "zeniq-content-inventory.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Section
      title="Content Inventory (Directory Discovery — import only)"
      description="Import existing FFUF, Gobuster, sitemap or endpoint inventory reports. ZENIQ filters, classifies and exports the records. It never requests or tests any imported path."
      actions={<Button size="sm" onClick={() => void uploadFile()}><Upload size={13} aria-hidden /> Import report file</Button>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <Card title="Import evidence">
        <div className="flex flex-wrap items-end gap-3">
          <label className="block min-w-[280px] flex-1">
            <span className="label">Evidence file (FFUF JSON/CSV, Gobuster text, sitemap XML, endpoint list)</span>
            <Select
              value={selectedEvidence}
              onChange={(e) => setSelectedEvidence(e.target.value)}
              options={[{ value: "", label: evidence.length ? "Select an evidence file…" : "No evidence in this project yet" }, ...evidence.map((ev) => ({ value: String(ev.id), label: `${ev.filename} (${formatBytes(ev.size)})` }))]}
            />
          </label>
          <Button variant="primary" onClick={() => void importSelected()} loading={importing} disabled={!selectedEvidence}>Import selected report</Button>
          <Button onClick={() => void load()}>Refresh list</Button>
        </div>
        <p className="mt-2 text-[11px] text-muted">Analysis presets below only filter and sort the imported data. Wordlists can be uploaded as inert reference evidence; ZENIQ never runs them against a target.</p>
        {lastInfo && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
            <Badge tone="ok">Parsed {lastInfo.count} entries</Badge>
            <Badge tone="neutral">{lastInfo.format}</Badge>
            {Object.entries(lastInfo.by_status).map(([k, v]) => <Badge key={k} tone={k.startsWith("2") ? "ok" : k.startsWith("3") ? "warn" : k === "unknown" ? "neutral" : "info"}>{k}: {v}</Badge>)}
          </div>
        )}
      </Card>

      <Card
        className="mt-4"
        title={`Imported inventory (${importedCount} total, ${filtered.length} shown)`}
        actions={
          <>
            <Input className="max-w-[220px] py-1 text-xs" placeholder="Search path, URL, redirect…" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search inventory" />
            <select className="input w-auto py-1 text-xs" value={preset} onChange={(e) => setPreset(e.target.value)} aria-label="Analysis preset">
              {PRESETS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
            </select>
            <Button size="sm" onClick={exportJson} disabled={filtered.length === 0}>Export JSON</Button>
          </>
        }
        bodyClass="p-0"
      >
        {filtered.length === 0 ? (
          <div className="p-4"><EmptyState icon={<ListTree size={24} aria-hidden />} title="No inventory entries" hint="Upload a report file and click 'Import selected report'." /></div>
        ) : (
          <TableWrap className="border-0">
            <table className="table-base">
              <thead>
                <tr>
                  <th className="cursor-pointer" onClick={() => toggleSort("path")}>Path / URL {sortKey === "path" ? (sortAsc ? "▲" : "▼") : ""}</th>
                  <th className="cursor-pointer" onClick={() => toggleSort("status")}>Recorded status {sortKey === "status" ? (sortAsc ? "▲" : "▼") : ""}</th>
                  <th className="cursor-pointer" onClick={() => toggleSort("length")}>Length {sortKey === "length" ? (sortAsc ? "▲" : "▼") : ""}</th>
                  <th>Redirect</th>
                  <th>Content type</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {filtered.slice(0, 2000).map((e, i) => (
                  <tr key={`${e.path}-${e.status}-${i}`}>
                    <td className="mono break-all">{e.path || e.url || "-"}{e.url && e.path ? <div className="text-[10px] text-muted">{e.url}</div> : null}</td>
                    <td>{e.status !== null && e.status !== undefined ? <Badge tone={e.status < 300 ? "ok" : e.status < 400 ? "warn" : e.status < 500 ? "info" : "danger"}>{e.status}</Badge> : <span className="text-xs text-muted">not recorded</span>}</td>
                    <td>{e.length ?? "-"}</td>
                    <td className="mono text-xs">{e.redirect || "-"}</td>
                    <td className="text-xs text-muted">{e.content_type || "-"}</td>
                    <td className="text-xs text-muted">{e.source_format || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
      {filtered.length > 2000 && <div className="mt-2 text-xs text-muted">Showing the first 2000 rows of {filtered.length}. Narrow the search or export JSON for all rows.</div>}
    </Section>
  );
}
