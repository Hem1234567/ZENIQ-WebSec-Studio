import { useCallback, useEffect, useState } from "react";
import { ExternalLink, RefreshCw } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatDate, statusTone } from "../lib/format";
import { useAppStore } from "../store/appStore";
import type { ToolInfo } from "../types";
import { Badge, Button, Card, ErrorBox, Field, Input, Section, Spinner, TableWrap } from "../components/ui";

const CATEGORY_ORDER = ["HTTP", "DNS", "Forensics", "Network", "Browser", "AI", "Import-only"];

export default function ToolManager() {
  const toast = useAppStore((s) => s.toast);
  const [tools, setTools] = useState<ToolInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<ToolInfo | null>(null);
  const [pathValue, setPathValue] = useState("");
  const [filter, setFilter] = useState("all");

  const load = useCallback(async (refresh: boolean) => {
    setLoading(true);
    setError("");
    try {
      const res = refresh ? await api.post<ToolInfo[]>("/tools/refresh") : await api.get<ToolInfo[]>("/tools");
      setTools(res);
      if (selected) {
        const fresh = res.find((t) => t.name === selected.name);
        if (fresh) setSelected(fresh);
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [selected]);

  useEffect(() => {
    void load(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const savePath = async () => {
    if (!selected) return;
    try {
      const updated = await api.post<ToolInfo>(`/tools/${selected.name}/path`, { path: pathValue.trim() });
      setSelected(updated);
      toast("ok", `Executable path saved for ${selected.name}.`);
      await load(false);
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const openExternal = async (url: string) => {
    if (window.zeniq) {
      await window.zeniq.openExternal(url);
    } else {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  };

  const visible = tools.filter((t) =>
    filter === "all" ? true : filter === "ready" ? t.installed : filter === "missing" ? !t.installed : t.integration === filter
  );
  const sorted = [...visible].sort((a, b) => CATEGORY_ORDER.indexOf(a.category) - CATEGORY_ORDER.indexOf(b.category));

  return (
    <Section
      title="Tool Manager"
      description="Defensive utilities and report importers. Import-only tools are never launched by ZENIQ. Optional tools are detected, not downloaded silently: install them from the official source and set the path here."
      actions={<Button size="sm" onClick={() => void load(true)} loading={loading}><RefreshCw size={13} aria-hidden /> Re-check health</Button>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} onRetry={() => void load(true)} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_360px]">
        <Card
          title="Tool registry"
          actions={
            <select className="input w-auto py-1 text-xs" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter tools">
              <option value="all">All</option>
              <option value="ready">Installed / ready</option>
              <option value="missing">Missing optional</option>
              <option value="executable">Local executable adapters</option>
              <option value="import_only">Import-only</option>
              <option value="builtin">Built-in</option>
            </select>
          }
          bodyClass="p-0"
        >
          {loading && tools.length === 0 ? <div className="p-4"><Spinner /></div> : (
            <TableWrap className="border-0">
              <table className="table-base">
                <thead><tr><th>Tool</th><th>Category</th><th>Integration</th><th>Status</th><th>Version</th><th>Checked</th></tr></thead>
                <tbody>
                  {sorted.map((t) => (
                    <tr key={t.name} className="cursor-pointer" onClick={() => { setSelected(t); setPathValue(t.executable_path || ""); }}>
                      <td className="font-medium">{t.name}</td>
                      <td className="text-muted">{t.category}</td>
                      <td><Badge tone={t.integration === "import_only" ? "neutral" : "info"}>{t.integration}</Badge></td>
                      <td><Badge tone={t.installed ? "ok" : "warn"}>{t.installed ? "ready" : "not installed"}</Badge></td>
                      <td className="mono">{t.version || "-"}</td>
                      <td className="text-[11px] text-muted">{t.last_checked ? formatDate(t.last_checked) : "not checked"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          )}
        </Card>

        <div className="space-y-4">
          {selected ? (
            <Card title={selected.name}>
              <div className="space-y-3 text-sm">
                <p className="text-muted">{selected.description}</p>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div><span className="text-muted">Integration:</span> {selected.integration}</div>
                  <div><span className="text-muted">Status:</span> <Badge tone={statusTone(selected.installed ? "ok" : "missing")}>{selected.installed ? "ready" : "missing"}</Badge></div>
                  <div><span className="text-muted">Version:</span> {selected.version || "-"}</div>
                  <div><span className="text-muted">License:</span> {selected.license}</div>
                  <div className="col-span-2"><span className="text-muted">Runtime:</span> {selected.runtime}</div>
                  <div className="col-span-2 break-all"><span className="text-muted">Executable:</span> <span className="mono">{selected.executable_path || "not set (PATH lookup used)"}</span></div>
                </div>
                {selected.last_error && <div className="rounded border border-warn/40 bg-warn/10 p-2 text-xs text-warn">{selected.last_error}</div>}
                {Array.isArray(selected.metadata?.supported_formats) && (
                  <div className="text-xs">
                    <span className="text-muted">Import formats: </span>
                    {(selected.metadata.supported_formats as string[]).join(", ") || "none (documentation reference only)"}
                  </div>
                )}
                {selected.integration === "executable" || selected.integration === "optional" ? (
                  <div className="space-y-2 border-t border-border pt-3">
                    <Field label="Executable path (manual install)" hint="Point to a trusted local executable you installed from the official source.">
                      <Input value={pathValue} onChange={(e) => setPathValue(e.target.value)} placeholder="C:\\Program Files\\..." />
                    </Field>
                    <Button size="sm" variant="primary" onClick={() => void savePath()} disabled={!pathValue.trim()}>Save path and check</Button>
                  </div>
                ) : (
                  <div className="border-t border-border pt-3 text-xs text-muted">
                    {selected.integration === "import_only" ? "Import-only: ZENIQ parses existing reports exported by this tool. It never runs it." : "Built-in defensive capability included with ZENIQ."}
                  </div>
                )}
                <div className="flex flex-wrap gap-2 border-t border-border pt-3">
                  {selected.source_url && (
                    <Button size="sm" onClick={() => void openExternal(selected.source_url)}><ExternalLink size={12} aria-hidden /> Official source</Button>
                  )}
                  {selected.docs_url && selected.docs_url !== selected.source_url && (
                    <Button size="sm" onClick={() => void openExternal(selected.docs_url)}><ExternalLink size={12} aria-hidden /> Documentation</Button>
                  )}
                </div>
              </div>
            </Card>
          ) : (
            <Card title="Tool details"><p className="text-sm text-muted">Select a tool to see license, official source, supported import formats and health details.</p></Card>
          )}
          <Card title="Installation policy">
            <ul className="list-disc space-y-1.5 pl-4 text-xs text-muted">
              <li>Built-in Python components work without any external tool.</li>
              <li>Optional local tools (ExifTool, TShark, YARA, Playwright, Ollama) must be installed by you from the official release.</li>
              <li>ZENIQ does not download or execute unverified installers.</li>
              <li>Report importers (ZAP, Burp, Nmap, FFUF, Gobuster, Nikto) accept existing files only.</li>
              <li>SQLMap and WhatWeb are documentation references only.</li>
            </ul>
          </Card>
        </div>
      </div>
    </Section>
  );
}
