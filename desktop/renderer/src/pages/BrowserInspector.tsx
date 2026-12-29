import { useCallback, useEffect, useState } from "react";
import { MonitorSmartphone } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatDate, prettyJson } from "../lib/format";
import { useAppStore } from "../store/appStore";
import { Badge, Button, Card, CodeBlock, EmptyState, ErrorBox, Field, Section, Select, TableWrap } from "../components/ui";

interface FixtureInfo {
  name: string;
  size: number;
}

interface StaticInspect {
  title: string;
  forms: { action: string; method: string; inputs: { name: string; type: string }[] }[];
  links: string[];
  scripts: string[];
  iframes: string[];
  meta: Record<string, unknown> | unknown[];
  comments: string[];
  link_count: number;
  comment_count: number;
}

interface InspectResult {
  fixture: string | null;
  mode: string;
  static: StaticInspect;
  playwright: { available: boolean; note?: string; result?: Record<string, unknown> };
  session_id: number;
}

interface SessionRow {
  id: number;
  fixture_path: string | null;
  summary: Record<string, unknown>;
  created_at: string | null;
}

export default function BrowserInspector() {
  const toast = useAppStore((s) => s.toast);
  const [fixtures, setFixtures] = useState<FixtureInfo[]>([]);
  const [fixture, setFixture] = useState("");
  const [html, setHtml] = useState("");
  const [mode, setMode] = useState<"fixture" | "inline">("fixture");
  const [result, setResult] = useState<InspectResult | null>(null);
  const [sessions, setSessions] = useState<SessionRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [f, s] = await Promise.all([api.get<FixtureInfo[]>("/browser/fixtures"), api.get<SessionRow[]>("/browser/sessions")]);
      setFixtures(f);
      setSessions(s);
      if (f.length && !fixture) setFixture(f[0].name);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [fixture]);

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const inspect = async () => {
    setBusy(true);
    setError("");
    try {
      const body = mode === "fixture" ? { fixture } : { html };
      const res = await api.post<InspectResult>("/browser/inspect", body, 60000);
      setResult(res);
      toast("ok", `Local fixture inspected (session #${res.session_id}).`);
      await load();
    } catch (err) {
      setError(errorMessage(err));
      setResult(null);
    } finally {
      setBusy(false);
    }
  };

  const st = result?.static;
  const pw = result?.playwright;
  const pwRes = (pw?.result || {}) as Record<string, unknown>;

  return (
    <Section
      title="Browser Inspector"
      description="Inspect HTML pages safely inside an isolated, offline local fixture context. Static analysis parses the DOM structure (forms, links, scripts, iframes, meta tags, comments). Optional Playwright rendering runs offline in a headless browser and never submits forms or reads storage values."
      actions={<Badge tone="accent">Isolated local fixtures only</Badge>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[400px_1fr]">
        <div className="space-y-4">
          <Card title="Fixture source">
            <div className="space-y-3">
              <div className="flex gap-2 text-xs">
                <button type="button" className={`btn btn-sm ${mode === "fixture" ? "btn-primary" : ""}`} onClick={() => setMode("fixture")}>Bundled local fixture</button>
                <button type="button" className={`btn btn-sm ${mode === "inline" ? "btn-primary" : ""}`} onClick={() => setMode("inline")}>Paste HTML</button>
              </div>
              {mode === "fixture" ? (
                <Field label="Local fixture file" hint="Fixtures are read from the ZENIQ resources/fixtures/browser folder. No URL is ever loaded from the network.">
                  <Select
                    value={fixture}
                    onChange={(e) => setFixture(e.target.value)}
                    options={fixtures.length ? fixtures.map((f) => ({ value: f.name, label: `${f.name} (${f.size} B)` })) : [{ value: "", label: "No bundled fixtures found" }]}
                  />
                </Field>
              ) : (
                <Field label="HTML content (inspected locally only)">
                  <textarea className="input mono min-h-52" value={html} onChange={(e) => setHtml(e.target.value)} placeholder="<html>…</html>" />
                </Field>
              )}
              <Button variant="primary" onClick={() => void inspect()} loading={busy} disabled={mode === "fixture" ? !fixture : !html.trim()}><MonitorSmartphone size={13} aria-hidden /> Inspect safely</Button>
              <p className="text-[11px] text-muted">The Browser Inspector cannot open a live website, run JavaScript from a remote origin, log in, or submit forms. Use the HTTP Inspector and Auto Web Analyzer for authorised read-only observations.</p>
            </div>
          </Card>

          <Card title={`Inspection sessions (${sessions.length})`} bodyClass="p-2">
            {sessions.length === 0 ? <EmptyState title="No sessions" hint="Each inspection is recorded as a session with a sanitized summary." /> : (
              <div className="max-h-72 space-y-1 overflow-auto">
                {sessions.map((s) => (
                  <div key={s.id} className="rounded-md border border-border bg-bg0 p-2 text-xs">
                    <div className="flex items-center justify-between"><span className="font-medium">Session #{s.id}</span><span className="text-[10px] text-muted">{formatDate(s.created_at)}</span></div>
                    <div className="text-muted">{s.fixture_path || "inline HTML"}</div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      {"forms" in s.summary && <Badge tone="neutral">forms {String(s.summary.forms)}</Badge>}
                      {"links" in s.summary && <Badge tone="neutral">links {String(s.summary.links)}</Badge>}
                      {"playwright_available" in s.summary && <Badge tone={s.summary.playwright_available ? "ok" : "neutral"}>{s.summary.playwright_available ? "Playwright" : "static only"}</Badge>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          {!result || !st ? (
            <Card><EmptyState icon={<MonitorSmartphone size={26} aria-hidden />} title="No inspection loaded" hint="Choose a bundled fixture or paste HTML, then inspect. Findings appear here: forms, links, scripts, iframes, meta tags and comments." /></Card>
          ) : (
            <>
              <Card title={`Inspection result — ${result.fixture || "inline HTML"}`} actions={<Badge tone="ok">session #{result.session_id}</Badge>}>
                <div className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
                  <div><div className="label">Title</div><div className="break-words">{st.title || "(none)"}</div></div>
                  <div><div className="label">Links</div><div>{st.link_count}</div></div>
                  <div><div className="label">Forms</div><div>{st.forms.length}</div></div>
                  <div><div className="label">Comments</div><div>{st.comment_count}</div></div>
                </div>
                {st.comments.length > 0 && (
                  <div className="mt-3">
                    <div className="label">HTML comments (sanitized — may contain developer notes or leftover secrets)</div>
                    <div className="space-y-1">{st.comments.map((c, i) => <div key={i} className="mono rounded border border-border bg-bg0 p-1.5 text-xs break-all">{c}</div>)}</div>
                  </div>
                )}
              </Card>

              <Card title="Forms and input fields">
                {st.forms.length === 0 ? <div className="text-xs text-muted">No form elements found.</div> : (
                  <div className="space-y-3">
                    {st.forms.map((f, i) => (
                      <div key={i} className="rounded-md border border-border bg-bg0 p-3 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone="info">{f.method.toUpperCase()}</Badge>
                          <span className="mono break-all">{f.action || "(same page)"}</span>
                        </div>
                        {f.inputs.length === 0 ? <div className="mt-1 text-muted">No named inputs detected.</div> : (
                          <TableWrap className="mt-2">
                            <table className="table-base">
                              <thead><tr><th>Name</th><th>Type</th></tr></thead>
                              <tbody>{f.inputs.map((inp, j) => <tr key={j}><td className="mono">{inp.name || "(unnamed)"}</td><td>{inp.type}</td></tr>)}</tbody>
                            </table>
                          </TableWrap>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Card title={`Scripts (${st.scripts.length})`}>
                  {st.scripts.length === 0 ? <div className="text-xs text-muted">No script tags found.</div> : <div className="max-h-52 space-y-1 overflow-auto">{st.scripts.map((s, i) => <div key={i} className="mono break-all rounded border border-border bg-bg0 p-1.5 text-xs">{s}</div>)}</div>}
                </Card>
                <Card title={`Iframes (${st.iframes.length})`}>
                  {st.iframes.length === 0 ? <div className="text-xs text-muted">No iframes found.</div> : <div className="max-h-52 space-y-1 overflow-auto">{st.iframes.map((s, i) => <div key={i} className="mono break-all rounded border border-border bg-bg0 p-1.5 text-xs">{s}</div>)}</div>}
                </Card>
                <Card title={`Links (${st.links.length} listed of ${st.link_count})`}>
                  {st.links.length === 0 ? <div className="text-xs text-muted">No links found.</div> : <div className="max-h-64 space-y-1 overflow-auto">{st.links.map((s, i) => <div key={i} className="mono break-all rounded border border-border bg-bg0 p-1.5 text-xs">{s || "(empty href)"}</div>)}</div>}
                </Card>
                <Card title="Meta tags and base elements">
                  {st.meta && Object.keys(st.meta).length ? <CodeBlock className="max-h-64">{prettyJson(st.meta)}</CodeBlock> : <div className="text-xs text-muted">No meta tags found.</div>}
                </Card>
              </div>

              <Card title="Optional Playwright offline rendering" actions={<Badge tone={pw?.available ? "ok" : "neutral"}>{pw?.available ? "executed" : "not available"}</Badge>}>
                {pw?.available ? (
                  <div className="space-y-3 text-xs">
                    <div className="text-muted">{pw.note}</div>
                    <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                      <div><div className="label">Title</div><div>{String(pwRes.title || "-")}</div></div>
                      <div><div className="label">Rendered links</div><div>{Array.isArray(pwRes.links) ? pwRes.links.length : 0}</div></div>
                      <div><div className="label">Storage keys (names only)</div><div>{Array.isArray(pwRes.localStorageKeys) ? pwRes.localStorageKeys.length : 0} local · {Array.isArray(pwRes.sessionStorageKeys) ? pwRes.sessionStorageKeys.length : 0} session</div></div>
                      <div><div className="label">Console messages</div><div>{Array.isArray(pwRes.console) ? pwRes.console.length : 0}</div></div>
                    </div>
                    {pwRes.error ? <ErrorBox message={String(pwRes.error)} /> : <details><summary className="cursor-pointer text-accent">Dynamic result JSON</summary><CodeBlock className="mt-2 max-h-72">{prettyJson(pwRes)}</CodeBlock></details>}
                  </div>
                ) : (
                  <div className="text-xs text-muted">{pw?.note || "Playwright is an optional dependency. Static HTML inspection was used. Install the optional playwright Python package and run 'playwright install chromium' on a development machine to enable offline headless rendering."}</div>
                )}
              </Card>
            </>
          )}
        </div>
      </div>
    </Section>
  );
}
