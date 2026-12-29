import { useEffect, useMemo, useState } from "react";
import { ArrowRightLeft, FlaskConical, Hash } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { useAppStore } from "../store/appStore";
import { Badge, Button, CodeBlock, CopyButton, Field, Section, Tabs } from "../components/ui";

interface ActionInfo {
  key: string;
  explanation: string;
}

interface TransformResult {
  action: string;
  input_length: number;
  output: string;
  explanation: string;
}

interface BatchResult {
  action: string;
  results: { index: number; ok: boolean; output?: string; error?: string }[];
}

interface HashCandidate {
  type: string;
  length: number;
  note?: string;
  candidate?: string;
}

export default function PayloadLab() {
  const toast = useAppStore((s) => s.toast);
  const [actions, setActions] = useState<ActionInfo[]>([]);
  const [tab, setTab] = useState("single");
  const [action, setAction] = useState("");
  const [input, setInput] = useState("");
  const [result, setResult] = useState<TransformResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [batchAction, setBatchAction] = useState("");
  const [batchInput, setBatchInput] = useState("");
  const [batchResult, setBatchResult] = useState<BatchResult | null>(null);
  const [batchBusy, setBatchBusy] = useState(false);
  const [batchError, setBatchError] = useState("");
  const [hashInput, setHashInput] = useState("");
  const [hashResult, setHashResult] = useState<HashCandidate[] | null>(null);
  const [hashBusy, setHashBusy] = useState(false);

  useEffect(() => {
    api.get<ActionInfo[]>("/payloads/actions")
      .then((list) => {
        setActions(list);
        if (list.length) {
          setAction(list[0].key);
          setBatchAction(list[0].key);
        }
      })
      .catch((err) => toast("err", errorMessage(err)));
  }, [toast]);

  const current = useMemo(() => actions.find((a) => a.key === action), [actions, action]);

  const transform = async () => {
    setBusy(true);
    setError("");
    try {
      setResult(await api.post<TransformResult>("/payloads/transform", { action, text: input }));
    } catch (err) {
      setError(errorMessage(err));
      setResult(null);
    } finally {
      setBusy(false);
    }
  };

  const runBatch = async () => {
    const items = batchInput.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (items.length === 0) {
      setBatchError("Enter at least one line.");
      return;
    }
    setBatchBusy(true);
    setBatchError("");
    try {
      setBatchResult(await api.post<BatchResult>("/payloads/batch", { action: batchAction, items }));
    } catch (err) {
      setBatchError(errorMessage(err));
      setBatchResult(null);
    } finally {
      setBatchBusy(false);
    }
  };

  const identifyHash = async () => {
    setHashBusy(true);
    try {
      const res = await api.post<{ candidates: HashCandidate[] }>("/payloads/hash-id", { action: action || "hash_id", text: hashInput });
      setHashResult(res.candidates);
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setHashBusy(false);
    }
  };

  return (
    <Section
      title="Payload Laboratory"
      description="Offline encoding, decoding, hashing and text transforms for analyst use. ZENIQ does not send payloads to targets and has no active exploitation, fuzzing or WAF-bypass automation."
      actions={<Badge tone="accent">Offline only</Badge>}
    >
      <div className="card overflow-hidden">
        <div className="px-4 pt-2">
          <Tabs
            tabs={[{ key: "single", label: "Single transform" }, { key: "batch", label: "Batch transform" }, { key: "hash", label: "Hash identifier" }]}
            active={tab}
            onChange={setTab}
          />
        </div>
        <div className="p-4">
          {tab === "single" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                <Field label="Transformation" hint={current?.explanation}>
                  <select className="input" value={action} onChange={(e) => setAction(e.target.value)}>
                    {actions.map((a) => <option key={a.key} value={a.key}>{a.key}</option>)}
                  </select>
                </Field>
                <Field label="Input (never sent to a target)">
                  <textarea className="input mono min-h-48" value={input} onChange={(e) => setInput(e.target.value)} placeholder="Paste text, token, encoded value or hash here" />
                </Field>
                <div className="flex gap-2">
                  <Button variant="primary" onClick={() => void transform()} loading={busy} disabled={!action}><ArrowRightLeft size={13} aria-hidden /> Transform</Button>
                  <Button onClick={() => { setInput(""); setResult(null); setError(""); }}>Clear</Button>
                </div>
                {error && <div className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">{error}</div>}
                <p className="text-[11px] text-muted">Use the output for defensive analysis, decoding captured evidence or writing detection content. ZENIQ accepts no responsibility for use against systems without authorization.</p>
              </div>
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="label mb-0">Output</div>
                  {result && <CopyButton text={result.output} />}
                </div>
                <CodeBlock className="min-h-48 max-h-[520px]">{result ? result.output : "The result appears here."}</CodeBlock>
                {result && <div className="text-xs text-muted">{result.explanation} · input {result.input_length} characters · output {result.output.length} characters</div>}
              </div>
            </div>
          )}

          {tab === "batch" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                <Field label="Transformation">
                  <select className="input" value={batchAction} onChange={(e) => setBatchAction(e.target.value)}>
                    {actions.map((a) => <option key={a.key} value={a.key}>{a.key}</option>)}
                  </select>
                </Field>
                <Field label="Items (one per line, maximum 500)">
                  <textarea className="input mono min-h-48" value={batchInput} onChange={(e) => setBatchInput(e.target.value)} placeholder={"alpha\nbeta\ngamma"} />
                </Field>
                <div className="flex items-center gap-2">
                  <Button variant="primary" onClick={() => void runBatch()} loading={batchBusy} disabled={!batchAction}><FlaskConical size={13} aria-hidden /> Run batch</Button>
                  <Button onClick={() => { setBatchInput(""); setBatchResult(null); setBatchError(""); }}>Clear</Button>
                </div>
                {batchError && <div className="rounded-md border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">{batchError}</div>}
              </div>
              <div>
                <div className="label">Batch results {batchResult ? `(${batchResult.results.filter((r) => r.ok).length}/${batchResult.results.length} succeeded)` : ""}</div>
                <div className="max-h-[520px] space-y-1 overflow-auto rounded-md border border-border bg-bg0 p-3">
                  {!batchResult ? <span className="text-xs text-muted">Results appear here.</span> : batchResult.results.map((r) => (
                    <div key={r.index} className="border-b border-border/60 pb-1 text-xs last:border-0">
                      <span className="text-muted">#{r.index + 1} </span>
                      {r.ok ? <span className="mono break-all">{r.output}</span> : <span className="text-danger">{r.error}</span>}
                    </div>
                  ))}
                </div>
                {batchResult && batchResult.results.length > 0 && (
                  <div className="mt-2"><CopyButton text={batchResult.results.filter((r) => r.ok).map((r) => r.output).join("\n")} label="Copy all outputs" /></div>
                )}
              </div>
            </div>
          )}

          {tab === "hash" && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                <Field label="Hash value" hint="Type is estimated from length and character set. Ambiguous results are listed as candidates.">
                  <textarea className="input mono min-h-24" value={hashInput} onChange={(e) => setHashInput(e.target.value)} placeholder="5d41402abc4b2a76b9719d911017c592" />
                </Field>
                <Button variant="primary" onClick={() => void identifyHash()} loading={hashBusy}><Hash size={13} aria-hidden /> Identify hash</Button>
              </div>
              <div>
                <div className="label">Candidates</div>
                {hashResult === null ? <div className="text-xs text-muted">Results appear here. ZENIQ does not crack, brute-force or look up hashes.</div> : hashResult.length === 0 ? (
                  <div className="text-xs text-muted">Not a recognised hexadecimal hash format. MD5, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 lengths are supported.</div>
                ) : (
                  <div className="space-y-2">
                    {hashResult.map((c, i) => (
                      <div key={i} className="rounded-md border border-border bg-bg0 p-2.5 text-xs">
                        <div className="font-medium text-ink">{c.type}</div>
                        <div className="text-muted">{c.length} hex characters{c.note ? ` · ${c.note}` : ""}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </Section>
  );
}
