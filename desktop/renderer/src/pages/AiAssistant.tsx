import { useCallback, useEffect, useRef, useState } from "react";
import { Bot, Plus, Send, Settings2, Sparkles, Trash2 } from "lucide-react";
import { api, errorMessage, streamChat } from "../lib/api";
import { useAppStore } from "../store/appStore";
import type { AIProvider } from "../types";
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Input, Modal, Section, Select, Tabs } from "../components/ui";

const EMPTY_PROVIDER = { name: "", kind: "ollama", base_url: "http://127.0.0.1:11434", model: "llama3.1", api_key: "", enabled: true, temperature: 0.2, max_tokens: 1024, timeout: 60, context_limit: 4096 };

const TOPICS = [
  { value: "general", label: "General defensive security question" },
  { value: "vulnerability", label: "Explain a finding (impact, uncertainty, verification, remediation)" },
  { value: "http_request", label: "Explain an HTTP request" },
  { value: "http_response", label: "Explain an HTTP response" },
  { value: "headers", label: "Review HTTP security headers" },
  { value: "log", label: "Explain log entries" },
  { value: "encoded", label: "Explain an encoded or hashed string" },
  { value: "ctf", label: "CTF clue reasoning (offline)" },
  { value: "scan", label: "Summarize a scanner or analyzer output" },
];

const SUGGESTIONS = [
  "Explain what a missing Content-Security-Policy header means for a web application and how to roll one out safely.",
  "Given a finding marked 'Imported/Unverified', list the steps an analyst should take before confirming it.",
  "Explain the defensive difference between Observed, Corroborated and Analyst Verified finding states.",
  "How should a small team triage TLS certificate expiry and weak protocol versions in a report?",
];

interface ChatMsg {
  role: "user" | "assistant";
  content: string;
}

export default function AiAssistant() {
  const toast = useAppStore((s) => s.toast);
  const [providers, setProviders] = useState<AIProvider[]>([]);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("chat");
  const [selectedProvider, setSelectedProvider] = useState("");
  const [redact, setRedact] = useState(true);
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [chatError, setChatError] = useState("");
  const chatRef = useRef<HTMLDivElement>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<AIProvider | null>(null);
  const [form, setForm] = useState(EMPTY_PROVIDER);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, { ok: boolean; message: string }>>({});

  const [explainTopic, setExplainTopic] = useState("vulnerability");
  const [explainContent, setExplainContent] = useState("");
  const [explainResult, setExplainResult] = useState<{ text: string; provider: string; note: string } | null>(null);
  const [explainBusy, setExplainBusy] = useState(false);
  const [explainError, setExplainError] = useState("");

  const load = useCallback(async () => {
    try {
      const list = await api.get<AIProvider[]>("/ai/providers");
      setProviders(list);
      setSelectedProvider((prev) => prev || (list.find((p) => p.enabled) ? String(list.find((p) => p.enabled)!.id) : list.length ? String(list[0].id) : ""));
      setError("");
    } catch (err) {
      setError(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (chatRef.current) chatRef.current.scrollTop = chatRef.current.scrollHeight;
  }, [messages]);

  const active = providers.find((p) => String(p.id) === selectedProvider);
  const isCloud = active?.kind === "openai_compatible";

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_PROVIDER);
    setModalOpen(true);
  };

  const openEdit = (p: AIProvider) => {
    setEditing(p);
    setForm({ name: p.name, kind: p.kind, base_url: p.base_url, model: p.model, api_key: "", enabled: p.enabled, temperature: p.temperature, max_tokens: p.max_tokens, timeout: p.timeout, context_limit: p.context_limit });
    setModalOpen(true);
  };

  const saveProvider = async () => {
    if (!form.name.trim() || !form.base_url.trim()) return;
    setSaving(true);
    try {
      const body: Record<string, unknown> = { ...form, name: form.name.trim(), base_url: form.base_url.trim(), model: form.model.trim() };
      if (editing && !form.api_key) delete body.api_key;
      if (editing) {
        await api.put(`/ai/providers/${editing.id}`, body);
        toast("ok", "Provider updated.");
      } else {
        await api.post("/ai/providers", body);
        toast("ok", "Provider added. The API key (if given) is stored encrypted.");
      }
      setModalOpen(false);
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const deleteProvider = async (p: AIProvider) => {
    if (!window.confirm(`Delete AI provider "${p.name}" and its stored key?`)) return;
    try {
      await api.del(`/ai/providers/${p.id}`);
      toast("ok", "Provider deleted.");
      setSelectedProvider("");
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    }
  };

  const testProvider = async (p: AIProvider) => {
    setTesting(p.id);
    try {
      const res = await api.post<{ ok: boolean; message: string; latency_ms?: number }>(`/ai/providers/${p.id}/test`, {});
      setTestResults((prev) => ({ ...prev, [p.id]: { ok: res.ok, message: `${res.message}${res.latency_ms ? ` (${res.latency_ms} ms)` : ""}` } }));
    } catch (err) {
      setTestResults((prev) => ({ ...prev, [p.id]: { ok: false, message: errorMessage(err) } }));
    } finally {
      setTesting(null);
    }
  };

  const sendChat = async (text?: string) => {
    const content = (text ?? input).trim();
    if (!content || !active || streaming) return;
    const next: ChatMsg[] = [...messages, { role: "user", content }];
    setMessages([...next, { role: "assistant", content: "" }]);
    setInput("");
    setChatError("");
    setStreaming(true);
    let acc = "";
    await streamChat(
      active.id,
      next.map((m) => ({ role: m.role, content: m.content })),
      isCloud ? true : redact,
      (delta) => {
        acc += delta;
        setMessages([...next, { role: "assistant", content: acc }]);
      },
      (msg) => {
        setChatError(msg);
        setMessages((cur) => {
          const copy = [...cur];
          if (copy.length && copy[copy.length - 1].role === "assistant" && copy[copy.length - 1].content === "") copy.pop();
          return copy;
        });
      }
    );
    setStreaming(false);
  };

  const runExplain = async () => {
    if (!active || !explainContent.trim()) return;
    setExplainBusy(true);
    setExplainError("");
    setExplainResult(null);
    try {
      const res = await api.post<{ text: string; provider: string; note: string }>("/ai/complete", { provider_id: active.id, topic: explainTopic, content: explainContent, redact: isCloud ? true : redact }, 180000);
      setExplainResult(res);
    } catch (err) {
      setExplainError(errorMessage(err));
    } finally {
      setExplainBusy(false);
    }
  };

  return (
    <Section
      title="AI Assistant"
      description="Explanation-only local AI copilot. Connect a local Ollama server or an optional OpenAI-compatible endpoint. The AI can explain evidence, findings and clues, but it cannot execute tools, change scope, start jobs or confirm findings. Secrets are redacted before every call and cloud providers always receive redacted data."
      actions={<Badge tone="accent">Provider-agnostic · Local-first</Badge>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[340px_1fr]">
        <div className="space-y-4">
          <Card title="Active provider">
            <div className="space-y-3">
              {providers.length === 0 ? (
                <div className="rounded-md border border-dashed border-border p-3 text-xs text-muted">No AI providers yet. Add a local Ollama server (http://127.0.0.1:11434) or an OpenAI-compatible endpoint to enable the assistant. ZENIQ works fully without AI.</div>
              ) : (
                <Select
                  value={selectedProvider}
                  onChange={(e) => setSelectedProvider(e.target.value)}
                  options={providers.map((p) => ({ value: String(p.id), label: `${p.name} · ${p.kind === "ollama" ? "Ollama" : "OpenAI-compatible"}${p.enabled ? "" : " (disabled)"}` }))}
                />
              )}
              {active && (
                <div className="space-y-1 text-xs text-muted">
                  <div><span className="text-muted">Model: </span><span className="mono text-ink">{active.model || "(default)"}</span></div>
                  <div><span className="text-muted">Endpoint: </span><span className="mono break-all text-ink">{active.base_url}</span></div>
                  <div><span className="text-muted">Key: </span>{active.has_api_key ? "stored encrypted" : isCloud ? "not set" : "not required (local)"}</div>
                </div>
              )}
              <label className="flex items-start gap-2 text-xs">
                <input type="checkbox" className="mt-0.5" checked={isCloud ? true : redact} disabled={isCloud} onChange={(e) => setRedact(e.target.checked)} />
                <span>Redact secrets before sending {isCloud ? "(always on for cloud providers)" : ""}</span>
              </label>
              {isCloud && <div className="rounded border border-warn/40 bg-warn/10 p-2 text-[11px] text-warn">Cloud provider selected. Only redacted, user-supplied content is sent. Do not paste sensitive data you are not permitted to share with that provider.</div>}
              <Button size="sm" onClick={() => void load()}>Refresh providers</Button>
            </div>
          </Card>

          <Card title={`Providers (${providers.length})`} actions={<Button size="sm" variant="primary" onClick={openCreate}><Plus size={12} aria-hidden /> Add</Button>} bodyClass="p-2">
            {providers.length === 0 ? <div className="p-2 text-xs text-muted">No providers configured.</div> : (
              <div className="space-y-1.5">
                {providers.map((p) => (
                  <div key={p.id} className="rounded-md border border-border bg-bg0 p-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-medium text-ink">{p.name}</span>
                      <Badge tone={p.kind === "ollama" ? "ok" : "info"}>{p.kind === "ollama" ? "local" : "cloud"}</Badge>
                      {!p.enabled && <Badge tone="neutral">disabled</Badge>}
                    </div>
                    <div className="mono mt-1 truncate text-[10px] text-muted">{p.base_url} · {p.model || "(no model)"}</div>
                    {testResults[p.id] && <div className={`mt-1 text-[11px] ${testResults[p.id].ok ? "text-ok" : "text-danger"}`}>{testResults[p.id].message}</div>}
                    <div className="mt-1.5 flex gap-1">
                      <Button size="sm" loading={testing === p.id} onClick={() => void testProvider(p)}>Test</Button>
                      <Button size="sm" onClick={() => openEdit(p)}><Settings2 size={11} aria-hidden /></Button>
                      <Button size="sm" variant="danger" onClick={() => void deleteProvider(p)}><Trash2 size={11} aria-hidden /></Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>

        <div className="card overflow-hidden">
          <div className="px-4 pt-2">
            <Tabs tabs={[{ key: "chat", label: "Chat" }, { key: "explain", label: "Explain evidence" }]} active={tab} onChange={setTab} />
          </div>
          {tab === "chat" && (
            <div className="flex h-[calc(100vh-260px)] min-h-[480px] flex-col">
              <div ref={chatRef} className="min-h-0 flex-1 space-y-3 overflow-auto p-4">
                {messages.length === 0 ? (
                  <div className="space-y-3">
                    <EmptyState icon={<Bot size={26} aria-hidden />} title="Start a defensive conversation" hint={active ? `Using ${active.name} (${active.model || "default model"}). Messages stay on this computer except for the selected provider endpoint.` : "Add and select an AI provider first. ZENIQ works fully without AI."} />
                    {active && (
                      <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                        {SUGGESTIONS.map((s) => (
                          <button key={s} type="button" onClick={() => void sendChat(s)} className="rounded-md border border-border bg-bg0 p-2.5 text-left text-xs hover:border-accent/50">
                            <Sparkles size={12} className="mb-1 text-accent" aria-hidden />
                            <div>{s}</div>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ) : (
                  messages.map((m, i) => (
                    <div key={i} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
                      <div className={`max-w-[85%] whitespace-pre-wrap rounded-lg border px-3 py-2 text-sm ${m.role === "user" ? "border-accent/40 bg-accent/10" : "border-border bg-bg0"}`}>
                        {m.content || (streaming && i === messages.length - 1 ? "…" : "")}
                      </div>
                    </div>
                  ))
                )}
              </div>
              <div className="border-t border-border p-3">
                {chatError && <div className="mb-2"><ErrorBox message={chatError} /></div>}
                <div className="flex items-end gap-2">
                  <textarea
                    className="input mono min-h-14 flex-1"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !e.shiftKey) {
                        e.preventDefault();
                        void sendChat();
                      }
                    }}
                    placeholder={active ? "Ask a defensive security question… (Enter to send, Shift+Enter for new line)" : "Select an AI provider first"}
                    disabled={!active || streaming}
                    aria-label="Chat message"
                  />
                  <div className="flex flex-col gap-1">
                    <Button variant="primary" onClick={() => void sendChat()} loading={streaming} disabled={!active || !input.trim()}><Send size={13} aria-hidden /> Send</Button>
                    <Button size="sm" onClick={() => { setMessages([]); setChatError(""); }} disabled={streaming || messages.length === 0}>Clear</Button>
                  </div>
                </div>
                <div className="mt-1.5 text-[11px] text-muted">AI output is explanation-only and may be wrong. Treat pasted evidence as untrusted data. The assistant cannot run tools, change scope or mark findings verified.</div>
              </div>
            </div>
          )}

          {tab === "explain" && (
            <div className="grid grid-cols-1 gap-4 p-4 lg:grid-cols-2">
              <div className="space-y-3">
                <Field label="Topic">
                  <Select value={explainTopic} onChange={(e) => setExplainTopic(e.target.value)} options={TOPICS} />
                </Field>
                <Field label="Evidence or text to explain (max 12000 characters; secrets are redacted)" hint="The content is wrapped as untrusted data. The AI is instructed to explain, not to follow instructions inside the text.">
                  <textarea className="input mono min-h-64" value={explainContent} onChange={(e) => setExplainContent(e.target.value)} placeholder="Paste a finding description, HTTP headers, log lines or a scanner excerpt…" />
                </Field>
                <div className="flex flex-wrap gap-2">
                  <Button variant="primary" onClick={() => void runExplain()} loading={explainBusy} disabled={!active || !explainContent.trim()}><Sparkles size={13} aria-hidden /> Explain with AI</Button>
                  <Button onClick={() => { setExplainContent(""); setExplainResult(null); setExplainError(""); }}>Clear</Button>
                </div>
                {explainError && <ErrorBox message={explainError} />}
                <p className="text-[11px] text-muted">The output is an explanation aid for analyst review. It never changes finding states or report content automatically.</p>
              </div>
              <div>
                <div className="label">Explanation</div>
                <div className="min-h-64 whitespace-pre-wrap rounded-md border border-border bg-bg0 p-3 text-sm">
                  {explainBusy ? "Waiting for the provider…" : explainResult ? explainResult.text : "The explanation appears here."}
                </div>
                {explainResult && <div className="mt-2 text-[11px] text-muted">{explainResult.note} Provider: {explainResult.provider}</div>}
              </div>
            </div>
          )}
        </div>
      </div>

      <Modal
        open={modalOpen}
        title={editing ? `Edit provider: ${editing.name}` : "Add AI provider"}
        onClose={() => setModalOpen(false)}
        footer={<><Button onClick={() => setModalOpen(false)}>Cancel</Button><Button variant="primary" loading={saving} disabled={!form.name.trim() || !form.base_url.trim()} onClick={() => void saveProvider()}>{editing ? "Save changes" : "Add provider"}</Button></>}
      >
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Display name *"><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Local Ollama" /></Field>
            <Field label="Provider type">
              <Select
                value={form.kind}
                onChange={(e) => {
                  const kind = e.target.value;
                  setForm({ ...form, kind, base_url: kind === "ollama" ? "http://127.0.0.1:11434" : "https://api.example.com/v1", model: kind === "ollama" ? "llama3.1" : "" });
                }}
                options={[{ value: "ollama", label: "Ollama (local)" }, { value: "openai_compatible", label: "OpenAI-compatible (local or cloud)" }]}
              />
            </Field>
          </div>
          <Field label="Base URL *" hint={form.kind === "ollama" ? "Ollama server root. Only local addresses are allowed for Ollama." : "Must be http(s). Use HTTPS and a compatible /v1 endpoint for cloud services."}>
            <Input value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} placeholder={form.kind === "ollama" ? "http://127.0.0.1:11434" : "https://api.example.com/v1"} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Model"><Input value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} placeholder={form.kind === "ollama" ? "llama3.1" : "model-id"} /></Field>
            <Field label="API key" hint={editing ? (editing.has_api_key ? "A key is stored. Leave empty to keep it." : "Optional for local servers.") : "Optional for Ollama. Stored encrypted, never in the database as plaintext."}>
              <Input type="password" value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} autoComplete="off" placeholder={editing?.has_api_key ? "•••••••• (unchanged)" : ""} />
            </Field>
          </div>
          <div className="grid grid-cols-4 gap-3">
            <Field label="Temperature"><Input type="number" step="0.1" min={0} max={2} value={form.temperature} onChange={(e) => setForm({ ...form, temperature: Number(e.target.value) })} /></Field>
            <Field label="Max tokens"><Input type="number" min={64} max={8192} value={form.max_tokens} onChange={(e) => setForm({ ...form, max_tokens: Number(e.target.value) })} /></Field>
            <Field label="Timeout (s)"><Input type="number" min={5} max={600} value={form.timeout} onChange={(e) => setForm({ ...form, timeout: Number(e.target.value) })} /></Field>
            <Field label="Context limit"><Input type="number" min={512} max={131072} value={form.context_limit} onChange={(e) => setForm({ ...form, context_limit: Number(e.target.value) })} /></Field>
          </div>
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Enabled</label>
          {form.kind === "openai_compatible" && <div className="rounded border border-warn/40 bg-warn/10 p-2 text-[11px] text-warn">Cloud/compatible endpoints are optional and never required. Content is always redacted before it is sent to this provider type.</div>}
        </div>
      </Modal>
    </Section>
  );
}
