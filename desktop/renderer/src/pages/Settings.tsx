import { useCallback, useEffect, useState } from "react";
import { Database, RotateCcw, Save } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { formatDate } from "../lib/format";
import { useAppStore } from "../store/appStore";
import { Badge, Button, Card, ErrorBox, Field, Input, Modal, Section, Select, Spinner } from "../components/ui";

type Settings = Record<string, Record<string, any>>;

export default function Settings() {
  const toast = useAppStore((s) => s.toast);
  const setTheme = useAppStore((s) => s.setTheme);
  const projects = useAppStore((s) => s.projects);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [backup, setBackup] = useState<{ path: string; filename: string; size: number } | null>(null);
  const [restorePath, setRestorePath] = useState("");
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setSettings(await api.get<Settings>("/settings"));
      setError("");
    } catch (err) {
      setError(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const patch = (section: string, key: string, value: unknown) => {
    setSettings((prev) => (prev ? { ...prev, [section]: { ...prev[section], [key]: value } } : prev));
  };

  const save = async () => {
    if (!settings) return;
    setSaving(true);
    try {
      const res = await api.put<Settings>("/settings", { settings });
      setSettings(res);
      const theme = res.general?.theme === "light" ? "light" : "dark";
      setTheme(theme);
      const density = res.appearance?.density === "compact" ? "compact" : "comfortable";
      document.documentElement.setAttribute("data-density", density);
      document.documentElement.style.setProperty("--font-size", `${Number(res.appearance?.font_size) || 14}px`);
      toast("ok", "Settings saved.");
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const runBackup = async () => {
    setBusy(true);
    try {
      const res = await api.post<{ path: string; filename: string; size: number }>("/settings/backup");
      setBackup(res);
      toast("ok", `Backup written: ${res.filename}`);
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const runRestore = async () => {
    setBusy(true);
    try {
      const res = await api.post<{ restored: boolean; safety_backup: string }>("/settings/restore", { path: restorePath.trim() });
      toast("ok", `Database restored. Safety backup saved: ${res.safety_backup}`);
      setConfirmRestore(false);
      setRestorePath("");
      await load();
    } catch (err) {
      toast("err", errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (error && !settings) return <ErrorBox message={error} onRetry={() => void load()} />;
  if (!settings) return <Spinner label="Loading settings…" />;
  const g = settings.general || {};
  const a = settings.appearance || {};
  const sec = settings.security || {};
  const sd = sec.scope_defaults || {};
  const ai = settings.ai || {};

  return (
    <Section
      title="Settings"
      description="Preferences are stored in the local SQLite database. Secrets for AI providers are stored encrypted, never as plaintext settings."
      actions={<Button variant="primary" onClick={() => void save()} loading={saving}><Save size={13} aria-hidden /> Save settings</Button>}
    >
      {error && <div className="mb-3"><ErrorBox message={error} /></div>}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card title="General">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Language">
              <Select value={g.language || "en"} onChange={(e) => patch("general", "language", e.target.value)} options={[{ value: "en", label: "English" }]} />
            </Field>
            <Field label="Theme">
              <Select value={g.theme || "dark"} onChange={(e) => patch("general", "theme", e.target.value)} options={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }]} />
            </Field>
            <Field label="Startup behavior">
              <Select value={g.startup_behavior || "dashboard"} onChange={(e) => patch("general", "startup_behavior", e.target.value)} options={[{ value: "dashboard", label: "Open dashboard" }, { value: "analyzer", label: "Open Auto Web Analyzer" }]} />
            </Field>
            <Field label="Notifications">
              <Select value={g.notifications ? "on" : "off"} onChange={(e) => patch("general", "notifications", e.target.value === "on")} options={[{ value: "on", label: "Enabled" }, { value: "off", label: "Disabled" }]} />
            </Field>
            <Field label="Default project">
              <Select
                value={String(g.default_project_id ?? "")}
                onChange={(e) => patch("general", "default_project_id", e.target.value ? Number(e.target.value) : null)}
                options={[{ value: "", label: "None" }, ...projects.map((p) => ({ value: String(p.id), label: p.name }))]}
              />
            </Field>
            <Field label="Default assessment profile">
              <Select value={g.default_profile || "standard"} onChange={(e) => patch("general", "default_profile", e.target.value)} options={["quick", "standard", "comprehensive"].map((p) => ({ value: p, label: p }))} />
            </Field>
            <Field label="Default export directory" className="col-span-2" hint="Used as a suggested location. Reports are always stored in the local reports folder.">
              <Input value={g.default_export_dir || ""} onChange={(e) => patch("general", "default_export_dir", e.target.value)} placeholder="C:\\Users\\you\\Documents\\Reports" />
            </Field>
          </div>
        </Card>

        <Card title="Appearance">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Accent colour" hint="Applied to CSS variables at runtime.">
              <Input type="color" value={a.accent || "#36B9F5"} onChange={(e) => patch("appearance", "accent", e.target.value)} className="h-9 p-1" />
            </Field>
            <Field label="Font size (px)">
              <Input type="number" min={12} max={18} value={a.font_size ?? 14} onChange={(e) => patch("appearance", "font_size", Number(e.target.value) || 14)} />
            </Field>
            <Field label="Interface density">
              <Select value={a.density || "comfortable"} onChange={(e) => patch("appearance", "density", e.target.value)} options={[{ value: "comfortable", label: "Comfortable" }, { value: "compact", label: "Compact" }]} />
            </Field>
          </div>
          <p className="mt-2 text-xs text-muted">The dark theme is default. The light theme is available from the top bar as well.</p>
        </Card>

        <Card title="Backend and tools">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Backend port" hint="Read from the runtime environment at startup (ZENIQ_PORT). Change requires a restart.">
              <Input value={settings.backend?.port ?? 8765} readOnly disabled />
            </Field>
            <Field label="Backend startup timeout (s)">
              <Input type="number" min={5} max={120} value={settings.backend?.startup_timeout ?? 30} onChange={(e) => patch("backend", "startup_timeout", Number(e.target.value) || 30)} />
            </Field>
            <Field label="Concurrent job limit" hint="Configurable with the ZENIQ_MAX_JOBS environment variable (1-8).">
              <Input type="number" min={1} max={8} value={settings.tools?.max_concurrent_jobs ?? 3} onChange={(e) => patch("tools", "max_concurrent_jobs", Math.max(1, Math.min(8, Number(e.target.value) || 3)))} />
            </Field>
          </div>
          <p className="mt-2 text-xs text-muted">ZENIQ binds the backend to 127.0.0.1 and requires the per-launch local access token on every API request.</p>
        </Card>

        <Card title="AI">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Privacy mode">
              <Select value={ai.privacy_mode ? "on" : "off"} onChange={(e) => patch("ai", "privacy_mode", e.target.value === "on")} options={[{ value: "on", label: "On" }, { value: "off", label: "Off" }]} />
            </Field>
            <Field label="Redact secrets before sending">
              <Select value={ai.redact === false ? "off" : "on"} onChange={(e) => patch("ai", "redact", e.target.value === "on")} options={[{ value: "on", label: "Always on" }, { value: "off", label: "Off (local only)" }]} />
            </Field>
            <Field label="Local-only mode" hint="Blocks OpenAI-compatible cloud providers.">
              <Select value={ai.local_only ? "on" : "off"} onChange={(e) => patch("ai", "local_only", e.target.value === "on")} options={[{ value: "on", label: "Local only" }, { value: "off", label: "Local + optional cloud" }]} />
            </Field>
          </div>
          <p className="mt-2 text-xs text-muted">Providers are configured in the AI Assistant. API keys are encrypted with a local key file and never stored in the database in plaintext.</p>
        </Card>

        <Card title="Security policy defaults">
          <div className="grid grid-cols-2 gap-3">
            <Field label="Default max requests"><Input type="number" min={1} max={30} value={sd.max_requests ?? 5} onChange={(e) => patch("security", "scope_defaults", { ...sd, max_requests: Number(e.target.value) || 5 })} /></Field>
            <Field label="Default timeout (s)"><Input type="number" min={1} max={30} value={sd.timeout_s ?? 10} onChange={(e) => patch("security", "scope_defaults", { ...sd, timeout_s: Number(e.target.value) || 10 })} /></Field>
            <Field label="Max response bytes"><Input type="number" min={1024} max={5242880} step={1024} value={sd.max_response_bytes ?? 524288} onChange={(e) => patch("security", "scope_defaults", { ...sd, max_response_bytes: Number(e.target.value) || 524288 })} /></Field>
            <Field label="Max redirects"><Input type="number" min={0} max={10} value={sd.max_redirects ?? 3} onChange={(e) => patch("security", "scope_defaults", { ...sd, max_redirects: Number(e.target.value) || 0 })} /></Field>
            <Field label="Evidence size limit (MB)"><Input type="number" min={1} max={2048} value={sec.evidence_max_mb ?? 200} onChange={(e) => patch("security", "evidence_max_mb", Number(e.target.value) || 200)} /></Field>
            <Field label="Audit logging">
              <Select value={sec.audit_logging === false ? "off" : "on"} onChange={(e) => patch("security", "audit_logging", e.target.value === "on")} options={[{ value: "on", label: "Enabled" }, { value: "off", label: "Disabled" }]} />
            </Field>
          </div>
          <div className="mt-3 space-y-1.5 text-xs">
            <div className="flex items-center gap-2"><Badge tone="ok">Always enforced</Badge> Ordinary retrieval consent, scope enforcement, import-only policy, no active scanning / brute force / port probing / exploitation.</div>
            <div className="flex items-center gap-2"><Badge tone="info">Operator controlled</Badge> Fixture mode is selected per job and restricted to loopback targets in the backend.</div>
          </div>
        </Card>

        <Card title="Storage, backup and restore">
          <div className="space-y-3">
            <div className="text-xs"><span className="text-muted">Data folder: </span><span className="mono break-all">{settings.storage?.data_dir || "-"}</span></div>
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={() => void runBackup()} loading={busy}><Database size={13} aria-hidden /> Back up database</Button>
              {backup && <span className="text-xs text-muted">Saved {backup.filename} at {formatDate(new Date().toISOString())}</span>}
            </div>
            <div className="border-t border-border pt-3">
              <Field label="Restore from backup file" hint="Cancel active jobs first. A safety backup of the current database is created automatically.">
                <Input value={restorePath} onChange={(e) => setRestorePath(e.target.value)} placeholder="C:\\Users\\you\\AppData\\Local\\ZENIQ-WebSec-Studio\\exports\\zeniq-backup-....db" />
              </Field>
              <Button className="mt-2" variant="danger" onClick={() => setConfirmRestore(true)} disabled={!restorePath.trim()}><RotateCcw size={13} aria-hidden /> Restore database</Button>
            </div>
            <p className="text-[11px] text-muted">Evidence files are never modified. Cleanup of old reports is manual from the Reports page.</p>
          </div>
        </Card>
      </div>

      <Modal
        open={confirmRestore}
        title="Restore database"
        onClose={() => setConfirmRestore(false)}
        footer={<><Button onClick={() => setConfirmRestore(false)}>Cancel</Button><Button variant="danger" loading={busy} onClick={() => void runRestore()}>Restore from backup</Button></>}
      >
        <p className="text-sm">Replace the current database with the backup at <span className="mono break-all">{restorePath}</span>? A safety backup of the current state is written first. Evidence files on disk are not touched.</p>
      </Modal>
    </Section>
  );
}
