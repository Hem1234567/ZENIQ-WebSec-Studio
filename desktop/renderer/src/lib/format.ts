export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "-";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "-";
  const d = new Date(value.endsWith("Z") || value.includes("+") ? value : `${value}Z`);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString();
}

export function timeAgo(value: string | null | undefined): string {
  if (!value) return "-";
  const d = new Date(value.endsWith("Z") || value.includes("+") ? value : `${value}Z`);
  const diff = Date.now() - d.getTime();
  if (Number.isNaN(diff)) return value ?? "-";
  const sec = Math.max(0, Math.floor(diff / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return `${Math.floor(hr / 24)}d ago`;
}

export type Tone = "neutral" | "info" | "ok" | "warn" | "danger" | "accent";

export function severityTone(sev: string | null | undefined): Tone {
  switch ((sev || "").toLowerCase()) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warn";
    case "low":
      return "info";
    case "informational":
      return "neutral";
    default:
      return "neutral";
  }
}

export function statusTone(status: string | null | undefined): Tone {
  switch ((status || "").toLowerCase()) {
    case "completed":
    case "performed":
    case "solved":
    case "intact":
    case "ok":
    case "running":
      return "ok";
    case "completed_with_warnings":
    case "paused":
    case "queued":
      return "warn";
    case "failed":
    case "error":
    case "cancelled":
    case "interrupted":
    case "mismatch":
      return "danger";
    case "skipped":
      return "neutral";
    case "not_applicable":
    case "unsupported":
      return "info";
    default:
      return "neutral";
  }
}

export function stateTone(state: string | null | undefined): Tone {
  switch ((state || "").toLowerCase()) {
    case "analyst verified":
    case "corroborated":
    case "remediated":
      return "ok";
    case "observed":
      return "info";
    case "rejected":
      return "danger";
    case "hypothesis":
      return "warn";
    default:
      return "neutral";
  }
}

export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function truncate(text: string, max = 80): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max - 1)}…`;
}

export function safePercent(value: number | null | undefined): number {
  if (value === null || value === undefined || Number.isNaN(value)) return 0;
  return Math.max(0, Math.min(100, value));
}
