export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

let apiRoot = "/api";
let token = "";
let backendWsUrl = "";

export async function initApi(): Promise<{ baseUrl: string; mode: string; version: string }> {
  const bridge = window.zeniq;
  if (bridge) {
    const info = await bridge.getBackendInfo();
    apiRoot = `${info.backendUrl}/api`;
    token = info.token || "";
    backendWsUrl = info.backendUrl.replace(/^http/, "ws") + "/ws";
    return { baseUrl: info.backendUrl, mode: info.mode, version: info.version };
  }
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  backendWsUrl = `${proto}://${window.location.host}/ws`;
  return { baseUrl: window.location.origin, mode: "browser", version: "1.0.0" };
}

export function getWsUrl(): string {
  return token ? `${backendWsUrl}?token=${encodeURIComponent(token)}` : backendWsUrl;
}

export function authHeaders(): Record<string, string> {
  return token ? { "X-ZENIQ-Token": token } : {};
}

function errorDetail(payload: unknown, status: number): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const detail = (payload as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d) => (d && typeof d === "object" && "msg" in d ? String((d as { msg: unknown }).msg) : JSON.stringify(d)))
        .join("; ");
    }
    return JSON.stringify(detail);
  }
  return `Request failed with HTTP ${status}`;
}

export interface RequestOptions {
  method?: string;
  body?: unknown;
  formData?: FormData;
  timeoutMs?: number;
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const controller = new AbortController();
  const timer = options.timeoutMs ? setTimeout(() => controller.abort(), options.timeoutMs) : undefined;
  try {
    const headers: Record<string, string> = { ...authHeaders() };
    let body: BodyInit | undefined;
    if (options.formData) {
      body = options.formData;
    } else if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    const res = await fetch(`${apiRoot}${path}`, {
      method: options.method || "GET",
      headers,
      body,
      signal: controller.signal,
    });
    const text = await res.text();
    let payload: unknown = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
    }
    if (!res.ok) {
      throw new ApiError(res.status, errorDetail(payload, res.status));
    }
    return payload as T;
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError(408, "The request timed out.");
    }
    throw new ApiError(0, "Cannot reach the local backend. Check that it is running.");
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export const api = {
  get: <T>(path: string, timeoutMs?: number) => apiFetch<T>(path, { timeoutMs }),
  post: <T>(path: string, body?: unknown, timeoutMs?: number) => apiFetch<T>(path, { method: "POST", body: body ?? {}, timeoutMs }),
  put: <T>(path: string, body: unknown) => apiFetch<T>(path, { method: "PUT", body }),
  patch: <T>(path: string, body: unknown) => apiFetch<T>(path, { method: "PATCH", body }),
  del: <T>(path: string) => apiFetch<T>(path, { method: "DELETE" }),
  upload: <T>(path: string, file: File, fields: Record<string, string>) => {
    const fd = new FormData();
    fd.append("file", file, file.name);
    Object.entries(fields).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "") fd.append(k, v);
    });
    return apiFetch<T>(path, { method: "POST", formData: fd, timeoutMs: 120000 });
  },
};

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

/** Download a binary or text file from an authenticated API path. */
export async function downloadWithAuth(path: string, filename: string): Promise<void> {
  const res = await fetch(`${apiRoot}${path}`, { headers: { ...authHeaders() } });
  if (!res.ok) {
    let detail = `Download failed with HTTP ${res.status}`;
    try {
      detail = errorDetail(await res.json(), res.status);
    } catch {
      // keep default
    }
    throw new ApiError(res.status, detail);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function streamChat(
  providerId: number,
  messages: { role: "user" | "assistant"; content: string }[],
  redact: boolean,
  onDelta: (text: string) => void,
  onError: (message: string) => void
): Promise<void> {
  try {
    const res = await fetch(`${apiRoot}/ai/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify({ provider_id: providerId, messages, redact }),
    });
    if (!res.ok || !res.body) {
      const text = await res.text();
      let msg = `HTTP ${res.status}`;
      try {
        msg = errorDetail(JSON.parse(text), res.status);
      } catch {
        // keep default
      }
      onError(msg);
      return;
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split("\n\n");
      buffer = parts.pop() ?? "";
      for (const part of parts) {
        const line = part.trim();
        if (!line.startsWith("data:")) continue;
        try {
          const payload = JSON.parse(line.slice(5).trim()) as { delta?: string; error?: string; done?: boolean };
          if (payload.error) onError(payload.error);
          if (payload.delta) onDelta(payload.delta);
        } catch {
          // ignore malformed chunk
        }
      }
    }
  } catch (err) {
    onError(errorMessage(err));
  }
}
