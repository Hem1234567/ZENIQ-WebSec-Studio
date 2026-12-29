import { create } from "zustand";
import { api, errorMessage, getWsUrl, initApi } from "../lib/api";
import type { Project, SystemStatus } from "../types";

export type ToastKind = "ok" | "err" | "info";
export interface Toast {
  id: number;
  kind: ToastKind;
  message: string;
}

export interface JobEventMessage {
  job_id: string;
  seq: number;
  stage: string;
  event_type: string;
  status: string;
  progress: number | null;
  message: string;
  ts: string;
}

type EventListener = (event: JobEventMessage) => void;
const listeners = new Set<EventListener>();
export function onJobEvent(cb: EventListener): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

interface AppState {
  ready: boolean;
  bootError: string;
  backendConnected: boolean;
  backendVersion: string;
  mode: string;
  wsConnected: boolean;
  projects: Project[];
  currentProjectId: number | null;
  toasts: Toast[];
  systemStatus: SystemStatus | null;
  activeJobs: { id: string; target: string; status: string; progress: number }[];
  init: () => Promise<void>;
  loadProjects: () => Promise<void>;
  setCurrentProject: (id: number | null) => void;
  toast: (kind: ToastKind, message: string) => void;
  dismissToast: (id: number) => void;
  refreshStatus: () => Promise<void>;
  refreshActiveJobs: () => Promise<void>;
  setTheme: (theme: "dark" | "light") => void;
}

let toastSeq = 1;
let socket: WebSocket | null = null;

export const useAppStore = create<AppState>((set, get) => ({
  ready: false,
  bootError: "",
  backendConnected: false,
  backendVersion: "",
  mode: "browser",
  wsConnected: false,
  projects: [],
  currentProjectId: null,
  toasts: [],
  systemStatus: null,
  activeJobs: [],

  init: async () => {
    try {
      const info = await initApi();
      set({ backendVersion: info.version, mode: info.mode });
      const savedProject = Number(localStorage.getItem("zeniq.project") || "");
      const savedTheme = localStorage.getItem("zeniq.theme");
      if (savedTheme === "light") document.documentElement.classList.add("light");
      await get().loadProjects();
      if (savedProject && get().projects.some((p) => p.id === savedProject)) {
        set({ currentProjectId: savedProject });
      } else if (get().projects.length > 0) {
        set({ currentProjectId: get().projects[0].id });
      }
      set({ ready: true, backendConnected: true });
      void get().refreshStatus();
      connectSocket(set, get);
    } catch (err) {
      set({ ready: true, bootError: errorMessage(err), backendConnected: false });
    }
  },

  loadProjects: async () => {
    const projects = await api.get<Project[]>("/projects");
    set({ projects });
  },

  setCurrentProject: (id) => {
    if (id) localStorage.setItem("zeniq.project", String(id));
    else localStorage.removeItem("zeniq.project");
    set({ currentProjectId: id });
  },

  toast: (kind, message) => {
    const id = toastSeq++;
    set({ toasts: [...get().toasts, { id, kind, message }] });
    window.setTimeout(() => get().dismissToast(id), kind === "err" ? 7000 : 4000);
  },

  dismissToast: (id) => set({ toasts: get().toasts.filter((t) => t.id !== id) }),

  refreshStatus: async () => {
    try {
      const status = await api.get<SystemStatus>("/system/status");
      set({ systemStatus: status, backendConnected: true });
    } catch {
      set({ backendConnected: false });
    }
  },

  refreshActiveJobs: async () => {
    try {
      const jobs = await api.get<{ id: string; target: string; status: string; progress: number }[]>("/jobs?limit=50");
      set({ activeJobs: jobs.filter((j) => ["queued", "running", "paused"].includes(j.status)) });
    } catch {
      // ignore
    }
  },

  setTheme: (theme) => {
    localStorage.setItem("zeniq.theme", theme);
    document.documentElement.classList.toggle("light", theme === "light");
  },
}));

function connectSocket(
  set: (partial: Partial<AppState>) => void,
  _get: () => AppState
): void {
  if (socket) {
    try {
      socket.close();
    } catch {
      // ignore
    }
  }
  try {
    socket = new WebSocket(getWsUrl());
  } catch {
    return;
  }
  socket.onopen = () => set({ wsConnected: true });
  socket.onclose = () => {
    set({ wsConnected: false });
    window.setTimeout(() => connectSocket(set, _get), 4000);
  };
  socket.onerror = () => {
    set({ wsConnected: false });
  };
  socket.onmessage = (raw) => {
    try {
      const msg = JSON.parse(String(raw.data));
      if (msg.type === "job_event") {
        const event = msg as JobEventMessage;
        listeners.forEach((cb) => cb(event));
      }
    } catch {
      // ignore malformed events
    }
  };
}
