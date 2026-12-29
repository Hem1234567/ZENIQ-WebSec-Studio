import { api } from "./api";
import type { EvidenceItem } from "../types";

export interface EvidenceFields {
  project_id?: number | null;
  case_id?: number | null;
  challenge_id?: number | null;
  category?: string;
  notes?: string;
}

function stringFields(fields: EvidenceFields): Record<string, string> {
  const out: Record<string, string> = {};
  if (fields.project_id) out.project_id = String(fields.project_id);
  if (fields.case_id) out.case_id = String(fields.case_id);
  if (fields.challenge_id) out.challenge_id = String(fields.challenge_id);
  if (fields.category) out.category = fields.category;
  if (fields.notes) out.notes = fields.notes;
  return out;
}

/** Pick a local file with a hidden input element, then upload it as evidence. */
export function pickLocalFile(accept?: string): Promise<File | null> {
  return new Promise((resolve) => {
    const input = document.createElement("input");
    input.type = "file";
    if (accept) input.accept = accept;
    input.style.display = "none";
    document.body.appendChild(input);
    input.addEventListener("change", () => {
      const file = input.files && input.files[0] ? input.files[0] : null;
      input.remove();
      resolve(file);
    });
    input.click();
  });
}

export async function uploadEvidenceFile(file: File, fields: EvidenceFields = {}): Promise<EvidenceItem> {
  return api.upload<EvidenceItem>("/evidence/upload", file, stringFields(fields));
}

export async function uploadEvidenceFromPath(path: string, fields: EvidenceFields = {}): Promise<EvidenceItem> {
  const body: Record<string, unknown> = { path, ...fields };
  return api.post<EvidenceItem>("/evidence/import-path", body);
}

/** Select a local path (Electron dialog when available, otherwise prompt). */
export async function choosePath(kind: "file" | "directory"): Promise<string | null> {
  if (typeof window !== "undefined" && window.zeniq) {
    return kind === "directory" ? window.zeniq.selectDirectory() : window.zeniq.selectFile();
  }
  const value = window.prompt(kind === "directory" ? "Enter the local folder path" : "Enter the local file path");
  return value && value.trim() ? value.trim() : null;
}
