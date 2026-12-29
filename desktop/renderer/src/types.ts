export interface Project {
  id: number;
  name: string;
  description: string;
  category: string;
  created_at?: string;
  updated_at?: string;
  finding_count?: number;
  evidence_count?: number;
  job_count?: number;
  target_count?: number;
}

export interface EvidenceItem {
  id: number;
  filename: string;
  stored_path?: string;
  sha256: string;
  size: number;
  mime: string;
  category: string;
  source: string;
  notes: string;
  project_id: number | null;
  case_id: number | null;
  challenge_id: number | null;
  job_id: string | null;
  created_at: string | null;
}

export interface Finding {
  id: number;
  project_id?: number | null;
  job_id?: string | null;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  affected: string;
  parameter: string;
  source: string;
  description: string;
  remediation: string;
  references: string[];
  cwe: string;
  owasp: string;
  validation_state: string;
  created_at?: string | null;
  evidence_links?: { evidence_id: number | null; evidence_ref: string; note: string }[];
  evidence?: EvidenceItem[];
}

export interface JobStage {
  id?: number;
  stage_no: number;
  key: string;
  name: string;
  status: string;
  progress: number;
  message: string;
  started_at: string | null;
  ended_at: string | null;
  data?: Record<string, unknown>;
}

export interface Coverage {
  check_key: string;
  name: string;
  stage: string;
  status: string;
  reason: string;
  detail?: Record<string, unknown>;
}

export interface JobEvent {
  seq: number;
  stage: string;
  event_type: string;
  status: string;
  progress: number | null;
  message: string;
  ts: string | null;
}

export interface Job {
  id: string;
  project_id: number | null;
  module: string;
  job_kind?: string;
  tool: string;
  target: string;
  profile: string;
  status: string;
  progress: number;
  error: string;
  created_at: string | null;
  started_at: string | null;
  ended_at: string | null;
  active?: boolean;
  finding_count?: number;
}

export interface AnalyzerPlan {
  profile: string;
  profile_name: string;
  target: { url: string; origin: string; host: string; scheme: string; port: number };
  scope: {
    allowed_origins: string[];
    exclusions: string[];
    fixture_mode: boolean;
    limits: { max_requests: number; timeout_s: number; max_response_bytes: number; max_redirects: number };
    authorization_ref: string;
    ownership_verified: boolean;
  };
  stages: { no: number; key: string; name: string; planned: boolean; reason: string }[];
  checks: { key: string; name: string; stage: string; planned: boolean; reason?: string }[];
  warnings: string[];
  policy: Record<string, boolean>;
}

export interface AnalyzerJobDetail extends Job {
  plan: AnalyzerPlan | null;
  stages: JobStage[];
  coverage: Coverage[];
  findings: Finding[];
  evidence: EvidenceItem[];
  imported_reports: { id: number; filename: string; format: string; sha256: string; summary: Record<string, unknown> }[];
  events: JobEvent[];
  scope: { revision: number; scope: Record<string, unknown>; authorization_ref: string; confirmed_at: string | null } | null;
}

export interface ToolInfo {
  id: number;
  name: string;
  category: string;
  description: string;
  integration: string;
  installed: boolean;
  version: string;
  executable_path: string;
  license: string;
  source_url: string;
  docs_url: string;
  runtime: string;
  last_checked: string | null;
  last_error: string;
  metadata: Record<string, unknown>;
}

export interface ReportInfo {
  id: number;
  project_id: number | null;
  job_id: string | null;
  case_id?: number | null;
  challenge_id?: number | null;
  kind: string;
  fmt: string;
  title: string;
  filename: string;
  path: string;
  created_at: string | null;
}

export interface AIProvider {
  id: number;
  name: string;
  kind: "ollama" | "openai_compatible";
  base_url: string;
  model: string;
  has_api_key: boolean;
  enabled: boolean;
  temperature: number;
  max_tokens: number;
  timeout: number;
  context_limit: number;
}

export interface SystemStatus {
  backend: string;
  db: string;
  active_jobs: number;
  max_concurrent_jobs: number;
  tools_installed: number;
  tools_total: number;
  tools_missing: string[];
  memory: {
    total_mb: number | null;
    available_mb: number | null;
    used_percent: number | null;
    process_mb: number | null;
    cpu_percent: number | null;
  };
  version: string;
  data_dir: string;
}
