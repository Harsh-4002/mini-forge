// Typed client for the local Mini-Forge API. Every number on screen comes from these calls;
// the API never returns raw PHI (identifiers arrive as tokens such as [[CLAIM_NUMBER_1]]).

// The API listens on loopback port 8000. By default the dashboard calls it on the same host name the page was
// opened with (localhost or 127.0.0.1): browsers treat those two as different sites, and the API refuses
// cross-site state-changing requests, so mixing them would make uploads and batch runs fail with 403.
// NEXT_PUBLIC_API_BASE, if set at build time, overrides this.
const LOOPBACK_PAGE_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function apiBase(): string {
  if (process.env.NEXT_PUBLIC_API_BASE) return process.env.NEXT_PUBLIC_API_BASE;
  if (typeof window !== "undefined" && LOOPBACK_PAGE_HOSTS.has(window.location.hostname)) {
    return `http://${window.location.hostname}:8000`;
  }
  return "http://127.0.0.1:8000";
}

export class ApiError extends Error {
  constructor(public status: number, public code: string) {
    super(`API ${status}: ${code}`);
  }
}

// State-changing calls carry the API's per-process request token (CSRF protection). The token is read from
// /api/session, which only this dashboard's origin can read; it is refreshed once if the API restarted.
let sessionToken: Promise<{ header: string; csrf_token: string }> | null = null;

function session() {
  sessionToken ??= fetch(`${apiBase()}/api/session`, { cache: "no-store" }).then((r) => {
    if (!r.ok) throw new ApiError(r.status, "session_unavailable");
    return r.json();
  });
  sessionToken.catch(() => (sessionToken = null));
  return sessionToken;
}

async function request<T>(path: string, init?: RequestInit, retried = false): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  const headers = new Headers(init?.headers);
  if (method !== "GET" && method !== "HEAD") {
    const s = await session();
    headers.set(s.header, s.csrf_token);
  }
  const res = await fetch(`${apiBase()}${path}`, { ...init, headers, cache: "no-store" });
  if (res.status === 403 && method !== "GET" && !retried) {
    const body = await res.clone().json().catch(() => null);
    if (body?.detail === "csrf_token_invalid") {
      sessionToken = null; // API restarted: fetch a fresh token once
      return request<T>(path, init, true);
    }
  }
  if (!res.ok) {
    let code = res.statusText;
    try {
      const body = await res.json();
      code = body.detail ?? body.error ?? code;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, String(code));
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<Health>("/api/health"),
  overview: () => request<Overview>("/api/overview"),
  batches: () => request<BatchList>("/api/batches"),
  batch: (id: string) => request<BatchDetail>(`/api/batches/${encodeURIComponent(id)}`),
  documents: (batch = "latest") => request<DocumentList>(`/api/documents?batch=${encodeURIComponent(batch)}`),
  document: (correlationId: string) => request<DocumentDetail>(`/api/documents/${encodeURIComponent(correlationId)}`),
  reviewQueue: () => request<ReviewQueue>("/api/review-queue"),
  acknowledge: (correlationId: string) =>
    request<{ acknowledged: boolean; already: boolean }>(
      `/api/review-queue/${encodeURIComponent(correlationId)}/ack`,
      { method: "POST" },
    ),
  sops: () => request<SopList>("/api/sops"),
  policies: () => request<Policies>("/api/policies"),
  audit: (params: { correlation_id?: string; event?: string; batch?: string; limit?: number }) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
    return request<AuditPage>(`/api/audit?${q.toString()}`);
  },
  evaluation: (batch = "latest") => request<EvalReport>(`/api/eval/${encodeURIComponent(batch)}`),
  usage: (batch = "latest") => request<Usage>(`/api/usage?batch=${encodeURIComponent(batch)}`),
  startBatch: (body: { root: string; subdir?: string; provider?: "mock" | "anthropic" }) =>
    request<{ batch_id: string; status: string }>("/api/batches", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  uploadLetter: (file: File, provider?: "mock" | "anthropic") => {
    const form = new FormData();
    form.append("file", file);
    const q = provider ? `?provider=${provider}` : "";
    return request<{ correlation_id: string; batch_id: string; status: string }>(`/api/letters${q}`, {
      method: "POST",
      body: form,
    });
  },
};

// ---------------------------------------------------------------- types (mirror the API)

export interface Health {
  status: string;
  provider: string;
  model: string;
  ner: string;
  time: string;
  live_runs_enabled: boolean;
  live_runs_unavailable: "disabled_on_server" | "no_api_key" | null;
}

export interface BatchSummary {
  documents: number;
  completed: number;
  fail_closed: number;
  errors: number;
  not_processed?: number;
  skipped_duplicates?: number;
  recovered?: number;
  human_review: number;
  policy_denials: number;
  model_calls: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
}

export interface LeakScanSummary {
  detections_model_requests: number;
  total_detections: number;
  requests_scanned: number;
  self_test_passed: boolean;
  disclaimer: string;
}

export interface Overview {
  latest_batch: null | {
    batch_id: string;
    model: string;
    started_at: string;
    finished_at: string;
    summary: BatchSummary;
    kpis: {
      letters: number;
      auto_routed_pct: number;
      human_review_pct: number;
      policy_denials: number;
      fail_closed: number;
      outbound_blocked: number;
      security_signals: number;
      cost_usd: number;
      avg_cost_usd: number;
    };
    categories: Record<string, number>;
    work_queues: Record<string, number>;
    leak_scan: LeakScanSummary | null;
  };
  recent_batches: { batch_id: string; model: string; started_at: string; summary: BatchSummary }[];
  running: { batch_id: string; status: string; started_at: string }[];
}

export interface BatchList {
  batches: { batch_id: string; model: string; agent: string; started_at: string; finished_at: string; summary: BatchSummary }[];
  jobs: { batch_id: string; status: string; started_at: string; finished_at?: string; kind: string; error?: string }[];
  roots: string[];
}

export interface DenyRecord {
  tool: string;
  reason: string;
}

export interface DocumentRow {
  document_id: string;
  correlation_id: string;
  batch_id: string;
  status: "completed" | "fail_closed" | "error" | "not_processed" | "skipped_duplicate" | "recovered";
  category: string | null;
  action: string | null;
  sop_id: string | null;
  human_review: boolean;
  human_review_reason: string | null;
  carc: string | null;
  carc_status: string | null;
  billed_amount: number | null;
  phi_status: string;
  phi_reasons: string[];
  executed_tools: string[];
  denied_calls: DenyRecord[];
  security_signals: string[];
  outbox_files: string[];
  model: string;
  model_calls: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  started_at: string;
  finished_at: string;
  policy_denials: number;
  work_queue: string | null;
}

export interface BatchDetail {
  batch_id: string;
  model?: string;
  agent?: string;
  started_at?: string;
  finished_at?: string;
  summary?: BatchSummary;
  job: { status: string; error?: string } | null;
  documents: DocumentRow[];
}

export interface DocumentList {
  batch_id: string;
  documents: DocumentRow[];
}

export interface AuditEvent {
  ts: string;
  event: string;
  correlation_id: string;
  batch_id: string | null;
  document_id: string | null;
  step: number | null;
  data: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

export interface ModelCall {
  ts: string;
  step: number | null;
  attempt: number;
  model: string;
  stop_reason: string | null;
  tool_calls: string[];
  usage: { input_tokens: number; output_tokens: number; cache_read_tokens: number } | null;
  cost_usd: number;
  latency_ms: number;
  correlation_id: string;
}

export interface OutboxRecord {
  tool: string;
  seq: number;
  created_at: string;
  work_queue?: string;
  action?: string;
  category?: string;
  sop_id?: string;
  fields: Record<string, string>;
  note?: string;
  reason?: string;
  letter?: string;
  records_to_attach?: string[];
  policy: { rule: string; detokenized: string[] };
}

export interface EvalRow {
  document_id: string;
  correlation_id: string;
  status: string;
  match: Record<string, boolean>;
  expected: Record<string, unknown>;
  actual: Record<string, unknown>;
  explanation: string;
}

export interface DocumentDetail {
  batch_id: string;
  document: DocumentRow;
  tokenized_letter: string | null;
  timeline: AuditEvent[];
  model_calls: ModelCall[];
  outbox: OutboxRecord[];
  evaluation: EvalRow | null;
  acknowledged: boolean;
}

export interface ReviewItem extends DocumentRow {
  batch_started_at: string;
  acknowledged: boolean;
}

export interface ReviewQueue {
  items: ReviewItem[];
  open: number;
}

export interface Sop {
  sop_id: string;
  title: string;
  status: string | null;
  owner: string | null;
  last_reviewed: string | null;
  indexed: boolean;
  exclusion_reason: string | null;
  kind: string | null;
  category: string | null;
  carc: string | null;
  action: string | null;
  work_queue: string | null;
  body: string;
}

export interface SopList {
  sops: Sop[];
  carc_map: Record<string, string>;
}

export interface Policies {
  default: string;
  rules: { tool: string; effect: "allow" | "deny"; when: Record<string, unknown> | null; detokenize: string[] }[];
  work_queues: Record<string, string>;
  agents: {
    name: string;
    description: string;
    allowed_tools: string[];
    max_steps: number;
    max_tokens_per_run: number;
    max_cost_usd_per_run: number;
  }[];
}

export interface AuditPage {
  total: number;
  events: AuditEvent[];
  chain: { ok: boolean; events: number; first_bad_line: number | null; reason: string | null };
  event_counts: Record<string, number>;
}

export interface EvalReport {
  batch_id: string;
  model: string;
  letters: number;
  labelled: number;
  accuracy: Record<string, { correct: number; total: number; pct: number | null }>;
  failures: { document_id: string; field: string; expected: unknown; actual: unknown; explanation: string }[];
  per_letter: EvalRow[];
  policy_denials: { total: number; audited_denials: number; by_tool_reason: Record<string, number> };
  usage: BatchSummary & { max_letter_cost_usd: number; cost_cap_per_letter_usd: number | null; letters_over_cap: number };
  audit_chain: { ok: boolean; events: number; first_bad_line: number | null };
  leak_scan: {
    method: string;
    labelled_values: number;
    variants: number;
    scanned: { model_requests: number; model_responses: number; audit_events: number; results_files: number };
    detections: { model_requests: number; model_responses: number; audit: number; results: number };
    leak_count_model_requests: number;
    total_detections: number;
    findings: { location: string; record: number; document_id: string; field: string; kind: string }[];
    self_test: { values_expected: number; values_found_in_sources: number; passed: boolean };
    disclaimer: string;
  };
}

export interface Usage {
  batch_id: string;
  model: string;
  summary: BatchSummary;
  limits: { max_steps: number; max_tokens_per_run: number; max_cost_usd_per_run: number } | null;
  letters: {
    correlation_id: string;
    document_id: string;
    category: string | null;
    model_calls: number;
    input_tokens: number;
    output_tokens: number;
    cost_usd: number;
  }[];
  calls: ModelCall[];
  history: { batch_id: string; model: string; started_at: string; cost_usd: number; input_tokens: number; output_tokens: number; letters: number }[];
}
