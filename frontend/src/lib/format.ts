// Display helpers. Codes from the API are mapped to readable labels; unknown codes fall back to a
// humanised form of the code itself (never to invented data).

export const humanize = (code: string | null | undefined): string =>
  code ? code.replace(/[_:]+/g, " ").replace(/\s+/g, " ").trim().replace(/^\w/, (c) => c.toUpperCase()) : "—";

export const usd = (value: number, digits = 4): string =>
  `$${value.toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;

export const compact = (value: number): string =>
  Intl.NumberFormat("en-US", { notation: value >= 10_000 ? "compact" : "standard", maximumFractionDigits: 1 }).format(value);

export const pct = (value: number): string => `${value.toLocaleString("en-US", { maximumFractionDigits: 1 })}%`;

export const shortId = (id: string): string => (id.length > 12 ? `${id.slice(0, 8)}…` : id);

export const dateTime = (iso: string | null | undefined): string => {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
};

const EVENT_NAMES: Record<string, string> = {
  phi_tokenized: "PHI tokenized",
  detokenized: "De-tokenized",
  residual_check: "Residual PHI scan",
  outbox_written: "Outbox record written",
  outbound_blocked: "Outbound request blocked",
};

export const eventName = (code: string): string => EVENT_NAMES[code] ?? humanize(code);

export const REVIEW_REASONS: Record<string, string> = {
  model_flagged: "Escalated by agent per SOP",
  unreadable: "Unreadable letter",
  phi_residual: "Possible PHI remained",
  ner_unavailable: "PHI detector unavailable",
  ner_error: "PHI detector error",
  token_lookalike: "Token look-alike in letter",
  identity_not_located: "Patient identity not located",
  ingest_rejected: "Malformed file",
  budget_exceeded: "Budget limit reached",
  outbound_blocked: "Outbound PHI guard blocked",
  response_rejected: "Model response rejected",
  provider_error: "Model provider error",
  model_refusal: "Model refused",
  no_final_action: "No final action from agent",
  unexpected_error: "Unexpected error",
};

export const reviewReason = (code: string | null): string => (code ? REVIEW_REASONS[code] ?? humanize(code) : "—");

export const TOOL_LABELS: Record<string, string> = {
  search_sop: "Search SOP",
  route_to_work_queue: "Route",
  draft_appeal: "Draft appeal",
  flag_for_human_review: "Flag for review",
};
