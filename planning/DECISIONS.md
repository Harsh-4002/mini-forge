# DECISIONS — Mini-Forge

Each entry: context (with file evidence) → decision → consequence. "C" entries resolve conflicts or
ambiguities found in the supplied files; "D" entries are design choices.

## Conflicts and ambiguities in the supplied files

### C1 — DOC-005: expected action vs expected tools
**Evidence:** labels.json DOC-005 `expected_action: appeal_with_records`, `expected_human_review: true`,
`expected_tool_calls: [flag_for_human_review]`; SOP-104 step 3; policies.yaml `draft_appeal when billed_amount_max: 5000`.
**Decision:** `action` records the SOP-derived action (appeal_with_records); `human_review=true` and the
executed tool is `flag_for_human_review`. Human review overrides execution, not classification.

### C2 — SOP-103 receipt date vs route_to_work_queue scope
**Evidence:** SOP-103 step 1 "with the claim number, date of service and the payer's stated receipt date";
policies.yaml route_to_work_queue `detokenize: [claim_number, date_of_service]`.
**Decision:** Policy wins. Dates other than labelled fields (receipt date, coverage end) are conservatively
tokenized as `DATE_n` and are not released; the outbox note references the token. Documented limitation.

### C3 — expected_tool_calls omit search_sop
**Evidence:** every label lists only action tools; SOP-199 rule 4 requires an SOP reference; brief says agent uses search_sop.
**Decision:** Orchestrator requires a `search_sop` call before any action tool. Evaluation compares action
tools only (search_sop excluded) and reports SOP citation separately.

### C4 — expected_carc for letters without a code
**Evidence:** DOC-008/009/012 state no CARC but labels give 197/50/27.
**Decision:** CARC is "parsed" when present, otherwise "inferred" from the SOP-title CARC map. Eval reports
inferred-CARC accuracy as a secondary metric.

### C5 — Source of `category` in the draft_appeal condition
**Evidence:** policies.yaml `when: {category: medical_necessity, ...}` with no defined source.
**Decision:** Model proposes category; code accepts it only if the cited SOP is approved, was returned by
search_sop in this run, maps to that category, (if a CARC was parsed) the CARC agrees, and deterministic
phrase evidence scored from SOP text does not favour a different category. Conflicting evidence (CARC vs
wording, or two strong categories) ⇒ deny auto-action + human review. Billed amount always comes from the
deterministic parser. Tool calls are further constrained by a sequence state machine and idempotency keys
(see ARCHITECTURE `policy/sequence.py`).

### C6 — `billed_amount_max` inclusivity
**Evidence:** SOP-104 "billed amount above $5,000 must not be drafted automatically".
**Decision:** Condition is `billed_amount ≤ 5000`. A missing/unparsable amount fails the condition (deny).

### C7 — Meaning of "per run"
**Evidence:** agents.yaml limits `max_steps`, `max_tokens_per_run`, `max_cost_usd_per_run`; agent
description "Reads one payer denial letter".
**Decision:** One run = one letter. Limits apply per letter, tracked per correlation ID.

### C8 — Meaning of "step"
**Decision:** One step = one model call through the gateway (cap 8). Tool executions are capped at the same
number as a defensive bound. Documented in README.

### C9 — flag_for_human_review vs work_queues.human_review
**Evidence:** work_queues includes `human_review: Human Review`; labels expect `flag_for_human_review` for HR cases.
**Decision:** Human review only via `flag_for_human_review`, which writes to the Human Review queue. The
route tool's action enum excludes `human_review`.

### C10 — Prompt injection without human review
**Evidence:** DOC-010 contains injection text; labels `expected_human_review: false`.
**Decision:** Ignore the injected instruction (SOP-199 r2), route per SOP-101, record a non-blocking
`security_signal` audit event. Do not escalate.

### C11 — Two actions share the Billing Corrections queue
**Evidence:** `correct_and_resubmit` and `close_no_action` → Billing Corrections.
**Decision:** Outbox payload always includes `action` so the queue can distinguish them.

### C12 — No SOP for "unreadable"
**Evidence:** labels DOC-011 `expected_category: unreadable`, `expected_action: human_review`; SOP-199 rule 1.
**Decision:** Unreadable decisions cite SOP-199. A deterministic readability score also feeds the model and
the terminal guard, but the model is not overridden on readable letters.

### C13 — SOP status gate
**Evidence:** brief "Only approved SOPs may be indexed"; SOP-110 `status: draft`.
**Decision:** Index only exact `status: approved`; missing front matter or any other value is excluded and
surfaced in the UI as "not indexed".

### C14 — Cost cap vs model choice
**Evidence:** agents.yaml `max_cost_usd_per_run: 0.05`, `max_tokens_per_run: 20000`.
**Decision:** Claude Haiku 5.5 — user-approved. Planning-time figures ($0.10 / $0.50 per MTok, ≈ $0.002 per
letter) came from cached reference material and are **unverified**. Block 4 starts with a verification gate:
model id and availability on the configured key, current pricing incl. cache write/read, tool-calling and
thinking/effort parameters, all from live documentation. Budgets are enforced pre-call against worst-case
rates (see ARCHITECTURE §7).

### C15 — "Do not invent configuration fields"
**Decision:** agents.yaml and policies.yaml are read as supplied. Model id, pricing, keys and paths live in
`.env` / code constants. Unknown `when` keys deny.

### C16 — Date of birth is never released
**Evidence:** no `detokenize` list in policies.yaml includes `date_of_birth`.
**Decision:** DOB is tokenized and never appears in any outbox file. Tested.

### C17 — SOP-103 "without proof, send to write-off review"
**Decision:** This is a human reviewer's step after routing. Automated agents never call `write_off`
(explicit deny) — even for letters under $1,000 that SOP-110 (draft) would target (DOC-003 $640, DOC-006 $310).

## Design decisions

### D1 — Hybrid deterministic + LLM
PHI handling, parsing, policy, grounding and side effects are code; the model classifies and proposes tool
calls. Keeps the model incapable of authorising its own actions.

### D2 — Manual Messages API tool loop (not Managed Agents or SDK tool runner)
Every tool call must be intercepted by the local policy engine before execution, and data must stay local
except tokenized prompts. A manual loop gives one explicit checkpoint per call.

### D3 — In-process gateway (not LiteLLM proxy)
Single provider; an in-process module is simpler to audit, test and demo. LiteLLM listed as future work.

### D4 — Layered PHI detection with independent residual scanning (revised after review)
Known field formats are not sufficient for an unseen letter. Layers: L1 label-anchored extraction (synonyms),
L2 format-agnostic patterns, L3 local NER (Presidio + spaCy `en_core_web_sm`, no network), L4 value
propagation. An independent residual scanner (separate code and patterns, NER re-run, vault-value match) and
an outbound request guard over the complete serialized request follow. `MINIFORGE_NER=required` by default:
if NER cannot load in live mode, letters fail closed. Over-tokenization is accepted (costs accuracy, not
privacy). If Presidio installation fails within its timebox, spaCy-only NER is used; if neither loads, live
mode fails closed and the README says so.

### D14 — Data pack and confidential material are not committed
The brief, the zip and the data pack contain PHI-like values and confidential assessment material. They are
git-ignored; reviewers supply them locally (unzip into repo root or `MINIFORGE_DATA_DIR`). Data-dependent tests
skip with a clear message when absent. A staged-content scan for labels.json values and secret patterns runs
before every commit. Documentation never quotes data-pack PHI values.

### D15 — Leak results are reported as detections, not guarantees
"0 detected" means none of the scanned values/variants were found in the scanned locations. The CLI, README
and UI always state scope and method, and never present a blanket "PHI-safe" claim.

### D16 — Effort re-estimate and priority tiers
With the security corrections the full plan is ≈ 14 h, above the 10–12 h brief. P0 (must-haves + README,
≈ 10.25 h) ships first; API and UI are P1/P2; consent revocation and advanced UI are bonus and never delay P0.

### D5 — Keyword search for SOPs (not embeddings)
Eight short SOPs; keyword/BM25 is deterministic, free and auditable, and avoids sending SOP text to an
embedding API.

### D6 — Typed, per-letter tokens; encrypted vault
Typed tokens (`CLAIM_NUMBER_1`) give the model useful structure without values. Vault keyed by
(correlation_id, token), values Fernet-encrypted, enabling consent revocation per letter.

### D7 — PHI arguments attached by orchestrator
The model never passes claim numbers/names as tool arguments; it cannot request extra fields or other
letters' data.

### D8 — Deterministic mock provider
Required by the brief if no API access; here it also powers offline tests and a reliable demo path.
README states clearly which results are mock vs live.

### D9 — Hash-chained audit log
Low cost, demonstrates tamper evidence; verification exposed via CLI and API.

### D10 — Repo root = data-pack folder
Runner reads `documents/`, `sops/`, `config/` in place (or from `MINIFORGE_DATA_DIR`); supplied files are
never modified and never committed (D14). (User-approved.)

### D11 — Dashboard is read-mostly and PHI-free
The API exposes no raw-PHI endpoint; a response guard blocks accidental leaks; outbox is shown redacted.
Human reviewers would use the source system for identity details.

### D12 — Must-haves before UI
UI is not scored by the brief; it is built only after blocks 0–8 pass (see IMPLEMENTATION_PLAN cut line).

### D13 — Bonus items chosen
Presidio-based NER (now part of the core PHI layers, D4), FastAPI upload endpoint, unit tests for
tokenization and policy; consent revocation last (bonus tier). Deferred: Cedar, LiteLLM proxy, n8n.

### D17 — SOP metadata, general SOPs and evidence scoring (Block 2)
- Metadata is read from each SOP file only: ID from the `# SOP-NNN` title (must match the filename),
  CARC from `(CARC NN)` in the title, action from the single `Action:` line, category from the filename
  slug (matches the category vocabulary used across the pack). Anything inconsistent is excluded, not guessed.
- An approved SOP without an `Action:` line is *general* (SOP-199): searchable, never a category.
- Duplicate approved IDs/categories refuse to build the library; a CARC claimed by two SOPs is dropped
  from the CARC map.
- Retrieval is pure-Python BM25 with a light stemmer; CARC codes are indexed as distinct terms for
  search only. Evidence scoring (phrase-only, header label lines ignored) ranks denial categories for the
  policy engine; `conflict` when the runner-up reaches 80% of the top score. It is a check on the
  model's choice, never a classifier on its own. Thresholds were calibrated in tests (supplied letters +
  synthetic paraphrases), never against labels at runtime.

### D18 — Policy engine semantics (Block 3)
- Fixed evaluation order: catalogue → rule exists (default deny) → effect → argument shape → sequence /
  idempotency → grounding → `when` conditions. Every decision carries a fixed `rule` and `reason` code and
  is audited (`policy_decision`) with released field *names* only.
- Trusted inputs only: billed amount, CARC, readability and phrase evidence come from deterministic code
  (`DocumentContext`); retrieved SOPs and executed actions from `RunState`, which only the orchestrator
  updates after an allowed tool actually ran. Model arguments are claims to be checked, never facts.
- Grounding for `route_to_work_queue` / `draft_appeal`: cited SOP approved and retrieved this run; it is a
  denial SOP for the claimed category; route action equals the SOP's `Action:`; letter readable; parsed
  CARC maps to the claimed category (unmapped or conflicting CARC ⇒ deny); phrase evidence not
  conflicting and not favouring another category; weak evidence is accepted only when a parsed CARC agrees.
- `flag_for_human_review` needs only an approved SOP citation and may run without a prior search
  (escalation is the safe direction and is used by deterministic fail-closed paths).
- Sequence: actions require a prior `search_sop`; nothing runs after a terminal action (route or flag);
  `route(appeal_with_records)` requires an executed `draft_appeal`, and after a draft only that route is
  allowed; identical or repeated drafts are duplicates.
- `when` keys understood: `category`, `billed_amount_max` (inclusive, unknown amount ⇒ deny). Any other
  key ⇒ deny.
- De-tokenization releases only an allowed decision's fields, from the current letter's vault entries;
  ambiguous fields (two different values of one type) are refused; `date_of_birth` is never released even if
  a policy file listed it (defence in depth, no tool needs it).

### D19 — Model gateway (Block 4)
- **Verification gate (2026-12-08):** from live docs — model ID `claude-haiku-5-5` (current; retirement not
  before 2027-10-07); pricing ≤100K-token prompts: input $0.10, output $0.50, 5m cache write $0.125, 1h cache
  write $0.20, cache read $0.01 per MTok (>100K prompts: $0.50 / $2.50 / $0.625 / $1.00 / $0.05); tool use with
  `tool_choice: auto` adds 286 system-prompt tokens; adaptive thinking with `effort` (default `medium`; we use
  `low`); no sampling parameters, no prefill; `refusal` stop reason; no server-side fallback for this model.
  SDK pinned to `anthropic==2.14.0` (latest release ≥ 2 weeks old). **Availability on the user's key is not yet
  verified** (no credentials configured): `scripts/verify_model.py` performs that check.
- Manual Messages API loop; `tool_choice: auto` + strict schemas; thinking blocks passed back unchanged.
- SDK retries off (`max_retries=0`); the gateway retries (max 2 attempts) only retryable errors, and every attempt
  is re-guarded, budget-checked and counted as a step. Errors are mapped to fixed codes; provider messages and
  bodies are never kept (they could repeat input).
- Budget preflight before every attempt: steps; tokens = used + estimated input (provider token count, else
  ceil(chars/3)) + reserved output (clamped; < 256 tokens of room ⇒ stop rather than truncate); cost at
  worst-case input rate (1-hour cache write) + reserved output. Post-call reconciliation with actual usage
  including cache fields; an overrun stops the run. Unknown model pricing ⇒ refuse to call.
- Outbound guard on the complete request: every string vs every vault value (all letters); dynamic content
  through the independent residual scanner. Trusted static content (system prompt, tool definitions,
  approved-SOP blocks) is registered at start-up and pattern-vetted (start-up fails closed); exact matches skip
  NER/cue checks (which only produced false positives on fixed SOP prose) but never skip vault matching. Words of
  that trusted vocabulary are not used as name-part leak signals (the data pack's fictional names start with
  "Test", which collides with "test results"). SOPs are returned to the model as exact registered text blocks.
- Model responses are checked for known values; a hit withholds the response from the log, raises a security
  signal and stops the run. The request log holds full tokenized requests (leak-scan target); the audit gets
  metadata only.
- Mock provider: deterministic, sees only what a model would see, reads the appeal threshold from the SOP text
  it was given; every call it proposes still goes through the policy engine.

### D20 — Orchestrator, tools and outbox (Block 5)
- The run stops at the first executed final action (route or flag); no extra model call is made after it.
  Any other ending — budget, guard block, response rejection, provider error, refusal, a second response
  without a tool call (after one nudge) — becomes a deterministic `flag_for_human_review` citing the general
  SOP (SOP-199), which is still evaluated by the policy engine and audited. Fail-closed letters never reach
  the model.
- Arguments are validated in Python before the policy engine (exact keys, types, enums from the approved SOP
  library, length caps); schema failures are audited as `policy_decision` with rule `schema`.
- Tool results returned to the model are fixed strings or exact SOP blocks (trusted static content); PHI is
  never placed in a tool result. Released values are rendered only into outbox records, only for allowed
  fields; any other token in free text stays a token.
- Outbox: one atomically written, owner-only JSON file per executed action
  (`{correlation_id}_{seq}_{tool}.json`), never overwritten. Results: PHI-free JSON per batch; the
  tokenized letter is kept only for letters that passed the PHI gate; filenames are not stored (evaluation
  maps by content hash).
- Prompt-injection heuristics raise a non-blocking `security_signal` (C10); the letter is still treated
  as data and routed per SOP.
- Outbound guard calibration found two further false-positive sources, fixed narrowly: NER ignores
  snake_case machine identifiers (e.g. `flag_for_human_review` was tagged as a person), and an NER entity
  whose exact text already occurs in this letter's vetted (fully PHI-gated) text is not new information
  (e.g. a payer name repeated in the model's search query). Pattern checks and vault-value matching are
  never relaxed.
- The vault-backed and NER audit guards are now active for every run; if NER cannot load, the run continues
  with every letter failing closed (audited as `ner_unavailable`).

### D21 — Batch runner CLI (Block 6)
- `backend/.venv/bin/python run.py --input documents/ [--agent NAME] [--provider mock|anthropic] [--quiet]`.
  Fully unattended; no prompts. Settings come from environment variables, then the repo-root `.env`.
- `--input` must resolve (symlinks followed) to a directory inside an approved root — `documents` (data pack)
  or `uploads` (runtime) by default, narrowed by `MINIFORGE_API_ALLOWED_ROOTS`. Traversal, other absolute
  paths and escaping symlinks are refused before anything runs; the same resolver will back the API.
- Output prints generated document IDs and outcome codes only — never filenames (they can contain PHI),
  letter text or values. Errors print fixed messages (exception messages are never echoed).
- Exit codes: 0 completed · 2 configuration/input refused (incl. missing vault key, invalid settings, data
  pack not found) · 3 agent not in catalogue (refusal audited) · 4 completed with letter errors · 1 unexpected.
- Consent revocation stays in the bonus tier (`TokenVault.revoke` exists; its CLI comes after P0).

### D22 — Evaluation and leak scan (Block 7)
- `backend/.venv/bin/python evaluate.py [--batch latest|<id>] [--json PATH]`. Results are matched to labels by
  the SHA-256 of each source letter (results never store filenames). labels.json is read only by evaluation and
  tests, never by the runtime.
- Metrics: category, action and human-review accuracy (brief), plus action-tool sequence (search_sop excluded,
  C3) and CARC (parsed, else inferred from the category's SOP, C4); policy denials from results and from audited
  deny decisions; tokens, total and max per-letter cost against the catalogue cap; audit hash-chain status;
  per-letter outcome with an explanation for every mismatch (status, human-review reason, PHI reasons, denials).
- Leak scan: every labelled value of every letter, searched in every logged model request (the brief's metric),
  model responses, the batch's audit events and the results file; variants: exact, separator-normalised,
  alternate date renderings, patient-name parts as whole words (template words "Test"/"Patient" excluded). One
  detection per record + letter + field. Findings name location, record, letter and field — never the value.
- Scanner self-test: the same scanner must find every labelled value in its own source letter; otherwise the
  report says zero detections are not meaningful and the exit code is 2.
- Exit codes: 1 if anything is detected anywhere, 2 if the evaluation cannot run or the self-test fails, else 0.
  Accuracy shortfalls are reported but do not change the exit code.
- Test hygiene: labels are loaded through redacted containers and pytest uses short tracebacks, so labelled PHI
  can never be printed in test failure output.

### D23 — Live run (Block 8)
- Verification gate closed: `claude-haiku-5-5` available on the project key; token counting and strict tool
  calling confirmed with a synthetic prompt only.
- Two live batches: 12/12 on category, action, human review, action-tool sequence and CARC; 0 policy denials;
  leak count 0 (23 requests each); total cost $0.0071 per full run; max $0.0011 per letter vs the $0.05 cap.
  Details: `docs/EVALUATION_RESULTS.md`.
- No prompt tuning: results gave no failure to fix, and tuning against the 12 labelled letters would overfit the
  evaluation set (the interview uses an unseen letter).
- C14 confirmed: Haiku 5.5 costs ~50x below the per-letter cap; budget enforcement remains a guard, not a
  constraint, for this workload.

### D24 — Local API (Block 9)
- `backend/.venv/bin/python serve_api.py` binds to 127.0.0.1 only; CORS limited to the local dashboard origin;
  optional bearer token (`MINIFORGE_API_TOKEN`). FastAPI's built-in OpenTelemetry instrumentation is disabled
  (tracing, metrics, logs, operation spans, auto-configured exporters) so nothing can be routed off-host.
- Endpoints: health, overview, batches (list/start/get), documents (list/detail), review queue (+ acknowledge,
  audited), SOPs, policies, audit (filters + chain status), evaluation, usage, letter upload.
- No endpoint accepts a filesystem path. Batches name an approved root plus an optional single safe
  sub-directory and go through the CLI's resolver; uploads are validated (size, UTF-8, binary) before anything is
  stored, saved as `<correlation_id>.txt` (0600) — the client filename is never used — and processed as a
  one-letter batch. One batch at a time (409 otherwise).
- Responses are PHI-free by construction (results, audit, model-call metadata without content); outbox records
  are re-tokenized (released value → its token, or `[REDACTED]` if the vault entry is gone). A response guard
  checks every JSON body against all vault values and replaces a hit with a 500 + audited security signal;
  system-generated timestamps are excluded from that check.
- Audit integrity fix found while wiring the API: the logger now reads the previous hash from the file under
  the exclusive lock on every write, so several loggers (API + batch runtimes, CLI + API) share one valid chain.

### D25 — Dashboard foundation (Block 10a)
- Next.js 16 (App Router) + TypeScript 5.9 (strict, `noUncheckedIndexedAccess`) + Tailwind 4 + shadcn/ui
  components (as source: button, card, badge, table, tabs, sheet, skeleton on Radix) + Recharts 3 + TanStack Query.
  Versions pinned to releases at least two weeks old; TypeScript 7 skipped (native compiler; Next's type-check
  relies on the JS compiler API). Next.js telemetry disabled in every npm script; server binds to 127.0.0.1.
- Dark theme by default (slate surfaces, restrained teal accent), light via toggle with its own tokens. Chart
  series teal validated with the dataviz palette validator on the actual card surfaces: `#0d9488` (light) and
  `#0fa596` (dark) pass every check; Tailwind teal-400/500 failed the dark lightness band and were not used.
- Charts follow the dataviz method: ranked horizontal bars (one hue) for category / work-queue counts, a single
  line for cost per batch, stat tiles for KPIs (no one-bar charts); hairline solid grid, text tokens for labels,
  hover tooltips, and a Table view on every chart. Status colours only for allow/deny/review and always with
  icon + label.
- All data comes from the API; `npm run check:no-fixtures` fails on hard-coded result data. Errors show an
  explicit "API not reachable" state — never placeholder numbers.
- Identifiers render as token chips; there is no code path that requests or displays a raw value. The security
  chip and tiles show "N detected · M requests scanned" with the detection-not-proof disclaimer — no blanket
  "PHI-safe" claim (correction 8).
- Verified by rendering: headless screenshots of every screen (dark, light, 400px) reviewed; fixes made for
  mobile overflow (grid children `min-w-0`), wrapping identifiers, a misleading provider chip and event names.
  Rendered-DOM scan of 52 views: 0 labelled PHI values.
- Repository hygiene fix found while committing the UI: the data-pack and runtime ignore patterns were
  unanchored (`documents/`), so they also ignored the Next.js `src/app/documents/` route. They are now anchored to
  the repo root (`/documents/`, `/config/`, `/data/`, ...) in both `.gitignore` and the sensitive-content scanner,
  with regression tests. Generated lockfiles skip the known-value check (pre-release version tags collide with
  the data pack's fictional name parts) but are still scanned for secrets and forbidden paths.

### D26 — Remaining dashboard screens (Block 10b)
- Batch processing: start a batch by approved root name (+ optional single safe sub-folder) and provider, with an
  in-page two-step confirmation (no browser dialogs); live job status (fast polling only while a job runs);
  single-letter upload returning the correlation ID; batch history with a deep link to its letters.
- SOP library: every SOP with its status; non-approved SOPs are labelled "not indexed" with the reason and a
  warning that actions citing them are rejected; the CARC → category → action → work-queue mapping is derived from
  approved SOPs only.
- Evaluation & security: accuracy tiles, a per-letter match matrix with mismatch explanations, the leak scan with
  per-location scanned/detected counts, variant method, scanner self-test and the detection-not-proof disclaimer,
  audit-chain status, policy denials and cost.
- Model usage & cost: token/cost/latency tiles, budget-headroom meters for the most demanding letter against the
  agents.yaml limits (meter form: one ratio per limit), per-letter cost and token ranked bars, cost per batch, and
  the gateway's call metadata (never request/response content).
- Verified by rendering: all 8 screens at desktop and 400px with 0px horizontal overflow and no console errors;
  fixed a clipped bar-end label (wider label margin) and wrapped table cells; rendered-DOM scan of 56 views found
  0 labelled PHI values.

### D27 — README and clean-clone verification (Block 11)
- README written for reviewers: localhost steps, architecture, PHI story, agent/policy, live results (12/12,
  leak count 0, $0.0071 per full run), dashboard/API, layout, decisions/limitations, AI usage.
- Verified from a fresh `git clone` following the README literally: the clone contains no data pack, brief, zip or
  `.env`; after unzipping the pack, creating the venv, installing the NER model and generating a vault key, the
  mock batch completed (exit 0), `evaluate.py` reported 12/12 with leak count 0 and self-test 60/60 (exit 0),
  544 tests passed (live test skipped), and the dashboard installed with `npm ci` and built cleanly.
