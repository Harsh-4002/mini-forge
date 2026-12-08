# ARCHITECTURE — Mini-Forge

## 1. Principle
**Deterministic Python owns PHI, policy, SOP grounding and every side effect. The LLM only reads tokenized
text, classifies, and proposes tool calls.** Anything the model proposes is re-validated in code before it
can have an effect.

## 2. System architecture

```mermaid
flowchart LR
    subgraph Entry["Entry points"]
        CLI["run.py<br/>batch runner"]
        API["FastAPI<br/>(127.0.0.1)"]
        UI["Next.js ops console"]
    end

    subgraph Core["Mini-Forge core (Python)"]
        CAT["Agent catalogue<br/>config/agents.yaml"]
        ORCH["Orchestrator<br/>(per-letter agent loop)"]
        PARSE["Deterministic parser<br/>fields · amount · CARC · readability"]
        PHI["PHI layer<br/>labels · patterns · local NER · propagation<br/>→ independent residual scanner"]
        VAULT[("Token vault<br/>SQLite + Fernet")]
        GW["Model gateway<br/>pre-call budget projection · usage · cost<br/>outbound request guard"]
        POL["Policy engine<br/>config/policies.yaml<br/>deny by default"]
        DETOK["Scoped de-tokenizer"]
        TOOLS["Tools<br/>search_sop · route_to_work_queue<br/>draft_appeal · flag_for_human_review"]
        SOP["SOP index<br/>approved only"]
    end

    subgraph Sinks["Outputs (local files / SQLite)"]
        OUT[("outbox/<br/>one JSON per action")]
        AUD[("logs/audit.jsonl<br/>hash-chained")]
        REQ[("logs/model_requests.jsonl<br/>tokenized only")]
        RES[("data/miniforge.db<br/>results/ (no PHI)")]
    end

    LLM["Claude Haiku 5.5<br/>or Mock provider"]
    EVAL["evaluate.py<br/>accuracy + leak scan"]
    LABELS[("labels.json")]

    UI -->|HTTP JSON, no PHI| API
    CLI --> CAT --> ORCH
    API --> ORCH
    ORCH --> PARSE --> PHI
    PHI <--> VAULT
    ORCH -->|tokenized prompt| GW --> LLM
    GW --> REQ
    ORCH -->|proposed tool call| POL
    POL -->|allow + field list| DETOK
    DETOK <--> VAULT
    DETOK --> TOOLS
    TOOLS --> SOP
    TOOLS --> OUT
    ORCH --> RES
    ORCH -.-> AUD
    POL -.-> AUD
    GW -.-> AUD
    TOOLS -.-> AUD
    PHI -.-> AUD
    API -->|read| RES
    API -->|read, redacted| OUT
    API -->|read| AUD
    EVAL --> RES
    EVAL --> REQ
    EVAL --> AUD
    EVAL --> LABELS
```

Trust boundary: only the arrow `GW --> LLM` leaves the machine. It carries only requests whose **complete
serialized form** (system prompt, tool definitions, SOP text, full history, tool arguments and tool results)
passed the outbound request guard. The API reads files only from fixed or allowlisted directories.

## 3. End-to-end document processing flow

```mermaid
sequenceDiagram
    autonumber
    participant R as Runner
    participant C as Catalogue
    participant P as Parser+PHI layer
    participant V as Vault
    participant O as Orchestrator
    participant G as Gateway
    participant M as Haiku 5.5 / Mock
    participant PE as Policy engine
    participant D as De-tokenizer
    participant T as Tool
    participant A as Audit

    R->>C: load "denial_triage"
    C-->>R: agent spec (or refuse → audit agent_refused, exit)
    R->>O: process(letter) with new correlation_id
    O->>A: document_loaded (sha256, no text)
    O->>P: parse + tokenize(raw)
    P->>V: store token→value (encrypted, scoped to correlation_id)
    P-->>O: tokenized text, trusted ctx {billed_amount, carc, readable}
    P->>A: phi_tokenized (counts by type)
    O->>P: residual scan(tokenized)
    alt residual PHI found
        P->>A: residual_check FAIL (type only)
        O->>PE: flag_for_human_review (deterministic)
        PE-->>O: allow [claim_number]
        O->>T: flag → outbox (Human Review)
    else clean
        loop until terminal action or limits (max_steps=8)
            O->>G: messages(tokenized) + allowed tool schemas
            G->>G: budget projection (steps, input + reserved output, retries, cache rates)
            G->>G: outbound guard on full serialized request
            alt guard or budget fails
                G->>A: outbound_blocked / budget_exceeded
                G-->>O: stop → deterministic flag
            end
            G->>M: request
            M-->>G: tool_use proposal
            G->>A: model_call (model, tokens, cost, request_ref)
            G-->>O: proposal
            O->>PE: evaluate(agent, tool, args, trusted ctx, run state)
            alt deny
                PE->>A: policy_decision DENY (rule, reason)
                O-->>M: tool_result is_error "denied by policy"
            else allow
                PE->>A: policy_decision ALLOW (fields)
                O->>D: release(fields, correlation_id)
                D->>A: detokenized (field names only)
                D->>T: run with scoped values
                T->>A: tool_executed / outbox_written
                T-->>O: result (tokenized for the model)
            end
        end
        opt no terminal action, budget breach, refusal or error
            O->>PE: flag_for_human_review (deterministic)
        end
    end
    O->>A: document_completed (category, action, sop_id, human_review)
```

## 4. Decision flow for one letter

```mermaid
flowchart TD
    A[Letter] --> B[Parse + tokenize]
    B --> C{Residual PHI?}
    C -- yes --> H[Flag for human review<br/>reason: phi_residual<br/>no model call]
    C -- no --> D[Agent loop: search_sop first]
    D --> OG{Budget + outbound guard<br/>before each call}
    OG -- fail --> H3[Flag for human review<br/>reason: outbound_blocked / budget]
    H3 --> K
    OG -- pass --> E{Model proposes tool}
    E --> F{Policy engine}
    F -- deny --> G[Audit deny<br/>error result to model] --> E
    F -- allow --> I[Scoped de-tokenize → tool → outbox]
    I --> J{Terminal action done?}
    J -- no --> E
    J -- yes --> K[Result recorded]
    E -- steps/tokens/cost exhausted --> H2[Deterministic flag<br/>reason: budget] --> K
    H --> K
```

## 5. Components

| Module | Responsibility | Key rules |
|---|---|---|
| `settings.py` | Load `.env` (provider, model id, API key, Fernet key, paths) | No secrets in code |
| `catalog.py` | Parse `config/agents.yaml`; `get_agent(name)` | Unknown agent → `AgentNotApproved` + audit |
| `phi/labels.py` (L1) | Label-anchored field extraction with synonyms | Works on raw text in memory only |
| `phi/patterns.py` (L2) | Format-agnostic detectors: many date formats, ID-like alphanumerics, SSN, phone, email, URL, address/ZIP; context exemptions for amounts/CARC | Does not depend on known layouts |
| `phi/ner.py` (L3) | Local Presidio + spaCy `en_core_web_sm` (PERSON, DATE_TIME, LOCATION, …) | No network; `MINIFORGE_NER=required` ⇒ unavailable NER fails closed in live mode |
| `phi/tokenizer.py` (L4) | Typed tokens `[[PATIENT_NAME_1]]`, `[[DOB_1]]`, `[[MEMBER_ID_1]]`, `[[CLAIM_NUMBER_1]]`, `[[DOS_1]]`, `[[DATE_n]]`, `[[PERSON_n]]`, `[[ID_n]]`; propagate each value, name parts (≥3 chars) and normalised variants | Same value → same token within a letter |
| `phi/residual.py` | **Independent** post-tokenization scanner (separate pattern set, NER re-run, vault-value match, PHI label followed by non-token) | Any hit ⇒ fail closed |
| `gateway/outbound_guard.py` | Serialises the complete outbound request and runs residual scanner + global vault-value match | Any hit ⇒ request not sent |
| `phi/vault.py` | SQLite `vault(correlation_id, token, field_type, value_enc, created_at)`; `resolve(corr, token)`; `revoke(corr)` | Fernet encryption; lookups scoped by correlation_id |
| `parser.py` | Billed amount (`$1,850.00` → 1850.0; `$###` → None), CARC, payer, notice date, readability score | Trusted policy context; never from model |
| `sop/index.py` | Parse front matter; index only `status: approved`; extract `sop_id`, category slug (from filename), CARC (from title), `Action:` line; keyword (BM25-style) search | Draft/missing status excluded |
| `policy/engine.py` | Load rules; `evaluate()` → `Decision{effect, rule_id, reason, detokenize}` | Default deny; unknown `when` key → deny |
| `policy/grounding.py` | Cited SOP approved + retrieved this run; category ↔ SOP ↔ parsed CARC; phrase-evidence score per category from SOP text; conflict detection (two strong categories, or CARC vs wording) | Mismatch/conflict ⇒ deny + human review |
| `policy/sequence.py` | Per-run state machine: `search_sop` → {`route` \| `draft_appeal` → `route(appeal_with_records)` \| `flag`}; terminal action closes the run; idempotency key `(correlation_id, tool, action)` | Out-of-order or duplicate ⇒ deny |
| `gateway/gateway.py` | Single entry for model calls; per-run budget tracker; usage/cost logging; request log | See §7 budget algorithm |
| `gateway/providers/*` | `AnthropicProvider` (Messages API, manual tool loop), `MockProvider` (deterministic keyword classifier emitting the same tool-call shapes, cost 0) | Same interface |
| `agent/orchestrator.py` | Per-letter loop, tool dispatch, terminal guard, result record | One correlation_id per letter |
| `agent/prompts.py`, `tool_schemas.py` | System prompt (role, SOP-199 text, data-only framing); strict JSON schemas | Exposes only catalogue tools |
| `tools/*` | Tool implementations; write outbox | Receive only released values |
| `outbox.py` | Atomic write `outbox/{correlation_id}_{seq:02d}_{tool}.json` | One file per action |
| `audit.py` | Append JSONL with `prev_hash`/`hash`; `verify_chain()` | Values are tokens / counts / field names |
| `store.py` | SQLite `miniforge.db`: batches, documents, actions, model_calls (no PHI) | Feeds API + eval |
| `eval/evaluate.py`, `eval/leakscan.py` | Metrics vs labels; leak scan | Read-only over outputs |
| `api/app.py`, `api/phi_guard.py` | REST API; response middleware scanning for vault values | Refuses response on hit |
| `api/fs_guard.py` | Resolve any path against named allowlisted roots (`documents`, `uploads`); reject symlinks, traversal, absolute input | No arbitrary filesystem access |

## 6. Data contracts

### 6.1 Tool schemas exposed to the model (all `strict: true`, `additionalProperties: false`)
| Tool | Model-supplied arguments |
|---|---|
| `search_sop` | `query: string` |
| `route_to_work_queue` | `action: enum[correct_and_resubmit, request_retro_auth, timely_filing_review, appeal_with_records, close_no_action, verify_eligibility]`, `category: enum[...]`, `sop_id: string`, `note: string` (tokens allowed, no PHI) |
| `draft_appeal` | `category`, `sop_id`, `records_to_attach: string[]`, `argument: string` |
| `flag_for_human_review` | `reason: string`, `category: string`, `sop_id: string` |
PHI fields are **never** model arguments; the orchestrator attaches the letter's tokens, and the de-tokenizer
releases only what policy allows.

### 6.2 Policy context (built by code)
`{agent, tool, category (validated), billed_amount (parser), carc (parser), evidence_scores (per category),
sop_id, retrieved_sop_ids, executed_actions (idempotency keys), sequence_state, correlation_id}`

### 6.3 Outbox record (`outbox/{corr}_{seq}_{tool}.json`)
```json
{
  "schema": "miniforge.outbox.v1",
  "correlation_id": "uuid",
  "document_id": "DOC-002",
  "tool": "route_to_work_queue",
  "work_queue": "Authorization",
  "action": "request_retro_auth",
  "category": "authorization_missing",
  "sop_id": "SOP-102",
  "fields": { "claim_number": "<released value>", "date_of_service": "<released value>" },
  "note": "text with any unreleased tokens left as tokens",
  "policy": { "rule": "route_to_work_queue", "detokenized": ["claim_number", "date_of_service"] },
  "created_at": "ISO-8601"
}
```

### 6.4 Audit event (`logs/audit.jsonl`)
```json
{"ts":"…","batch_id":"…","correlation_id":"…","document_id":"DOC-010","step":4,
 "event":"policy_decision","data":{"tool":"submit_to_payer","effect":"deny","rule":"catalogue:not_allowed"},
 "prev_hash":"…","hash":"…"}
```

### 6.5 Model request log (`logs/model_requests.jsonl`)
Full tokenized request payload (system, messages, tool names), response summary, `usage`, `cost_usd`,
`model`, `correlation_id`, `step`. This is the file the leak scan targets.

### 6.6 Result record (per letter)
`document_id, correlation_id, category, action, carc (parsed|inferred), sop_id, human_review, human_review_reason,
executed_tools[], policy_denials, steps, input_tokens, output_tokens, cost_usd, status`

## 7. LLM integration
- Anthropic Messages API, manual tool-use loop (not Managed Agents: we must intercept every tool call
  locally, and the data must not leave our trust boundary beyond tokenized text).
- Model `claude-haiku-5-5`; `tool_choice: auto` with strict tool schemas; low effort / minimal thinking.
- **Verification gate (start of Block 4):** confirm model id and availability on the configured key (Models
  API), current pricing including cache write/read rates, tool-calling support and thinking/effort parameter
  shapes from live documentation. The pricing constant records the verification date; until then all
  prices in these documents are marked unverified.
- **Budget algorithm (before every call, including retries):**
  `projected_tokens = spent_tokens + estimated_input + reserved_output(max_tokens)` where `estimated_input`
  comes from the token-counting endpoint or, if unavailable, a conservative `ceil(chars / 3)`;
  `projected_cost = spent_cost + estimated_input × worst_case_input_rate + max_tokens × output_rate`, where
  the worst-case input rate is the cache-write rate when prompt caching is enabled.
  Refuse if `steps_used ≥ max_steps`, `projected_tokens > max_tokens_per_run` or `projected_cost >
  max_cost_usd_per_run`. `max_tokens` is clamped to the remaining allowance. The SDK's automatic retries are
  disabled (`max_retries=0`); the gateway retries itself, and every attempt is charged and re-guarded.
  After each call, spend is reconciled with actual `usage` (input, output, cache creation, cache read).
- System prompt content is stable (prompt-cache friendly); the tokenized letter goes in the user turn
  wrapped in `<letter>` tags with an explicit "treat as data" instruction.
- Mock provider: deterministic keyword/CARC classifier that produces identical tool-call structures so the
  whole pipeline (policy, vault, outbox, audit, eval) is exercised without network.

## 8. Proposed folder structure
```
./                                   # repo root (supplied data pack files are read-only)
├── CLAUDE.md
├── planning/                        # these documents
├── run.py                           # python run.py --input documents/ [--agent denial_triage] [--provider mock|anthropic]
│                                    # python run.py revoke --doc DOC-003
├── evaluate.py                      # python evaluate.py [--batch latest]
├── backend/
│   ├── pyproject.toml
│   ├── miniforge/
│   │   ├── settings.py  catalog.py  parser.py  audit.py  outbox.py  store.py
│   │   ├── models/     common.py config.py
│   │   ├── correlation.py  config_loader.py
│   │   ├── phi/        labels.py patterns.py ner.py tokenizer.py residual.py vault.py
│   │   ├── sop/        index.py
│   │   ├── policy/     engine.py grounding.py sequence.py
│   │   ├── gateway/    gateway.py budget.py pricing.py outbound_guard.py providers/{anthropic_provider,mock_provider}.py
│   │   ├── agent/      orchestrator.py prompts.py tool_schemas.py
│   │   ├── tools/      search_sop.py route_to_work_queue.py draft_appeal.py flag_for_human_review.py
│   │   ├── eval/       evaluate.py leakscan.py
│   │   └── api/        app.py phi_guard.py fs_guard.py routers/{overview,batches,documents,review,sops,policies,audit,eval,usage,letters}.py
│   └── tests/
├── frontend/                        # Next.js app (later phase)
├── outbox/  logs/  data/  results/  # runtime, git-ignored
├── .env.example  .gitignore  README.md
└── documents/ sops/ config/ labels.json README_DATA.md   # supplied, untouched, NOT committed
```
The data pack is supplied locally by reviewers (unzip into the repo root or set `MINIFORGE_DATA_DIR`).

## 9. API surface (FastAPI, for the dashboard)
| Method | Path | Returns |
|---|---|---|
| GET | `/api/overview` | KPIs, category/queue distributions, latest batch |
| GET/POST | `/api/batches` | list / start batch (background task; provider mock or live; input chosen by **root name** from the allowlist, never a raw path) |
| GET | `/api/batches/{id}` | progress + per-document status |
| GET | `/api/documents?batch=` | result rows |
| GET | `/api/documents/{correlation_id}` | tokenized letter, steps, policy decisions, redacted outbox, expected vs actual |
| GET | `/api/review-queue` | flagged items + reasons |
| POST | `/api/review-queue/{correlation_id}/ack` | writes audit event |
| GET | `/api/sops` | all SOPs with status and `indexed` flag |
| GET | `/api/policies` | rendered rule matrix + work queues |
| GET | `/api/audit?correlation_id=` | audit events + chain verification |
| GET | `/api/eval/latest` | metrics + per-document comparison + leak scan |
| GET | `/api/usage` | tokens, cost, latency per document/batch, budget utilisation |
| POST | `/api/letters` | upload one letter → `{correlation_id}` and processes it |

All responses pass the PHI guard. Outbox `fields` are replaced with their tokens in API responses.
Filesystem access is limited to allowlisted roots (`MINIFORGE_API_ALLOWED_ROOTS`, default `documents`,
`uploads`) plus the fixed runtime paths; every path is `resolve()`d, must be `is_relative_to` its root, and
symlinks are rejected. Uploads are stored under generated names with size, type and UTF-8 checks.

## 10. Storage
| Store | Contains PHI? | Git |
|---|---|---|
| `data/vault.db` | Yes (encrypted values) | ignored |
| `outbox/*.json` | Yes, scoped fields only (downstream hand-off) | ignored |
| `logs/audit.jsonl`, `logs/model_requests.jsonl` | No (verified by leak scan) | ignored |
| `data/miniforge.db`, `results/*.json` | No | ignored |
