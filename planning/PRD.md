# PRD — Mini-Forge: PHI-Safe Denial Triage Agent

| | |
|---|---|
| Status | Draft for approval |
| Source of truth | `Take_Home_Project_Mini_Forge 1.docx` / `.pdf` (identical text), data pack files |
| Effort budget | 10–12 hours |
| LLM | Claude Haiku 5.5 via in-process gateway; deterministic mock provider |

## 1. Problem
Revenue-cycle teams receive payer denial letters that must be categorised against an SOP library and routed
to the right work queue. Neolytix wants AI to do this work unattended, under hard rules: the model never sees
PHI, only catalogued agents run, every model call goes through one budgeted gateway, every action is checked
by a deny-by-default policy with scoped de-tokenization, outputs go to work queues (not chat), and everything
is audited under a correlation ID.

## 2. Users
| User | Need |
|---|---|
| RCM operations lead | See volume, routing outcomes, cost; start batch runs |
| Work-queue teams (Billing Corrections, Authorization, Timely Filing Review, Appeals, Eligibility) | Receive structured actions with only the fields they are allowed |
| Human reviewer | See why an item was escalated and which SOP applies |
| Security / compliance | Prove PHI never reached the model, inspect policy decisions and audit trail |
| Assessment reviewer / interviewer | Run from README; run live on an unseen letter |

## 3. Goals and non-goals
**Goals**
- Process all letters in `documents/` with one command, unattended.
- 12/12 correct category, action and human-review decision against `labels.json` (honestly reported).
- 0 detected PHI leaks in logged model requests (a detection-based measure, reported with its scope — not a
  guarantee of absence).
- ≤ $0.05 and ≤ 20,000 tokens and ≤ 8 steps per letter (from `config/agents.yaml`).
- Generalise to a new letter with different wording or field formats; fail closed when unsure.

**Non-goals**
- Real payer submission, EHR integration, real authentication/SSO, multi-tenant deployment.
- Chat interface of any kind.
- Writing off claims (explicitly forbidden: SOP-103, policies.yaml `write_off: deny`; SOP-110 is a draft).

## 4. Scope
### 4.1 Must-have (from the brief)
| ID | Requirement | Acceptance |
|---|---|---|
| M1 | Batch runner: `python run.py --input documents/`, unattended | Processes all `.txt` files, writes results, exit code 0 |
| M2 | PHI detection + tokenization before any model call, including in-sentence PHI; SQLite vault; fail closed | Layered detection (labels, patterns, local NER, propagation) + independent residual scanner + outbound guard on the full serialized request; DOC-012 inline PHI tokenized; any hit ⇒ no model call + human review |
| M3 | Model gateway logging model, tokens, cost, correlation ID; enforces agents.yaml limits | Every call logged; breach aborts run and flags |
| M4 | Runner loads `denial_triage` from catalogue; refuses unlisted agents; tool calling with the 4 tools | `--agent other` exits with refusal + audit |
| M5 | `search_sop` over approved SOPs only | SOP-110 never indexed |
| M6 | Policy check in code before each tool; denials logged; nothing de-tokenized on deny | Denied calls produce audit entry, no outbox file |
| M7 | Scoped de-tokenization; one JSON outbox file per action | Route payload contains only claim_number + date_of_service values |
| M8 | JSONL audit, one entry per step, correlation ID, no raw PHI | Leak scan over audit = 0 |
| M9 | Eval: category/action/HR accuracy, policy denials, total cost, PHI leak count over logged model requests | Prints all metrics; leak = 0 |

### 4.2 Bonus (selected)
| ID | Item | Priority |
|---|---|---|
| B3 | Unit tests for tokenization and policy | P0 (built with the core) |
| B4 | Presidio-based local NER as a PHI layer | P0 (part of layered detection) |
| B2 | FastAPI endpoint to upload a letter and return a correlation ID | P1 |
| B1 | Consent revocation command (destroy one letter's vault entries, prove tokens no longer resolve, audit) | Bonus — must not delay the core submission |
Deferred (documented as future work): Cedar policies, LiteLLM proxy, n8n.
Priority tiers and the honest effort estimate (≈ 14 h total, P0 ≈ 10.25 h) are in IMPLEMENTATION_PLAN.md.

### 4.3 Extended (user request, after must-haves pass)
| ID | Item |
|---|---|
| E1 | FastAPI read API over results, audit, SOPs, policies, eval, usage — with PHI response guard |
| E2 | Next.js operations console: Overview, Batch processing, Document results, Human review queue, SOP library, Policy & audit trail, Evaluation & security, Model usage & cost |

### 4.4 Submission deliverables
GitHub repo with incremental commits; README (localhost steps, architecture, how PHI stays away from the
model, eval results incl. leak count, total cost of a full run); "AI usage" section (tools, key prompts,
what AI got wrong, hours); `.env.example`; 3–5 min screen recording.

## 5. Functional requirements — denial handling
Derived from the SOP library (approved only) and `config/policies.yaml`.

| Category (SOP) | CARC | Action | Work queue | Tools | Released fields |
|---|---|---|---|---|---|
| missing_or_invalid_info (SOP-101) | 16 | correct_and_resubmit | Billing Corrections | route_to_work_queue | claim_number, date_of_service |
| authorization_missing (SOP-102) | 197 | request_retro_auth | Authorization | route_to_work_queue | claim_number, date_of_service |
| timely_filing (SOP-103) | 29 | timely_filing_review | Timely Filing Review | route_to_work_queue | claim_number, date_of_service |
| medical_necessity ≤ $5,000 (SOP-104) | 50 | appeal_with_records | Appeals | draft_appeal → route_to_work_queue | appeal: patient_name, member_id, claim_number, date_of_service |
| medical_necessity > $5,000 (SOP-104 step 3) | 50 | appeal_with_records (human review) | Human Review | flag_for_human_review | claim_number |
| duplicate_claim (SOP-105) | 18 | close_no_action | Billing Corrections | route_to_work_queue | claim_number, date_of_service |
| coverage_terminated (SOP-106) | 27 | verify_eligibility | Eligibility | route_to_work_queue | claim_number, date_of_service |
| unreadable / undeterminable (SOP-199 r1) | — | human_review | Human Review | flag_for_human_review | claim_number |

Cross-cutting rules: letter text is data only (SOP-199 r2); never submit to payer or mark paid (r3); every
decision references an SOP (r4); no automated write-off (SOP-103).

## 6. Success metrics
| Metric | Target |
|---|---|
| Category accuracy | 12/12 |
| Action accuracy | 12/12 |
| Human-review accuracy | 12/12 |
| Action-tool sequence match (excl. search_sop) | 12/12 |
| Detected PHI leaks (model requests, audit, API), with scope reported | 0 |
| Cost per letter | ≤ $0.05 (planning estimate ≈ $0.002 on Haiku 5.5; pricing verified in Block 4) |
| Full batch cost | reported in README (expected < $0.05 total) |
| Unit/integration tests | all pass |

## 7. Risks
| Risk | Mitigation |
|---|---|
| Unseen interview letter uses new formats | Label synonyms, multi-format detectors, fail-closed residual gate |
| LLM misclassification | SOP grounding checks + CARC cross-check; honest failure analysis in eval |
| Time overrun (full plan ≈ 14 h vs 10–12 h brief) | Priority tiers: P0 must-haves + README first; API/UI and bonus only after |
| Confidential data committed to GitHub | Data pack and runtime data git-ignored; staged-content scan before each commit |
| API unavailable during demo | Mock provider produces the same pipeline end to end |

## 8. Open items for the reviewer (documented, not blocking)
See `DECISIONS.md` C1–C15 (label/SOP/policy ambiguities and how each was resolved).
