# IMPLEMENTATION PLAN — Mini-Forge

Brief budget: 10–12 h. **Honest estimate after the security corrections: ≈ 13.75 h for everything**, so work
is tiered. P0 alone (the scored must-haves + README) fits within ≈ 10.25 h. Everything after P0 is optional
and is cut before P0 quality is compromised. Commit at the end of every block.

## 1. Priority tiers
| Tier | Content | Rule |
|---|---|---|
| **P0** | Blocks 0–8 + 11 (all must-haves, tests, eval, README, recording) | Must ship; never traded for anything else |
| **P1** | Block 9 (API incl. upload bonus) + 10a (4 core screens) | Only after P0 passes |
| **P2** | Block 10b (remaining 4 screens) | Degrade to plain tables or defer |
| **Bonus** | Consent revocation (B1), advanced UI polish, Presidio upgrades beyond the small model | Never delays P0 |

## 2. Blocks
| # | Tier | Block | Est. | Exit criterion |
|---|---|---|---|---|
| 0 | P0 | Repo init, secure `.gitignore`, `.env.example`, settings, YAML loading (strict models), Pydantic models, catalogue, correlation IDs, safe hash-chained audit, tests | 0.75 h | Configs load; invented fields rejected; unknown agent refused + audited; audit guard works |
| 1 | P0 | PHI layers L1–L4 (labels, patterns, Presidio + spaCy small NER, propagation), vault (Fernet), independent residual scanner, tests incl. A-01–A-03, A-10 | 2.5 h | Supplied letters tokenize with 0 residual; synthetic unseen-format letters tokenized or fail closed |
| 2 | P0 | SOP index (approved only), CARC/category/action extraction, phrase-evidence scoring, keyword search | 0.5 h | SOP-110 excluded; evidence scores rank correct category |
| 3 | P0 | Policy engine: deny-by-default, conditions, grounding, conflict detection, sequence state machine, idempotency; scoped de-tokenizer; tests | 1.25 h | U-POL-01…17 pass |
| 4 | P0 | **Gate:** verify Haiku 5.5 model id, availability on the key, pricing (incl. cache), tool-calling/thinking params from live docs. Gateway: provider interface, mock + Anthropic providers, pre-call budget projection, retries owned by gateway, outbound request guard, request log | 1.5 h | U-GW-*, U-OG-* pass; verified pricing constant dated |
| 5 | P0 | Orchestrator loop, 4 tools, outbox, terminal guard, results store; adversarial A-04–A-08, A-11–A-14 | 1.5 h | Mock batch: 12 letters, one terminal action each, outbox + audit complete |
| 6 | P0 | `run.py` batch CLI (`--input` restricted to approved roots, `--agent`, `--provider`) | 0.25 h | One command processes the folder |
| 7 | P0 | `evaluate.py` + leak scan (scope reporting, exit codes) | 0.75 h | All required metrics printed; leaks detected = 0 |
| 8 | P0 | Live Haiku run, prompt tuning, failure analysis | 0.75 h | Real accuracy + cost captured |
| 11 | P0 | README (setup incl. supplying the data pack, architecture, PHI story, eval results, cost, AI usage, hours), clean-clone check, recording | 0.75 h | Runs from README on a clean clone + local data pack |
| | | **P0 subtotal** | **≈ 10.25 h** | |
| 9 | P1 | FastAPI: read endpoints, batch trigger (allowlisted roots), upload, review ack, PHI response guard; A-09 | 1.0 h | Endpoints serve real data, no PHI, no path escape |
| 10a | P1 | Frontend shell (dark default) + Overview, Document results (+ drawer), Human review queue, Policy & audit trail | 1.5 h | Screens on live API data |
| 10b | P2 | Batch processing, SOP library, Evaluation & security, Model usage & cost | 1.0 h | Remaining screens on live data |
| B1 | Bonus | Consent revocation command | 0.25 h | Tokens unresolvable after revoke; audited |
| | | **Total** | **≈ 14.0 h** | |

## 3. Sequencing rationale
1. Foundations and repository hygiene first: nothing sensitive can be committed by accident later.
2. PHI layers next: they gate every model call and carry the highest weight (25%).
3. SOP index and policy before the agent loop, so the loop is built against real enforcement.
4. Model facts verified before writing the live provider (no assumed ids, prices or parameters).
5. Mock provider before live: deterministic integration and adversarial tests, demo without network.
6. Eval before tuning: prompt changes are measured.
7. README before API/UI: a submission without UI is complete; a UI without README is not.

## 4. Environment and dependencies
Installed into `backend/.venv` (git-ignored) as each block needs them, versions pinned to releases at least
two weeks old: Block 0 `pydantic`, `pydantic-settings`, `pyyaml`, `pytest`; Block 1 `presidio-analyzer`,
`spacy` + `en_core_web_sm`, `cryptography`; Block 4 `anthropic`; Block 9 `fastapi`, `uvicorn`, `httpx`,
`python-multipart`. Frontend (Block 10): `next`, `react`, `typescript`, `tailwindcss`, shadcn/ui, `recharts`,
`lucide-react`, `@tanstack/react-query`.

`.env.example` documents: provider, model, data dir, runtime dir, vault key, NER mode, API allowed roots.

## 5. Supplying the data pack (reviewers)
The data pack is confidential assessment material and is not committed. Unzip it into the repository root or
set `MINIFORGE_DATA_DIR` to its location. Tests that need it skip with an explicit message when absent.

## 6. Definition of done (per block)
- Block tests pass; adversarial tests for the block pass.
- Supplied files unchanged (`cmp` against the zip).
- Staged-content scan: 0 labels.json values, 0 secret patterns; no ignored categories staged.
- Commit made with a descriptive message.

## 7. Schedule risks
| Risk | Response |
|---|---|
| Presidio/spaCy install friction | Timebox 30 min; fallback: spaCy-only NER; if neither loads, live mode fails closed (documented) |
| NER false positives on payer/SOP wording | Allow-list template words; over-tokenization is safe (costs accuracy, not privacy) |
| Live model misroutes | Tighten grounding/prompt; report failures honestly rather than hard-code |
| Over budget | Drop P2, then P1 screens; never P0 |
