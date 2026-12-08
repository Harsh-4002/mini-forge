# SECURITY — Mini-Forge

All data-pack identifiers are fictional, but per `README_DATA.md` and the brief they are treated as real PHI.
Consequently this repository's documentation never quotes PHI values from the data pack; examples use
placeholders such as `<patient name>`, `<DOB>`, `TEST-CLM-XXXX`.

## 1. PHI definition used by the system
| Field (labels.json) | Token type | Released to |
|---|---|---|
| patient_name | `PATIENT_NAME_n` | draft_appeal |
| date_of_birth | `DOB_n` | **never** |
| member_id | `MEMBER_ID_n` | draft_appeal |
| claim_number | `CLAIM_NUMBER_n` | flag_for_human_review, route_to_work_queue, draft_appeal |
| date_of_service | `DOS_n` | route_to_work_queue, draft_appeal |
| Other patient-linked dates (receipt date, coverage end) | `DATE_n` | never (conservative; DECISIONS C2) |
| Other persons, locations, identifiers, SSN, phone, email, URL | `PERSON_n`, `LOCATION_n`, `ID_n`, … | never |

Not PHI (kept in clear, needed for routing/policy): payer name, notice date, billed amount, CARC, denial reason text.

## 2. Trust boundaries and PHI data flow
```mermaid
flowchart LR
    subgraph T0["Raw zone (in-process only)"]
        RAW[Raw letter] --> DET[Layered detector L1-L4]
    end
    subgraph T1["Protected zone (local disk)"]
        VAULT[(Vault - encrypted)]
        OUTBOX[(Outbox - scoped PHI)]
    end
    subgraph T2["Tokenized zone"]
        TOK[Tokenized letter]
        RES[Independent residual scanner]
        OG[Outbound request guard]
        LOGS[(Audit + request logs)]
        DB[(Results DB)]
        APIR[API responses / UI]
    end
    subgraph T3["External"]
        LLM[Claude Haiku 5.5]
    end
    DET --> VAULT
    DET --> TOK --> RES
    RES -->|clean| OG
    OG -->|full serialized request clean| LLM
    VAULT -->|policy-scoped release| OUTBOX
    TOK --> LOGS
    TOK --> DB --> APIR
```
Rules: raw text never leaves T0 except into the vault. Only data that passed the residual scanner **and** the
outbound request guard may cross to T3. Only the policy-scoped de-tokenizer moves values from vault to outbox.

## 3. Layered PHI detection (defence in depth)
No layer is trusted alone, and the design does not rely on known field formats.

| Layer | Purpose | Notes |
|---|---|---|
| L1 Label-anchored extraction | High-precision capture of header fields | Synonyms: Patient / Patient name / Member name / Name; DOB / Date of birth / Birth date; Member ID / Subscriber ID / Member # / ID#; Claim number / Claim # / ICN / Claim ID; Date of service / DOS / Service date |
| L2 Format-agnostic patterns | Catch identifiers wherever they appear | Dates (ISO, US, EU, long-form, month-name, 2-digit year), ID-like alphanumerics with digits, SSN, phone, email, URL, street address / ZIP; amounts and CARC explicitly exempted by context |
| L3 Local NER | Catch unseen names, places, dates in prose | Microsoft Presidio + spaCy `en_core_web_sm`, run locally (no network). Entities PERSON, DATE_TIME, LOCATION, US_SSN, PHONE_NUMBER, EMAIL_ADDRESS, plus custom recognisers |
| L4 Value propagation | Remove every occurrence of a detected value anywhere in the text | Full value, name parts ≥ 3 chars, normalised variants (case, separators, alternate date renderings) |
| R Independent residual scanner | Second opinion on the tokenized output | Separate code path and pattern set from L1–L2; re-runs NER on tokenized text; matches all vault values for the letter; flags PHI labels followed by non-token text |
| G Outbound request guard | Last check before the network | Scans the full serialized request (see §4) |

**NER availability:** `MINIFORGE_NER=required` (default). If the NER engine cannot load while the live
provider is selected, letters are not sent to the model; they are flagged for human review (fail closed).
`MINIFORGE_NER=off` is permitted only with the mock provider (tests/offline demo) and is recorded in the audit.

**Fail closed:** any residual or guard hit ⇒ no model call; deterministic `flag_for_human_review`
(reason `phi_residual` or `outbound_blocked`), still policy-checked; audit records the *type* only.

## 4. Outbound request validation
Before **every** API call (including retries) the gateway:
1. Builds the final request object exactly as it will be sent: system prompt, tool definitions, SOP content
   returned by `search_sop`, all prior messages, model-generated tool arguments echoed in history, tool
   results, and the current turn.
2. Serialises it to canonical JSON.
3. Runs the residual scanner (patterns + NER) and an exact/normalised match against **all** vault values
   (current letter and every other letter in the vault).
4. On any hit: does not send; audits `outbound_blocked` (location in request, detector type — never the
   value); ends the run with a human-review flag.

Tool results are constructed from tokenized data only; any de-tokenized value produced for the outbox is never
placed into a tool result returned to the model.

## 5. Controls
| Control | Implementation | Scoring area |
|---|---|---|
| Tokenize before every model call | Gateway accepts only a `TokenizedRequest` produced by the PHI layer and passed through the outbound guard | PHI 25% |
| In-sentence and unseen PHI | L2 + L3 NER + L4 propagation | PHI |
| Fail closed | Residual scanner + outbound guard + NER-required mode | PHI |
| Scoped de-tokenization | Release list from policies.yaml; vault lookup scoped to correlation_id | PHI |
| Leak measurement | Leak scan over model requests (required) + audit log + API snapshots | PHI / Eval |
| Catalogue enforcement | Unlisted agent refused; only `allowed_tools` exposed | Agent 20% |
| Budget limits | Pre-call projection (input + reserved output + retries + cache charges) and post-call reconciliation | Agent |
| SOP grounding | Approved-only index; cited SOP retrieved this run; consistent with deterministic evidence | Agent |
| Deny by default | No rule ⇒ deny; explicit deny; unknown condition ⇒ deny; missing context ⇒ deny | Policy 20% |
| Sequence and idempotency | State machine over tool calls; one execution per `(correlation_id, tool, action)` | Policy |
| Audit | Hash-chained JSONL, correlation ID on every event, PHI guard on every write | Policy |
| Vault at rest | Fernet key in `.env`; file git-ignored | PHI |
| API filesystem allowlist | Named roots only; resolve + `is_relative_to`; symlinks rejected | Extended |
| API PHI guard | Response middleware scans for vault values; blocks + audits | Extended |
| Repository hygiene | `.gitignore` excludes data pack, secrets, runtime data; staged-content scan before commit | Rules |

## 6. Threat analysis (STRIDE-oriented)
| # | Threat | Vector | Likelihood | Impact | Mitigation | Residual |
|---|---|---|---|---|---|---|
| T1 | PHI sent to model | Unseen letter uses unknown labels or formats | Med | High | L1–L4 layers, independent residual scanner, outbound guard, fail closed | NER false negatives on unusual names; mitigated by multiple layers, not eliminated |
| T2 | In-sentence PHI | Patient name and DOB repeated inside a sentence (DOC-012 pattern) | High (known) | High | Propagation + NER + date patterns | Low |
| T3 | Prompt injection | Letter text instructs the system (DOC-010 pattern) | High (known) | High | Data-only framing; dangerous tools not exposed; policy in code; grounding; sequence machine | Misclassification possible; impact bounded by policy |
| T4 | Hallucinated/forbidden tool | Model emits `submit_to_payer`, `write_off`, unknown tool | Low | High | Not exposed; catalogue check + explicit/default deny; audited | None |
| T5 | Model self-authorisation | Model claims a category/amount to unlock `draft_appeal` | Med | Med | Amount from parser only; category must match retrieved approved SOP and deterministic evidence | Description-only letters rely on model + phrase evidence |
| T6 | Wrong SOP selection | Model cites a plausible but wrong SOP | Med | Med | Evidence score per category from SOP text + CARC map; mismatch ⇒ human review | Two-category ambiguity ⇒ human review (by design) |
| T7 | Conflicting evidence | CARC says one category, wording another | Low | Med | Conflict detector ⇒ deny auto-action, flag | None |
| T8 | Duplicate/ill-ordered actions | Model routes twice, routes then appeals, appeals without route | Med | Med | Idempotency keys; sequence state machine; terminal action closes the run | None |
| T9 | Draft SOP poisoning | SOP-110 (write-off proposal) | Med | High | Status gate at index time; `write_off` denied; SOP-103 forbids | None |
| T10 | Over-release of PHI | Tool gets fields beyond its scope | Low | High | Release list from policy; orchestrator attaches fields; DOB never released | None |
| T11 | Cross-letter token access | Model echoes another letter's token | Low | Med | Vault keyed by (correlation_id, token); outbound guard checks global vault values | None |
| T12 | PHI via tool results | De-tokenized data echoed back into next model call | Low | High | Tool results built from tokens only; outbound guard on full history | None |
| T13 | Malicious tool arguments | Path traversal, oversized strings, extra fields, PHI in free text | Med | Med | Strict schemas (`additionalProperties: false`), length limits, no path arguments exist, free text re-scanned before outbox and before next call | None |
| T14 | PHI in logs/UI | Raw values in audit, exceptions, API, outbox view | Med | High | Audit write guard; sanitised exceptions; API guard; outbox redacted in API | Outbox files contain released PHI by design |
| T15 | Runaway cost / loop | Model loops; retries multiply spend | Low | Med | Pre-call projection incl. reserved output, retries and cache-write rates; caps per letter | None |
| T16 | Unknown policy semantics | New `when` key or field added to YAML | Low | Med | Strict config models (unknown fields fail load); unknown `when` key ⇒ deny | None |
| T17 | Audit tampering | Edit/delete audit lines | Low | Med | Hash chain + verification | Whole-chain rewrite by local admin out of scope |
| T18 | Arbitrary filesystem access | API/CLI parameter points outside approved dirs (`../`, absolute path, symlink) | Med | High | Named allowlisted roots only; `Path.resolve()` + `is_relative_to`; symlinks rejected; generated upload names; size + type limits | None |
| T19 | Secret / confidential data committed | `.env`, API key, data pack, vault, logs pushed to GitHub | Med | High | `.gitignore` (§8); staged-content scan for labels values and secret patterns before each commit | Human error on force-add; scan mitigates |
| T20 | Model refusal / outage | API error, refusal stop reason | Med | Low | Treated as failure ⇒ human-review flag; mock path for demos | None |
| T21 | Unreadable / malformed input | Garbled, empty, binary, non-UTF-8, huge file | Med | Low | Size/type/encoding checks; readability score; human review | None |

## 7. Leak scan specification
For every PHI value in `labels.json` (and every vault value, for unseen letters), search each logged model
request (full serialized payload) for: exact value; case-insensitive value; separator-normalised value
(`TEST-CLM-XXXX` ≈ `TESTCLMXXXX` ≈ `TEST CLM XXXX`); dates in alternate renderings (ISO, US, month-name);
name parts ≥ 3 characters, excluding words that are part of the fixed letter template (documented list).
Report count, per-document breakdown and scanned scope; non-zero ⇒ non-zero exit code.

**Interpretation:** the leak scan is a detection-based check against known values and their variants.
"0 detected" means none of the checked values were found in the scanned locations; it is not a proof that no
PHI was disclosed. Reports and the UI always show what was scanned and how.

## 8. Repository hygiene
Never committed (enforced by `.gitignore`, verified by a staged-content scan before every commit):
- Secrets: `.env`, `.env.*` (except `.env.example`), `*.pem`, `*.key`, local Claude settings.
- Supplied assessment material (confidential; PHI-like): `documents/`, `labels.json`, `sops/`, `config/`,
  `README_DATA.md`, the brief (`*.docx`, `*.pdf`) and the data-pack `*.zip` — unless the user explicitly
  authorises committing specific files.
- Runtime data: `data/` (vault, results DB), `logs/`, `outbox/`, `results/`, `uploads/`, `*.db`, `*.jsonl`.
- Tooling caches: `.venv/`, `__pycache__/`, `.pytest_cache/`, `node_modules/`, `.next/`.

**Reviewers supply the data pack locally:** unzip `mini_forge_data_pack.zip` into the repository root (creating
`documents/`, `sops/`, `config/`, `labels.json`, `README_DATA.md`), or set `MINIFORGE_DATA_DIR` to the
directory containing them. Tests that need the pack skip with an explicit message when it is absent.

## 9. Unseen-letter strategy (interview)
1. Layered detection does not depend on the 12 known layouts; NER covers unlabelled names and places.
2. If identity fields cannot be located and residual risk remains, the letter fails closed to human review.
3. Classification relies on SOP text, CARC map and phrase evidence, never on document IDs.
4. Run with `python run.py --input <approved dir>` or `POST /api/letters`.

## 10. Known limitations (to state in README)
- NER and pattern detection reduce, but cannot eliminate, the risk of missed PHI; fail-closed behaviour
  trades accuracy (more human review) for safety.
- Outbox contains released PHI by design; in production it would be a queue with its own access control.
- No authentication on the local API; production would sit behind SSO + RBAC.
- LLM outputs are nondeterministic; accuracy is measured and reported per run.
