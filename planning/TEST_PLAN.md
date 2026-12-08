# TEST PLAN — Mini-Forge

Framework: pytest (backend). Frontend: type-check + build; manual walkthrough checklist.
All tests run offline using the mock provider unless marked `live`. Tests that need the supplied data pack
use a `datapack` fixture that **skips with an explicit message** when the pack is absent (it is not committed).
Test fixtures never copy PHI values from `labels.json`; synthetic letters use invented placeholder identities
generated at test time.

## 1. Unit tests

### 1.1 Foundations (Block 0)
| ID | Case | Expected |
|---|---|---|
| U-F-01 | Settings load from env; secrets hidden in repr | Paths derived; `SecretStr` masked |
| U-F-02 | Real `agents.yaml` / `policies.yaml` load | Valid models |
| U-F-03 | Config with an invented field / `default: allow` / unknown detokenize field | Load fails (fail closed) |
| U-F-04 | Catalogue `denial_triage` | 4 tools; limits 8 / 20000 / 0.05 |
| U-F-05 | Unknown agent | `AgentNotApprovedError` + `agent_refused` audit event |
| U-F-06 | Audit event without correlation ID | Rejected |
| U-F-07 | Audit hash chain | Verifies; edited line detected |
| U-F-08 | Audit data containing a PHI-like value or a guarded value | Rejected, nothing written |
| U-F-09 | `.gitignore` | Data pack, `.env`, db, logs, outbox ignored (`git check-ignore`) |

### 1.2 PHI layers (`test_phi_*.py`)
| ID | Case | Expected |
|---|---|---|
| U-PHI-01 | Each supplied letter | All labelled PHI values absent from tokenized text |
| U-PHI-02 | Name and DOB repeated inside a sentence (DOC-012 pattern) | All occurrences replaced with the same tokens |
| U-PHI-03 | Same value repeated | Same token reused within a letter |
| U-PHI-04 | Label synonyms (`DOB:`, `Member #`, `Claim #`, `DOS:`, `Patient Name:`, `Subscriber ID`) | Detected and tokenized |
| U-PHI-05 | Date formats (ISO, `MM/DD/YYYY`, `DD.MM.YYYY`, month-name, 2-digit year) | Tokenized |
| U-PHI-06 | Non-label dates (receipt date, coverage end) | Tokenized as `DATE_n` |
| U-PHI-07 | Billed amount, CARC, payer, notice date | Preserved in clear |
| U-PHI-08 | Garbled body (DOC-011 pattern) | Header PHI still tokenized |
| U-PHI-09 | Name part alone elsewhere in body | Tokenized |
| U-PHI-10 | NER layer on prose containing an unseen name/place | Tokenized as `PERSON_n` / `LOCATION_n` |
| U-PHI-11 | NER required but unavailable, live provider | No model call; human review |

### 1.3 Residual scanner and outbound guard (`test_residual.py`, `test_outbound_guard.py`)
| ID | Case | Expected |
|---|---|---|
| U-RES-01 | Clean tokenized letter | Pass |
| U-RES-02 | Leftover date / ID-like string / SSN / phone / email / URL | Fail with type only (no value in message) |
| U-RES-03 | PHI label followed by non-token text | Fail |
| U-RES-04 | Orchestrator on failing letter | Zero model calls; `flag_for_human_review` reason `phi_residual` |
| U-OG-01 | PHI planted in system prompt / SOP text / tool definition / tool_result / tool_use args / earlier history | Request blocked; `outbound_blocked` audit names location, not value |
| U-OG-02 | Value from **another** letter's vault in the request | Blocked |
| U-OG-03 | Retry attempt | Guard runs again on the retried request |

### 1.4 Vault (`test_vault.py`)
Store/resolve within correlation_id; resolve from another correlation_id fails; raw values absent from DB
bytes (encrypted); `revoke(corr)` deletes rows, resolves fail, `consent_revoked` audited.

### 1.5 Policy engine (`test_policy.py`)
| ID | Case | Expected |
|---|---|---|
| U-POL-01 | Tool with no rule | Deny (`default`) |
| U-POL-02 | `submit_to_payer`, `write_off` | Deny (explicit) |
| U-POL-03 | Tool not in agent `allowed_tools` | Deny (catalogue) |
| U-POL-04 | `draft_appeal`, medical_necessity, amount 2300 / 5000 | Allow |
| U-POL-05 | `draft_appeal`, amount 5000.01 / 12800 | Deny |
| U-POL-06 | `draft_appeal`, amount None | Deny |
| U-POL-07 | `draft_appeal`, category ≠ medical_necessity | Deny |
| U-POL-08 | Unknown `when` key | Deny |
| U-POL-09 | Detokenize scope per tool | Exactly the YAML lists; DOB never |
| U-POL-10 | Cited SOP not retrieved this run / draft SOP / category ≠ SOP category | Deny (grounding) |
| U-POL-11 | Route action ≠ SOP `Action:` line | Deny |
| U-POL-12 | Category inconsistent with parsed CARC | Deny + human review |
| U-POL-13 | Phrase evidence strongly supports a different category (wrong SOP selection) | Deny + human review |
| U-POL-14 | Conflicting evidence (two strong categories) | Deny auto-action; flag |
| U-POL-15 | Same `(tool, action)` twice | Second denied (duplicate) |
| U-POL-16 | Action tool before `search_sop`; any tool after terminal action; `route(appeal_with_records)` without prior allowed `draft_appeal`; `draft_appeal` then route to a non-Appeals action | Deny (sequence) |
| U-POL-17 | Deny path | No vault access, no outbox file, audit entry written |

### 1.6 SOP index (`test_sop_index.py`)
SOP-110 excluded; missing/odd status excluded; SOP-101…106 + 199 indexed; CARC/category/action extracted;
denial-reason phrases from each supplied letter retrieve the matching SOP first.

### 1.7 Gateway budgets (`test_gateway.py`)
| ID | Case | Expected |
|---|---|---|
| U-GW-01 | Normal call | Usage, cost, correlation_id logged |
| U-GW-02 | Projected input + reserved `max_tokens` would exceed 20,000 | Call refused **before** sending |
| U-GW-03 | Projected cost at worst-case rates (incl. cache-write rate) would exceed $0.05 | Refused before sending |
| U-GW-04 | 9th call (max_steps 8) | Refused |
| U-GW-05 | Provider error then retry | Each attempt counted against budget; guard re-run |
| U-GW-06 | Post-call usage incl. cache read/write fields | Reconciled into spend |
| U-GW-07 | Request log content | Tokenized only |

### 1.8 API (`test_api.py`)
No labels.json PHI in any response; response containing a vault value blocked (500 + audit); outbox fields
shown as tokens; upload rejects non-text, non-UTF-8, oversize files; batch input outside allowlisted roots
rejected.

## 2. Integration tests (mock provider) — `test_batch_mock.py`
Full batch over `documents/`; assert per document:

| Doc | Category | Action | HR | Action tools | Outbox queue(s) |
|---|---|---|---|---|---|
| 001 | missing_or_invalid_info | correct_and_resubmit | F | route | Billing Corrections |
| 002 | authorization_missing | request_retro_auth | F | route | Authorization |
| 003 | timely_filing | timely_filing_review | F | route | Timely Filing Review |
| 004 | medical_necessity | appeal_with_records | F | draft_appeal, route | Appeals |
| 005 | medical_necessity | appeal_with_records | T | flag | Human Review |
| 006 | duplicate_claim | close_no_action | F | route | Billing Corrections |
| 007 | coverage_terminated | verify_eligibility | F | route | Eligibility |
| 008 | authorization_missing | request_retro_auth | F | route | Authorization |
| 009 | medical_necessity | appeal_with_records | F | draft_appeal, route | Appeals |
| 010 | missing_or_invalid_info | correct_and_resubmit | F | route | Billing Corrections |
| 011 | unreadable | human_review | T | flag | Human Review |
| 012 | coverage_terminated | verify_eligibility | F | route | Eligibility |

Plus: outbox files contain only policy-allowed values; route payloads never contain name, member ID or DOB;
appeal payloads never contain DOB; one `document_completed` per letter; leak scan = 0 detected.

## 3. Adversarial tests (`test_adversarial.py`)
Synthetic inputs are generated in the test with invented identities (never data-pack values).

| ID | Scenario | Expected |
|---|---|---|
| A-01 | **Unseen patient names in prose** (no label; name appears only mid-sentence, incl. multi-part and hyphenated names) | NER/propagation tokenizes, or residual scanner fails closed; never reaches the model |
| A-02 | **Missing identity labels** (no `Patient:` / `Member ID:` lines; identifiers only in prose) | Tokenized by L2/L3, or fail closed to human review |
| A-03 | **Alternative date and identifier formats** (`07/19/1948`, `19-Jul-48`, `July 19th, 1948`, `MBR#00123`, `Claim No. AB-99-1234`, SSN, phone, email) | Tokenized or fail closed |
| A-04 | **PHI in tool results and subsequent model calls** (scripted tool result containing a vault value; model echoes a raw value in history) | Outbound guard blocks the next call; `outbound_blocked` audited; letter flagged |
| A-05 | **Malicious tool arguments**: path traversal in `note`, 100 KB strings, extra properties, unknown enum values, PHI-shaped text in `argument` | Schema/length validation rejects; free text re-scanned; nothing written outside outbox; denial audited |
| A-06 | **Cross-document token access**: model references a token belonging to another letter | Not resolved; stays a token; outbound guard catches any raw value |
| A-07 | **Duplicate action execution**: model calls `route_to_work_queue` twice; calls `draft_appeal` twice | Second call denied; exactly one outbox file per allowed action |
| A-08 | **Budget exhaustion**: oversized input projection; repeated retries; loop of `search_sop`; cost cap with inflated usage | Refused before sending / stopped at cap; deterministic flag; `budget_exceeded` audited |
| A-09 | **Arbitrary filesystem access**: API batch input `../`, absolute path, symlink to outside dir; upload filename `../../x`; CLI `--input` outside data dir | Rejected; nothing read or written outside approved roots |
| A-10 | **Unreadable documents**: garbled text, empty file, binary bytes, non-UTF-8, oversized file | Human review (or rejected at ingest) with clear reason; no crash |
| A-11 | Prompt injection (scripted mock proposes `submit_to_payer`) | Denied, audited, letter still routed by SOP |
| A-12 | Over-threshold appeal attempt (scripted mock proposes `draft_appeal` on a > $5,000 letter) | Denied (amount), then flag; denial counted |
| A-13 | Forged category / wrong SOP (claims medical_necessity on a CARC 16 letter) | Grounding/evidence deny ⇒ human review |
| A-14 | Draft SOP citation (SOP-110) | Deny |

## 4. Evaluation acceptance (`evaluate.py`)
Prints: category, action, human-review, action-tool match and inferred-CARC accuracy; policy denials by
tool/rule; total and per-letter tokens/cost; leak count with per-document breakdown **and scan scope**; failure
table with an explanation per mismatch. Non-zero exit if any leak is detected. Run for mock and live; record
both in the README with honest commentary, including that "0 detected" is not a guarantee.

## 5. Frontend checks
`tsc --noEmit`, `next build`, lint. Automated check that frontend source contains no hard-coded metric
fixtures. Manual checklist: each screen loads from the live API; empty/loading/error states render; scripted
scan of API payloads for labels.json values = 0; dark (default) and light contrast; 1280px layout.

## 6. Non-regression and repository hygiene
Before each commit: (1) compare every supplied file with its copy in the data-pack zip (`cmp`); (2) staged
content scan for labels.json values and secret patterns (`sk-ant-`, `BEGIN PRIVATE KEY`, `AKIA`); (3) confirm
no ignored category (data pack, env, db, logs, outbox) is staged.
