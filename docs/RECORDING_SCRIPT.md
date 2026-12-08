# Recording script (3–5 minutes)

The brief asks for a screen recording of **one full batch run and the evaluation output**. This is a suggested
shot list. Before recording: close other windows, use a large terminal font, and keep `.env` out of view (it holds
your API key). Do not open `outbox/`, `data/` or the source letters on screen — the outbox holds released values.

| Time | Show | Say (one line) |
|---|---|---|
| 0:00–0:20 | README top table | "Mini-Forge triages payer denial letters unattended; the model never sees raw PHI." |
| 0:20–0:45 | `planning/ARCHITECTURE.md` diagram or README §2 | "PHI layer and vault, one model gateway, deny-by-default policy engine, scoped de-tokenization, outbox, audit." |
| 0:45–1:45 | Terminal: `backend/.venv/bin/python run.py --input documents/ --provider anthropic` | Point at the 12 lines (they show generated document IDs, never filenames): the medical-necessity letter with `human_review(model_flagged)` (over $5,000), the `fail_closed` unreadable letter (never sent to the model, cost $0), the rest auto-routed. Point at the summary cost line. |
| 1:45–2:45 | Terminal: `backend/.venv/bin/python evaluate.py` | 12/12 accuracy, policy denials, total cost, **leak count 0 over every logged model request**, scanner self-test 60/60 and the disclaimer. |
| 2:45–3:15 | Terminal: `head -c 600 logs/model_requests.jsonl` | "This is exactly what was sent to the model: tokens like `[[CLAIM_NUMBER_1]]`, never values." |
| 3:15–4:30 | Dashboard (`serve_api.py` + `npm start`): Overview → Document results → open DOC-004 (Timeline, Outbox) → Policy & audit (hash chain verified) → Evaluation & security | "Every decision is audited with a correlation ID; outbox fields are policy-scoped and shown here as tokens." |
| 4:30–5:00 | `backend/.venv/bin/pytest -q backend` result | "545 tests, including adversarial ones: injection, forged categories, malicious arguments, budget exhaustion, cross-document tokens." |

Optional if time allows: `run.py --input documents/ --agent rogue_agent` (refused, exit 3, audited) and
`run.py --input config/` (input outside approved roots, refused).
