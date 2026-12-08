# Demo script (3–5 minutes)

The brief asks for a screen recording of **one full batch run and the evaluation output**. This is a timed shot
list for that recording.

**Before recording**

- Use a large terminal font and close other windows.
- Keep `.env` out of view: it holds the API key and the vault key.
- Never open `outbox/`, `data/`, `uploads/` or the source letters on screen. The outbox holds released values by
  design.
- Start from a fresh runtime directory so the batch is not skipped as already processed. Export
  `MINIFORGE_RUNTIME_DIR=$HOME/mf-demo` in **both** terminals: the one running `run.py` / `evaluate.py` and the
  one running `serve_api.py`. The dashboard then shows the batch you just ran. `--reprocess` is the alternative.
- The recording uses the **mock provider**: it is free and clearly labelled `MOCK MODE`. The recorded live
  results are in `docs/EVALUATION_RESULTS.md`. A live run (`--provider anthropic`) costs about $0.008 and is
  not needed for the recording.
- Delete `$HOME/mf-demo` afterwards. Its outbox holds released values.

| Time | Show | Say (one line) |
|---|---|---|
| 0:00–0:20 | README top table | "Mini-Forge triages payer denial letters unattended. The model only ever sees tokens, and every action it proposes passes a deny-by-default policy engine." |
| 0:20–0:45 | README §2 diagram | "A PHI layer and encrypted vault; one model gateway with budgets and an outbound guard; the policy engine; scoped de-tokenization; JSON outbox; hash-chained audit." |
| 0:45–1:45 | `backend/.venv/bin/python run.py --input documents/ --provider mock` | Point at the 12 lines, which show random document IDs, never filenames. Then point at four outcomes: <ul><li>the medical-necessity letter ending in `human_review(model_flagged)`, because $12,800 is over SOP-104's $5,000 limit;</li><li>the `fail_closed` unreadable letter, never sent to the model, $0;</li><li>the injection letter routed per its SOP;</li><li>the summary cost line.</li></ul> |
| 1:45–2:40 | `backend/.venv/bin/python evaluate.py` | "12/12 category, action and human review. Zero policy denials. Mock run, so $0; the recorded live run cost $0.0076. **0 leak detections over every logged model request**, and the scanner self-test finds all 60 labelled values in the source letters, so the zero means something. It says 'detected', not 'safe'." |
| 2:40–3:05 | `head -c 700 logs/model_requests.jsonl` | "This is exactly what went to the model: tokens like `[[CLAIM_NUMBER_1_3f9a…]]` with a per-letter nonce, so text in a letter can't forge a token." |
| 3:05–4:15 | Dashboard (`serve_api.py` + `npm start`): Overview → Document results → open DOC-004 (Timeline, Outbox) → Policy & audit → Evaluation & security | "Every step carries the letter's correlation ID. Outbox fields are limited to what the policy releases and shown here as token chips. The audit chain is verified. Security is reported as 'N detected over M scanned', never as a blanket 'safe'." |
| 4:15–4:40 | Batch page: the live-provider option is greyed out | "Paid runs are CLI-only unless explicitly enabled. Every state-changing API call needs a loopback origin and a per-process request token, so a web page can't upload letters or spend money." |
| 4:40–5:00 | `backend/.venv/bin/pytest -q backend` (result line only) | "690 tests, including adversarial ones: injection, forged tools, token look-alikes, cross-site requests, NER failing mid-batch, budget exhaustion." |

**Optional, if time allows**

- `run.py --input documents/ --agent rogue_agent` is refused, exits with code 3, and the refusal is audited.
- `run.py --input config/` is refused because the input is outside the approved roots.
- Re-run the same batch: every letter shows `skipped_duplicate`, and no second work-queue item is created.
