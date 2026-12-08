# UI/UX SPEC — Mini-Forge Operations Console

## 1. Product stance
An enterprise **operations console** for unattended AI work — monitoring, evidence and control. It is **not a
chatbot**: there is no prompt box, no conversational surface, and no way to send free text to the model.
Every number on screen comes from the FastAPI backend. **Raw PHI is never rendered**; identifiers appear as
token chips.

Stack: Next.js (App Router) + TypeScript + Tailwind CSS + shadcn/ui + Recharts + lucide-react icons.

## 2. Information architecture
```
Sidebar
├── Operations overview      /
├── Batch processing         /batches
├── Document results         /documents        → detail drawer /documents/[correlationId]
├── Human review queue       /review
├── SOP library              /sops
├── Policy & audit trail     /policy
├── Evaluation & security    /evaluation
└── Model usage & cost       /usage
Top bar: product name · environment badge (Local) · provider badge (Haiku 5.5 | Mock) ·
         security scan chip "Leak scan: N detected · M requests scanned · <time>" (links to Evaluation &
         security; tooltip states method and scope) · last batch time
         — there is no blanket "PHI-safe" indicator anywhere in the product
```

## 3. Visual language
| Token | Value / rule |
|---|---|
| Default theme | **Dark** (slate-950 page, slate-900 cards, slate-800 borders); light theme via toggle |
| Base palette | Slate neutrals; single restrained accent (teal-400 on dark / teal-600 on light), used for primary actions and focus only |
| Semantic | Allow = emerald, Deny = rose, Review = amber, Info = sky; always paired with icon + label (not colour only) |
| Typography | Inter / system UI; tabular numerals for metrics; 14px body, 12px dense tables |
| Density | Compact tables, 8px grid, cards with 1px borders, subtle shadows |
| Themes | Dark default + light via CSS variables (shadcn theme tokens); preference stored locally |
| Charts | Recharts, ≤ 6 categorical colours from one palette, labelled axes, tooltips, no 3D/pie overload |
| Accessibility | WCAG AA contrast, keyboard navigation, focus rings, `aria-label` on icon buttons |
| Responsive | Optimised ≥ 1280px; collapsible sidebar ≥ 768px; tables scroll horizontally in containers |

## 4. PHI display rules
1. Identifiers show as chips: `CLAIM_NUMBER_1`, `DOS_1` with a lock icon and tooltip "De-tokenized only for
   authorised tools".
2. No partial masking (e.g. `TEST-CLM-••01`) — partial values are still derived from PHI.
3. Outbox payloads display field **names** that were released, with token chips in place of values.
4. Tokenized letter text is shown with tokens highlighted.
5. The API PHI guard is the backstop; the UI never requests raw values (no such endpoint exists).
6. Security results are shown as **scan results with scope** ("0 detected across 31 requests; checked:
   labelled values + vault values and variants; method: detection-based"), never as "PHI-safe" or "no PHI".
   Copy explicitly says a zero count does not guarantee complete PHI safety.

## 4a. Data integrity rules
- Every metric, chart and table is fed by a backend endpoint; no hard-coded results, sample arrays or mock
  fixtures in production code paths (a test greps the frontend source for fixture data).
- If the backend is unreachable, screens show an error state — never placeholder numbers.

## 5. Screens

### 5.1 Operations overview (`/`)
- KPI row (stat tiles): Letters processed · Auto-routed % · Human review % · Policy denials · Leak scan
  (detected count with "of M requests scanned" subtitle and scope tooltip) · Outbound requests blocked ·
  Total cost (USD) · Avg cost per letter.
- Charts: denials by category (horizontal bar); volume by work queue (bar); cost per batch (line, recent runs).
- Recent batches table (time, provider, letters, accuracy, cost, status) → links to batch.
- Data: `GET /api/overview`.

### 5.2 Batch processing (`/batches`)
- "Start batch" panel: input source chosen from the backend's allowlisted roots (select, not free-text path),
  provider (Mock / Haiku 5.5), confirm button (in-page confirmation, no browser dialogs).
- Live progress: per-letter status list (queued → tokenized → model → policy → done/flagged), polling.
- Batch history table.
- Upload letter (bonus): drag-drop `.txt` → shows returned correlation ID and links to its result.
- Data: `GET/POST /api/batches`, `GET /api/batches/{id}`, `POST /api/letters`.

### 5.3 Document results (`/documents`)
- Filterable table: Document · Payer · Category · Action · SOP · Work queue · Human review · Steps · Cost ·
  Match vs label (✓/✗) · Status.
- Detail drawer (sheet):
  - Header: document ID, correlation ID (copy), category, action, SOP badge.
  - Tabs: **Letter** (tokenized text) · **Timeline** (step list: tokenize → model calls → policy decisions
    → tools → outbox, each with timestamp, tokens, cost) · **Outbox** (redacted payloads) · **Evaluation**
    (expected vs actual).
- Data: `GET /api/documents`, `GET /api/documents/{correlationId}`.

### 5.4 Human review queue (`/review`)
- Cards/table of flagged letters: reason badge (Over $5,000 threshold · Unreadable · PHI residual · Budget
  exceeded · Grounding failure), category, SOP citation, billed amount, age.
- Detail: tokenized excerpt, reason explanation, links to timeline and audit.
- Action: "Acknowledge" (writes `review_acknowledged` audit event). No de-tokenization in the UI.
- Data: `GET /api/review-queue`, `POST /api/review-queue/{id}/ack`.

### 5.5 SOP library (`/sops`)
- List with status badge (Approved / **Draft – not indexed**), owner, last reviewed, CARC, category, action.
- Rendered markdown viewer; draft SOPs shown with a warning banner.
- CARC → category → action → work queue mapping table.
- Data: `GET /api/sops`.

### 5.6 Policy & audit trail (`/policy`)
- Policy matrix: Tool × Effect × Conditions × De-tokenized fields (from policies.yaml), "default: deny" banner,
  work-queue mapping.
- Decision log: allow/deny counts by tool and rule; recent denials list.
- Audit stream: virtualised table filterable by correlation ID, event type, document; hash-chain status
  indicator (Verified / Broken at line N).
- Data: `GET /api/policies`, `GET /api/audit`.

### 5.7 Evaluation & security (`/evaluation`)
- Metric cards: category, action, human-review, tool-match, inferred-CARC accuracy; policy denials; leak count.
- Per-document matrix (12 rows × metrics) with ✓/✗ and failure reason.
- Security scan panel: requests scanned, values and variants checked, detections, scanned locations
  (model requests, audit log, API snapshots), outbound requests blocked, residual-scanner fail-closed count,
  and a fixed disclaimer: "Detection-based check. Zero detections does not prove the absence of PHI."
- Data: `GET /api/eval/latest`.

### 5.8 Model usage & cost (`/usage`)
- Tiles: total tokens (in/out), total cost, avg cost/letter, avg latency.
- Charts: tokens per letter (stacked bar in/out), cost per letter vs $0.05 cap (bar + reference line), steps
  per letter vs 8 cap.
- Model calls table: correlation ID, step, model, tokens, cost, latency.
- Data: `GET /api/usage`.

## 6. States
Every data view defines: loading (skeletons), empty ("No batches yet — start one from Batch processing"),
error (inline alert with retry; API offline banner), and stale (last updated time).

## 7. Component inventory (shadcn/ui)
Sidebar, Card, Badge, Table/DataTable, Tabs, Sheet (drawer), Dialog-free inline confirm, Tooltip, Skeleton,
Alert, Button, Select, Input, Separator, ScrollArea, Toast (sonner). Custom: `TokenChip`, `PolicyBadge`,
`StatTile`, `StepTimeline`, `HashChainStatus`.

## 8. Frontend architecture
- App Router pages per screen; typed API client generated from or hand-mirrored to FastAPI OpenAPI schemas.
- Data fetching with TanStack Query (polling for batch progress).
- `NEXT_PUBLIC_API_BASE=http://127.0.0.1:8000`.
- No client-side storage of results beyond UI preferences (theme, sidebar state).
