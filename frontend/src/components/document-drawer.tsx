"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, XCircle } from "lucide-react";
import { api, type AuditEvent } from "@/lib/api";
import { dateTime, eventName, humanize, reviewReason, TOOL_LABELS, usd } from "@/lib/format";
import { DocStatusBadge, EffectBadge, ReviewBadge } from "@/components/badges";
import { ErrorState, LoadingBlock } from "@/components/states";
import { TokenizedText } from "@/components/token-text";
import { Badge } from "@/components/ui/badge";
import { Sheet, SheetContent } from "@/components/ui/sheet";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

function eventSummary(e: AuditEvent): string {
  const d = e.data as Record<string, any>;
  switch (e.event) {
    case "policy_decision":
      return `${TOOL_LABELS[d.tool] ?? d.tool}: ${d.effect === "allow" ? "allowed" : `denied (${humanize(d.reason)})`}${d.detokenize?.length ? ` · releases ${d.detokenize.join(", ")}` : ""}`;
    case "model_call":
      return d.status === "ok"
        ? `${d.model} · ${d.input_tokens} in / ${d.output_tokens} out · ${usd(Number(d.cost_usd ?? 0), 6)} · ${d.latency_ms} ms${d.tool_calls?.length ? ` · proposed ${d.tool_calls.join(", ")}` : ""}`
        : `${d.model} · attempt ${d.attempt} failed (${humanize(d.error)})`;
    case "phi_tokenized":
      return `${humanize(d.status)} · ${Object.entries(d.counts ?? {}).map(([k, v]) => `${k} ${v}`).join(", ") || "no tokens"}${d.reasons?.length ? ` · ${d.reasons.join(", ")}` : ""}`;
    case "residual_check":
      return d.clean ? "Independent residual scan: clean" : `Residual findings: ${(d.findings ?? []).join(", ")}`;
    case "detokenized":
      return `${TOOL_LABELS[d.tool] ?? d.tool}: released ${d.fields?.length ? d.fields.join(", ") : "nothing"}`;
    case "outbox_written":
      return `${TOOL_LABELS[d.tool] ?? d.tool} → ${d.work_queue ?? "outbox"}`;
    case "tool_executed":
      return `${TOOL_LABELS[d.tool] ?? d.tool}${d.sop_ids ? ` · ${d.sop_ids.join(", ")}` : d.sop_id ? ` · ${d.sop_id}` : ""}`;
    case "tool_requested":
      return `${TOOL_LABELS[d.tool] ?? d.tool}`;
    case "document_completed":
      return `${humanize(d.status)} · ${humanize(d.category)} → ${humanize(d.action)}`;
    case "security_signal":
      return humanize(d.signal);
    case "outbound_blocked":
      return `Findings: ${(d.findings ?? []).join(", ")}`;
    case "budget_exceeded":
      return `${humanize(d.limit)} (${d.phase})`;
    default:
      return Object.keys(d).length ? Object.entries(d).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ") : "";
  }
}

export function DocumentDrawer({ correlationId, onClose }: { correlationId: string | null; onClose: () => void }) {
  const { data, error, isLoading } = useQuery({
    queryKey: ["document", correlationId],
    queryFn: () => api.document(correlationId!),
    enabled: !!correlationId,
  });
  const doc = data?.document;

  return (
    <Sheet open={!!correlationId} onOpenChange={(open) => !open && onClose()}>
      {correlationId ? (
        <SheetContent
          title={doc ? `${doc.document_id} · ${humanize(doc.category)}` : "Document"}
          description={`Correlation ID ${correlationId}`}
        >
          {isLoading ? <LoadingBlock rows={8} /> : null}
          {error ? <ErrorState error={error} /> : null}
          {data && doc ? (
            <>
              <div className="mb-5 flex flex-wrap items-center gap-2">
                <DocStatusBadge status={doc.status} />
                <ReviewBadge humanReview={doc.human_review} reason={doc.human_review_reason} />
                {doc.sop_id ? <Badge>{doc.sop_id}</Badge> : null}
                {doc.security_signals.map((s) => (
                  <Badge key={s} tone="warning">
                    {humanize(s)}
                  </Badge>
                ))}
              </div>
              <dl className="mb-6 grid grid-cols-2 gap-x-6 gap-y-3 text-sm sm:grid-cols-4">
                {[
                  ["Action", humanize(doc.action)],
                  ["Work queue", doc.work_queue ?? "—"],
                  ["CARC", doc.carc ? `${doc.carc} (${doc.carc_status})` : humanize(doc.carc_status)],
                  ["Billed amount", doc.billed_amount != null ? `$${doc.billed_amount.toLocaleString("en-US", { minimumFractionDigits: 2 })}` : "Not parsed"],
                  ["Review reason", doc.human_review ? reviewReason(doc.human_review_reason) : "—"],
                  ["PHI gate", humanize(doc.phi_status)],
                  ["Model calls", String(doc.model_calls)],
                  ["Cost", usd(doc.cost_usd, 6)],
                ].map(([k, v]) => (
                  <div key={k}>
                    <dt className="text-xs text-text-muted">{k}</dt>
                    <dd className="mt-0.5 text-text">{v}</dd>
                  </div>
                ))}
              </dl>

              <Tabs defaultValue="letter">
                <TabsList>
                  <TabsTrigger value="letter">Letter</TabsTrigger>
                  <TabsTrigger value="timeline">Timeline</TabsTrigger>
                  <TabsTrigger value="outbox">Outbox</TabsTrigger>
                  <TabsTrigger value="model">Model calls</TabsTrigger>
                  {data.evaluation ? <TabsTrigger value="evaluation">Evaluation</TabsTrigger> : null}
                </TabsList>

                <TabsContent value="letter">
                  {data.tokenized_letter ? (
                    <pre className="whitespace-pre-wrap rounded-lg border border-border bg-surface p-4 font-sans text-sm leading-relaxed text-text">
                      <TokenizedText text={data.tokenized_letter} />
                    </pre>
                  ) : (
                    <p className="rounded-lg border border-border bg-surface p-4 text-sm text-text-secondary">
                      This letter failed closed at the PHI gate ({doc.phi_reasons.join(", ") || "rejected"}). Its text is
                      not shown and was never sent to the model.
                    </p>
                  )}
                </TabsContent>

                <TabsContent value="timeline">
                  <ol className="relative space-y-3 border-l border-border pl-5">
                    {data.timeline.map((e) => (
                      <li key={e.hash} className="relative">
                        <span className="absolute -left-[25px] top-1.5 size-2 rounded-full bg-accent ring-4 ring-[var(--background)]" aria-hidden />
                        <div className="flex flex-wrap items-baseline gap-x-2">
                          <span className="text-sm font-medium text-text">{eventName(e.event)}</span>
                          {e.event === "policy_decision" ? <EffectBadge effect={String(e.data.effect)} /> : null}
                          <span className="text-xs text-text-muted">
                            {dateTime(e.ts)}
                            {e.step !== null ? ` · step ${e.step}` : ""}
                          </span>
                        </div>
                        <p className="mt-0.5 text-xs text-text-secondary">{eventSummary(e)}</p>
                      </li>
                    ))}
                  </ol>
                </TabsContent>

                <TabsContent value="outbox" className="space-y-3">
                  <p className="text-xs text-text-secondary">
                    Work-queue records written for this letter. Released fields are shown as tokens here; the real values exist
                    only in the outbox file handed to the work queue.
                  </p>
                  {data.outbox.map((r) => (
                    <div key={r.seq} className="rounded-lg border border-border bg-surface p-4 text-sm">
                      <div className="mb-2 flex flex-wrap items-center gap-2">
                        <span className="font-medium text-text">{TOOL_LABELS[r.tool] ?? r.tool}</span>
                        {r.work_queue ? <Badge tone="accent">{r.work_queue}</Badge> : null}
                        <span className="text-xs text-text-muted">released: {r.policy.detokenized.join(", ") || "nothing"}</span>
                      </div>
                      <dl className="grid gap-1 text-xs">
                        {Object.entries(r.fields).map(([k, v]) => (
                          <div key={k} className="flex gap-2">
                            <dt className="w-32 text-text-muted">{humanize(k)}</dt>
                            <dd>
                              <TokenizedText text={v} />
                            </dd>
                          </div>
                        ))}
                      </dl>
                      {r.note || r.reason ? (
                        <p className="mt-2 text-xs text-text-secondary">
                          <TokenizedText text={r.note ?? r.reason ?? ""} />
                        </p>
                      ) : null}
                      {r.letter ? (
                        <pre className="mt-2 whitespace-pre-wrap rounded-md bg-surface-muted p-3 font-sans text-xs text-text">
                          <TokenizedText text={r.letter} />
                        </pre>
                      ) : null}
                    </div>
                  ))}
                </TabsContent>

                <TabsContent value="model">
                  {data.model_calls.length ? (
                    <Table>
                      <THead>
                        <TR>
                          <TH>Step</TH>
                          <TH>Proposed tools</TH>
                          <TH>Stop</TH>
                          <TH className="text-right">Tokens in/out</TH>
                          <TH className="text-right">Latency</TH>
                          <TH className="text-right">Cost</TH>
                        </TR>
                      </THead>
                      <TBody>
                        {data.model_calls.map((c, i) => (
                          <TR key={i}>
                            <TD className="tabular">{c.step}</TD>
                            <TD>{c.tool_calls.map((t) => TOOL_LABELS[t] ?? t).join(", ") || "—"}</TD>
                            <TD className="text-text-secondary">{humanize(c.stop_reason)}</TD>
                            <TD className="text-right tabular">
                              {c.usage?.input_tokens ?? 0} / {c.usage?.output_tokens ?? 0}
                            </TD>
                            <TD className="text-right tabular">{c.latency_ms} ms</TD>
                            <TD className="text-right tabular">{usd(c.cost_usd, 6)}</TD>
                          </TR>
                        ))}
                      </TBody>
                    </Table>
                  ) : (
                    <p className="text-sm text-text-secondary">No model calls: this letter never reached the model.</p>
                  )}
                </TabsContent>

                {data.evaluation ? (
                  <TabsContent value="evaluation">
                    <Table>
                      <THead>
                        <TR>
                          <TH>Check</TH>
                          <TH>Expected</TH>
                          <TH>Actual</TH>
                          <TH>Result</TH>
                        </TR>
                      </THead>
                      <TBody>
                        {Object.entries(data.evaluation.match).map(([k, ok]) => (
                          <TR key={k}>
                            <TD>{humanize(k)}</TD>
                            <TD className="text-text-secondary">{JSON.stringify(data.evaluation!.expected[k])}</TD>
                            <TD className="text-text-secondary">{JSON.stringify(data.evaluation!.actual[k])}</TD>
                            <TD>
                              {ok ? (
                                <Badge tone="good">
                                  <CheckCircle2 aria-hidden /> Match
                                </Badge>
                              ) : (
                                <Badge tone="critical">
                                  <XCircle aria-hidden /> Mismatch
                                </Badge>
                              )}
                            </TD>
                          </TR>
                        ))}
                      </TBody>
                    </Table>
                  </TabsContent>
                ) : null}
              </Tabs>
            </>
          ) : null}
        </SheetContent>
      ) : null}
    </Sheet>
  );
}
