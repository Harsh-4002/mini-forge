"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, Link2, Link2Off, ScanSearch, ShieldCheck, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { dateTime, humanize, shortId, usd } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states";
import { StatTile } from "@/components/stat-tile";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

const METRICS: [string, string][] = [
  ["category", "Category"],
  ["action", "Action"],
  ["human_review", "Human review"],
  ["action_tools", "Action-tool sequence"],
  ["carc", "CARC (parsed or inferred)"],
];

export default function EvaluationPage() {
  const batches = useQuery({ queryKey: ["batches"], queryFn: api.batches });
  const [batch, setBatch] = React.useState("latest");
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["evaluation", batch], queryFn: () => api.evaluation(batch) });

  const header = (
    <PageHeader
      title="Evaluation & security"
      description="Results compared with the labelled answers (labels are used only here, never by the pipeline), plus the PHI leak scan over everything the system logged."
      actions={
        <label className="flex min-w-0 max-w-full items-center gap-2 text-xs text-text-secondary">
          Batch
          <select
            value={batch}
            onChange={(e) => setBatch(e.target.value)}
            className="h-8 min-w-0 max-w-[22rem] flex-1 rounded-md border border-border bg-surface px-2 text-sm text-text"
          >
            <option value="latest">Latest</option>
            {batches.data?.batches.map((b) => (
              <option key={b.batch_id} value={b.batch_id}>
                {shortId(b.batch_id)} · {b.model} · {dateTime(b.started_at)}
              </option>
            ))}
          </select>
        </label>
      }
    />
  );

  if (isLoading) return (<>{header}<LoadingBlock rows={6} /></>);
  if (error)
    return (
      <>
        {header}
        {(error as { code?: string }).code === "labels_not_available" ? (
          <EmptyState title="Labels are not available" hint="Evaluation needs labels.json from the data pack in the data directory." />
        ) : (
          <ErrorState error={error} onRetry={() => refetch()} />
        )}
      </>
    );
  const r = data!;
  const ls = r.leak_scan;
  const clean = ls.total_detections === 0 && ls.self_test.passed;

  return (
    <>
      {header}
      <p className="-mt-3 mb-4 text-xs text-text-muted">
        Batch {shortId(r.batch_id)} · {r.model} · {r.labelled} of {r.letters} letters labelled
      </p>

      <section aria-label="Accuracy" className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        {METRICS.map(([key, label]) => {
          const a = r.accuracy[key];
          if (!a) return null;
          const perfect = a.correct === a.total;
          return (
            <StatTile
              key={key}
              label={label}
              value={`${a.correct}/${a.total}`}
              sub={a.pct !== null ? `${a.pct}% correct` : "no labelled letters"}
              icon={perfect ? CheckCircle2 : XCircle}
              tone={perfect ? "good" : "critical"}
            />
          );
        })}
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <CardTitle>Per letter</CardTitle>
              <CardDescription>Every check against the label; mismatches carry the system's own explanation</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <THead>
                <TR>
                  <TH>Letter</TH>
                  <TH>Status</TH>
                  {METRICS.map(([k, l]) => (
                    <TH key={k} className="text-center">
                      {l.replace(" (parsed or inferred)", "")}
                    </TH>
                  ))}
                </TR>
              </THead>
              <TBody>
                {r.per_letter.map((row) => (
                  <TR key={row.correlation_id}>
                    <TD className="whitespace-nowrap font-mono text-xs">{row.document_id}</TD>
                    <TD className="text-xs text-text-secondary">{humanize(row.status)}</TD>
                    {METRICS.map(([k]) => (
                      <TD key={k} className="text-center">
                        {row.match[k] ? (
                          <CheckCircle2 className="mx-auto size-4 text-good-text" aria-label="match" />
                        ) : (
                          <XCircle className="mx-auto size-4 text-critical-text" aria-label="mismatch" />
                        )}
                      </TD>
                    ))}
                  </TR>
                ))}
              </TBody>
            </Table>
            {r.failures.length ? (
              <div className="mt-4 space-y-2">
                <p className="text-xs font-medium text-text">Failures</p>
                {r.failures.map((f, i) => (
                  <div key={i} className="rounded-lg border border-critical/30 bg-critical/5 px-3 py-2 text-xs">
                    <span className="font-mono">{f.document_id}</span> · {humanize(f.field)}: expected{" "}
                    <span className="text-text">{JSON.stringify(f.expected)}</span>, got{" "}
                    <span className="text-text">{JSON.stringify(f.actual)}</span>
                    <p className="mt-0.5 text-text-secondary">{f.explanation}</p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-3 text-xs text-text-secondary">No failures in this batch.</p>
            )}
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <div>
                <CardTitle className="flex items-center gap-2">
                  <ScanSearch className="size-4 text-accent" aria-hidden /> PHI leak scan
                </CardTitle>
                <CardDescription>{ls.method}</CardDescription>
              </div>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex items-baseline gap-2">
                <span className="text-3xl font-semibold text-text">{ls.leak_count_model_requests}</span>
                <span className="text-xs text-text-secondary">
                  detected in {ls.scanned.model_requests} logged model requests
                </span>
              </div>
              <Table>
                <THead>
                  <TR>
                    <TH>Location</TH>
                    <TH className="text-right">Scanned</TH>
                    <TH className="text-right">Detected</TH>
                  </TR>
                </THead>
                <TBody>
                  {[
                    ["Model requests", ls.scanned.model_requests, ls.detections.model_requests],
                    ["Model responses", ls.scanned.model_responses, ls.detections.model_responses],
                    ["Audit events", ls.scanned.audit_events, ls.detections.audit],
                    ["Results file", ls.scanned.results_files, ls.detections.results],
                  ].map(([k, s, d]) => (
                    <TR key={String(k)}>
                      <TD className="text-xs">{k}</TD>
                      <TD className="text-right tabular">{s}</TD>
                      <TD className={`text-right tabular ${Number(d) ? "font-semibold text-critical-text" : ""}`}>{d}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
              <p className="text-xs text-text-secondary">
                Checked {ls.labelled_values} labelled values as {ls.variants} variants, across every letter.
              </p>
              <div className="flex flex-wrap gap-2">
                {ls.self_test.passed ? (
                  <Badge tone="good">
                    <ShieldCheck aria-hidden /> Scanner self-test {ls.self_test.values_found_in_sources}/{ls.self_test.values_expected}
                  </Badge>
                ) : (
                  <Badge tone="critical">
                    <XCircle aria-hidden /> Self-test failed: results not meaningful
                  </Badge>
                )}
                {!clean ? <Badge tone="critical">Detections present</Badge> : null}
              </div>
              {ls.findings.length ? (
                <ul className="space-y-1 text-xs text-critical-text">
                  {ls.findings.slice(0, 20).map((f, i) => (
                    <li key={i}>
                      {humanize(f.location)} record {f.record} → {f.document_id}.{f.field} ({f.kind})
                    </li>
                  ))}
                </ul>
              ) : null}
              <p className="rounded-md bg-surface-muted px-3 py-2 text-xs text-text-secondary">{ls.disclaimer}</p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Controls</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span className="text-text-secondary">Audit hash chain</span>
                {r.audit_chain.ok ? (
                  <Badge tone="good">
                    <Link2 aria-hidden /> Verified ({r.audit_chain.events})
                  </Badge>
                ) : (
                  <Badge tone="critical">
                    <Link2Off aria-hidden /> Broken at line {r.audit_chain.first_bad_line}
                  </Badge>
                )}
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-text-secondary">Policy denials</span>
                <span className="tabular text-text">
                  {r.policy_denials.total} <span className="text-text-muted">(audited {r.policy_denials.audited_denials})</span>
                </span>
              </div>
              {Object.entries(r.policy_denials.by_tool_reason).map(([reason, n]) => (
                <div key={reason} className="flex justify-between gap-2 text-xs text-text-secondary">
                  <span className="font-mono">{reason}</span>
                  <span className="tabular">{n}</span>
                </div>
              ))}
              <div className="flex items-center justify-between gap-2">
                <span className="text-text-secondary">Total LLM cost</span>
                <span className="tabular text-text">{usd(r.usage.cost_usd, 6)}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-text-secondary">Letters over cost cap</span>
                <span className="tabular text-text">{r.usage.letters_over_cap}</span>
              </div>
            </CardContent>
          </Card>
        </div>
      </section>
    </>
  );
}
