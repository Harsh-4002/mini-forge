"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowDownToLine, ArrowUpFromLine, CircleDollarSign, Timer } from "lucide-react";
import { api } from "@/lib/api";
import { compact, dateTime, humanize, shortId, TOOL_LABELS, usd } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { ChartCard, RankedBars, TrendLine } from "@/components/charts";
import { Meter } from "@/components/meter";
import { ErrorState, LoadingBlock } from "@/components/states";
import { StatTile } from "@/components/stat-tile";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export default function UsagePage() {
  const batches = useQuery({ queryKey: ["batches"], queryFn: api.batches });
  const [batch, setBatch] = React.useState("latest");
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["usage", batch], queryFn: () => api.usage(batch) });

  const header = (
    <PageHeader
      title="Model usage & cost"
      description="Every model call goes through one gateway that projects tokens and cost before sending and reconciles actual usage after. Limits come from the agent catalogue."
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
  if (error) return (<>{header}<ErrorState error={error} onRetry={() => refetch()} /></>);
  const u = data!;
  const s = u.summary;
  const letters = u.letters;
  const n = Math.max(letters.length, 1);
  const latencies = u.calls.map((c) => c.latency_ms).filter((v) => typeof v === "number");
  const avgLatency = latencies.length ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : 0;
  const maxCost = Math.max(0, ...letters.map((l) => l.cost_usd));
  const maxTokens = Math.max(0, ...letters.map((l) => l.input_tokens + l.output_tokens));
  const maxSteps = Math.max(0, ...letters.map((l) => l.model_calls));
  const costData = letters.filter((l) => l.model_calls > 0).map((l) => ({ label: l.document_id, value: l.cost_usd }));
  const tokenData = letters
    .filter((l) => l.model_calls > 0)
    .map((l) => ({ label: l.document_id, value: l.input_tokens + l.output_tokens }));
  const history = [...u.history].reverse().map((h) => ({ label: dateTime(h.started_at), value: h.cost_usd }));

  return (
    <>
      {header}
      <p className="-mt-3 mb-4 text-xs text-text-muted">
        Batch {shortId(u.batch_id)} · {u.model} · {s.model_calls} model calls for {s.documents} letters
      </p>

      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Input tokens" value={compact(s.input_tokens)} sub={`${compact(Math.round(s.input_tokens / n))} per letter`} icon={ArrowDownToLine} />
        <StatTile label="Output tokens" value={compact(s.output_tokens)} sub={`${compact(Math.round(s.output_tokens / n))} per letter`} icon={ArrowUpFromLine} />
        <StatTile label="LLM cost" value={usd(s.cost_usd)} sub={`${usd(s.cost_usd / n, 5)} per letter`} icon={CircleDollarSign} />
        <StatTile label="Average latency" value={latencies.length ? `${(avgLatency / 1000).toFixed(1)} s` : "—"} sub="per model call" icon={Timer} />
      </section>

      {u.limits ? (
        <Card className="mt-4">
          <CardHeader>
            <div>
              <CardTitle>Budget headroom</CardTitle>
              <CardDescription>The most demanding letter in this batch against the per-run limits in agents.yaml</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="grid gap-5 md:grid-cols-3">
            <Meter label="Model calls (max_steps)" value={maxSteps} limit={u.limits.max_steps} format={(v) => String(v)} />
            <Meter label="Tokens (max_tokens_per_run)" value={maxTokens} limit={u.limits.max_tokens_per_run} format={(v) => compact(v)} />
            <Meter label="Cost (max_cost_usd_per_run)" value={maxCost} limit={u.limits.max_cost_usd_per_run} format={(v) => usd(v, 4)} />
          </CardContent>
        </Card>
      ) : null}

      <section className="mt-4 grid gap-4 xl:grid-cols-2">
        <ChartCard title="Cost per letter" description="Letters that reached the model" data={costData} valueLabel="Cost" format={(v) => usd(v, 5)}>
          {costData.length ? <RankedBars data={costData} format={(v) => usd(v, 5)} /> : <p className="py-10 text-center text-xs text-text-secondary">No model calls in this batch.</p>}
        </ChartCard>
        <ChartCard title="Tokens per letter" description="Input + output, letters that reached the model" data={tokenData} valueLabel="Tokens" format={(v) => compact(v)}>
          {tokenData.length ? <RankedBars data={tokenData} format={(v) => compact(v)} /> : <p className="py-10 text-center text-xs text-text-secondary">No model calls in this batch.</p>}
        </ChartCard>
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-5">
        <div className="min-w-0 xl:col-span-2">
          <ChartCard title="LLM cost per batch" description="Recent batches, oldest to newest" data={history} valueLabel="Cost" format={(v) => usd(v)}>
            {history.length > 1 ? (
              <TrendLine data={history} format={(v) => usd(v)} />
            ) : (
              <p className="py-10 text-center text-xs text-text-secondary">A trend appears after two or more batches.</p>
            )}
          </ChartCard>
        </div>
        <Card className="xl:col-span-3">
          <CardHeader>
            <div>
              <CardTitle>Model calls</CardTitle>
              <CardDescription>Gateway log metadata only. Request and response content is never served to the dashboard.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <div className="max-h-[420px] overflow-y-auto">
              <Table>
                <THead>
                  <TR>
                    <TH>Time</TH>
                    <TH>Letter</TH>
                    <TH>Step</TH>
                    <TH>Proposed</TH>
                    <TH>Stop</TH>
                    <TH className="text-right">In / out</TH>
                    <TH className="text-right">Latency</TH>
                    <TH className="text-right">Cost</TH>
                  </TR>
                </THead>
                <TBody>
                  {u.calls.map((c, i) => (
                    <TR key={i}>
                      <TD className="whitespace-nowrap text-xs text-text-secondary">{dateTime(c.ts)}</TD>
                      <TD className="whitespace-nowrap font-mono text-xs">
                        {letters.find((l) => l.correlation_id === c.correlation_id)?.document_id ?? shortId(c.correlation_id)}
                      </TD>
                      <TD className="tabular">{c.step}</TD>
                      <TD className="text-xs">{c.tool_calls.map((t) => TOOL_LABELS[t] ?? t).join(", ") || "—"}</TD>
                      <TD className="whitespace-nowrap text-xs text-text-secondary">{humanize(c.stop_reason)}</TD>
                      <TD className="whitespace-nowrap text-right tabular">
                        {c.usage?.input_tokens ?? 0} / {c.usage?.output_tokens ?? 0}
                      </TD>
                      <TD className="text-right tabular">{c.latency_ms} ms</TD>
                      <TD className="text-right tabular">{usd(c.cost_usd, 6)}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </section>
    </>
  );
}
