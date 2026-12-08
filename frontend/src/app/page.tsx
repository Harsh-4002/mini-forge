"use client";

import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  Ban,
  Bot,
  CircleDollarSign,
  ClipboardCheck,
  FileStack,
  ScanSearch,
  ShieldAlert,
  ShieldX,
} from "lucide-react";
import { api } from "@/lib/api";
import { dateTime, humanize, pct, shortId, usd } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { ChartCard, RankedBars, TrendLine } from "@/components/charts";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states";
import { StatTile } from "@/components/stat-tile";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export default function OverviewPage() {
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["overview"], queryFn: api.overview, refetchInterval: 15_000 });

  if (isLoading) return <LoadingBlock rows={6} />;
  if (error) return <ErrorState error={error} onRetry={() => refetch()} />;
  const latest = data?.latest_batch;

  if (!latest)
    return (
      <>
        <PageHeader title="Operations overview" />
        <EmptyState
          title="No batches have been processed yet"
          hint="Run backend/.venv/bin/python run.py --input documents/ to process the letters; results appear here automatically."
        />
      </>
    );

  const k = latest.kpis;
  const scan = latest.leak_scan;
  const categories = Object.entries(latest.categories).map(([label, value]) => ({ label: humanize(label), value }));
  const queues = Object.entries(latest.work_queues).map(([label, value]) => ({ label, value }));
  const history = [...(data?.recent_batches ?? [])]
    .reverse()
    .map((b) => ({ label: dateTime(b.started_at), value: b.summary.cost_usd }));

  return (
    <>
      <PageHeader
        title="Operations overview"
        description={`Latest batch ${shortId(latest.batch_id)} · ${latest.model} · finished ${dateTime(latest.finished_at)}`}
        actions={
          <Link href="/documents" className="text-sm font-medium text-accent hover:underline">
            View document results →
          </Link>
        }
      />

      <section aria-label="Operations" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Letters processed" value={String(k.letters)} sub={`${latest.summary.completed} completed · ${k.fail_closed} fail-closed`} icon={FileStack} />
        <StatTile label="Auto-routed" value={pct(k.auto_routed_pct)} sub="Final action: route to work queue" icon={Bot} />
        <StatTile label="Human review" value={pct(k.human_review_pct)} sub={`${latest.summary.human_review} letters flagged`} icon={ClipboardCheck} />
        <StatTile
          label="Policy denials"
          value={String(k.policy_denials)}
          sub="Tool calls blocked by the policy engine"
          icon={Ban}
          tone={k.policy_denials ? "warning" : "neutral"}
        />
      </section>

      <section aria-label="Safety and cost" className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile
          label="Fail-closed at PHI gate"
          value={String(k.fail_closed)}
          sub="Never sent to the model; flagged for review"
          icon={ShieldAlert}
          tone={k.fail_closed ? "warning" : "neutral"}
        />
        <StatTile
          label="Outbound requests blocked"
          value={String(k.outbound_blocked)}
          sub={`${k.security_signals} security signal${k.security_signals === 1 ? "" : "s"} raised`}
          icon={ShieldX}
          tone={k.outbound_blocked ? "critical" : "neutral"}
        />
        <StatTile
          label="Leak scan (model requests)"
          value={scan ? `${scan.detections_model_requests} detected` : "Not run"}
          sub={
            scan
              ? `${scan.requests_scanned} requests scanned · self-test ${scan.self_test_passed ? "passed" : "FAILED"}`
              : "Run evaluate.py to scan this batch"
          }
          icon={ScanSearch}
          tone={!scan ? "neutral" : scan.total_detections || !scan.self_test_passed ? "critical" : "good"}
        />
        <StatTile label="LLM cost (batch)" value={usd(k.cost_usd)} sub={`${usd(k.avg_cost_usd, 5)} per letter`} icon={CircleDollarSign} />
      </section>
      {scan ? <p className="mt-2 text-xs text-text-muted">{scan.disclaimer}</p> : null}

      <section className="mt-6 grid gap-4 xl:grid-cols-2">
        <ChartCard title="Letters by denial category" description="Latest batch, final classification" data={categories} valueLabel="Letters" format={(v) => String(v)}>
          <RankedBars data={categories} format={(v) => String(v)} />
        </ChartCard>
        <ChartCard title="Letters by work queue" description="Destination of each letter's final action" data={queues} valueLabel="Letters" format={(v) => String(v)}>
          <RankedBars data={queues} format={(v) => String(v)} />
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
              <CardTitle>Recent batches</CardTitle>
              <CardDescription>Most recent first</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <THead>
                <TR>
                  <TH>Batch</TH>
                  <TH>Model</TH>
                  <TH>Started</TH>
                  <TH className="text-right">Letters</TH>
                  <TH className="text-right">Review</TH>
                  <TH className="text-right">Denials</TH>
                  <TH className="text-right">Cost</TH>
                </TR>
              </THead>
              <TBody>
                {data!.recent_batches.map((b) => (
                  <TR key={b.batch_id}>
                    <TD className="whitespace-nowrap font-mono text-xs">{shortId(b.batch_id)}</TD>
                    <TD className="whitespace-nowrap text-text-secondary">{b.model}</TD>
                    <TD className="whitespace-nowrap text-text-secondary">{dateTime(b.started_at)}</TD>
                    <TD className="text-right tabular">{b.summary.documents}</TD>
                    <TD className="text-right tabular">{b.summary.human_review}</TD>
                    <TD className="text-right tabular">{b.summary.policy_denials}</TD>
                    <TD className="text-right tabular">{usd(b.summary.cost_usd)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>
      </section>
    </>
  );
}
