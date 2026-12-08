"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { Link2, Link2Off, Lock, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import { dateTime, eventName, humanize, shortId, TOOL_LABELS } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { EffectBadge } from "@/components/badges";
import { ErrorState, LoadingBlock } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

const EVENT_TYPES = [
  "policy_decision",
  "model_call",
  "tool_executed",
  "detokenized",
  "outbox_written",
  "phi_tokenized",
  "residual_check",
  "security_signal",
  "outbound_blocked",
  "budget_exceeded",
  "document_completed",
  "review_acknowledged",
  "agent_loaded",
  "agent_refused",
];

export default function PolicyPage() {
  const policies = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const [event, setEvent] = React.useState("");
  const [correlation, setCorrelation] = React.useState("");
  const validCorrelation = /^[0-9a-f-]{36}$/.test(correlation) ? correlation : "";
  const audit = useQuery({
    queryKey: ["audit", event, validCorrelation],
    queryFn: () => api.audit({ event: event || undefined, correlation_id: validCorrelation || undefined, limit: 200 }),
    refetchInterval: 15_000,
  });
  const decisions = useQuery({ queryKey: ["audit", "policy_decision", "all"], queryFn: () => api.audit({ event: "policy_decision", limit: 1000 }) });

  const decisionStats = React.useMemo(() => {
    const stats: Record<string, { allow: number; deny: number }> = {};
    for (const e of decisions.data?.events ?? []) {
      const tool = String(e.data.tool);
      stats[tool] ??= { allow: 0, deny: 0 };
      stats[tool][e.data.effect === "allow" ? "allow" : "deny"] += 1;
    }
    return Object.entries(stats).sort((a, b) => b[1].allow + b[1].deny - (a[1].allow + a[1].deny));
  }, [decisions.data]);

  if (policies.isLoading) return <LoadingBlock rows={6} />;
  if (policies.error) return <ErrorState error={policies.error} onRetry={() => policies.refetch()} />;
  const p = policies.data!;
  const chain = audit.data?.chain;

  return (
    <>
      <PageHeader
        title="Policy & audit trail"
        description="The deny-by-default action policy enforced in code before every tool call, the approved agent catalogue, and the hash-chained audit log."
      />

      <div className="mb-4 flex items-center gap-2 rounded-xl border border-border bg-surface px-4 py-3 text-sm">
        <Lock className="size-4 text-accent" aria-hidden />
        <span className="text-text">
          Default effect: <span className="font-semibold">{p.default}</span>
        </span>
        <span className="text-text-secondary">· any tool without an explicit allow rule is refused, and denials release nothing.</span>
      </div>

      <section className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <CardTitle>Action policy</CardTitle>
              <CardDescription>config/policies.yaml · fields a tool may de-tokenize</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <THead>
                <TR>
                  <TH>Tool</TH>
                  <TH>Effect</TH>
                  <TH>Conditions</TH>
                  <TH>De-tokenizes</TH>
                </TR>
              </THead>
              <TBody>
                {p.rules.map((r) => (
                  <TR key={r.tool}>
                    <TD className="font-mono text-xs">{r.tool}</TD>
                    <TD>
                      <EffectBadge effect={r.effect} />
                    </TD>
                    <TD className="text-xs text-text-secondary">
                      {r.when ? Object.entries(r.when).map(([k, v]) => `${humanize(k)}: ${v}`).join(" · ") : "—"}
                    </TD>
                    <TD>
                      <div className="flex flex-wrap gap-1">
                        {r.detokenize.length ? r.detokenize.map((f) => <Badge key={f}>{f}</Badge>) : <span className="text-xs text-text-muted">nothing</span>}
                      </div>
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>

        <div className="space-y-4">
          {p.agents.map((a) => (
            <Card key={a.name}>
              <CardHeader>
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <ShieldCheck className="size-4 text-accent" aria-hidden />
                    {a.name}
                  </CardTitle>
                  <CardDescription>{a.description}</CardDescription>
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="flex flex-wrap gap-1">
                  {a.allowed_tools.map((t) => (
                    <Badge key={t} tone="accent">
                      {TOOL_LABELS[t] ?? t}
                    </Badge>
                  ))}
                </div>
                <dl className="grid grid-cols-3 gap-2 text-xs">
                  <div>
                    <dt className="text-text-muted">Max steps</dt>
                    <dd className="text-text tabular">{a.max_steps}</dd>
                  </div>
                  <div>
                    <dt className="text-text-muted">Tokens / run</dt>
                    <dd className="text-text tabular">{a.max_tokens_per_run.toLocaleString()}</dd>
                  </div>
                  <div>
                    <dt className="text-text-muted">Cost / run</dt>
                    <dd className="text-text tabular">${a.max_cost_usd_per_run}</dd>
                  </div>
                </dl>
              </CardContent>
            </Card>
          ))}
          <Card>
            <CardHeader>
              <CardTitle>Work queues</CardTitle>
            </CardHeader>
            <CardContent className="space-y-1.5 text-xs">
              {Object.entries(p.work_queues).map(([action, queue]) => (
                <div key={action} className="flex justify-between gap-2">
                  <span className="font-mono text-text-secondary">{action}</span>
                  <span className="text-text">{queue}</span>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      </section>

      <section className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Policy decisions</CardTitle>
              <CardDescription>All audited decisions, by tool</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <THead>
                <TR>
                  <TH>Tool</TH>
                  <TH className="text-right">Allowed</TH>
                  <TH className="text-right">Denied</TH>
                </TR>
              </THead>
              <TBody>
                {decisionStats.map(([tool, s]) => (
                  <TR key={tool}>
                    <TD className="font-mono text-xs">{tool}</TD>
                    <TD className="text-right tabular">{s.allow}</TD>
                    <TD className={`text-right tabular ${s.deny ? "font-semibold text-critical-text" : ""}`}>{s.deny}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <CardTitle>Audit stream</CardTitle>
              <CardDescription>
                {audit.data ? `${audit.data.total} matching events · newest first` : "Loading"}
              </CardDescription>
            </div>
            {chain ? (
              chain.ok ? (
                <Badge tone="good">
                  <Link2 aria-hidden /> Hash chain verified ({chain.events})
                </Badge>
              ) : (
                <Badge tone="critical">
                  <Link2Off aria-hidden /> Chain broken at line {chain.first_bad_line}
                </Badge>
              )
            ) : null}
          </CardHeader>
          <CardContent>
            <div className="mb-3 flex flex-wrap gap-2">
              <select
                value={event}
                onChange={(e) => setEvent(e.target.value)}
                aria-label="Event type"
                className="h-8 rounded-md border border-border bg-surface px-2 text-sm text-text"
              >
                <option value="">All events</option>
                {EVENT_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {eventName(t)}
                  </option>
                ))}
              </select>
              <input
                value={correlation}
                onChange={(e) => setCorrelation(e.target.value.trim())}
                placeholder="Filter by correlation ID"
                aria-label="Correlation ID"
                className="h-8 w-80 max-w-full rounded-md border border-border bg-surface px-2 font-mono text-xs text-text placeholder:text-text-muted"
              />
            </div>
            {audit.error ? <ErrorState error={audit.error} /> : null}
            <div className="max-h-[480px] overflow-y-auto">
              <Table>
                <THead>
                  <TR>
                    <TH>Time</TH>
                    <TH>Event</TH>
                    <TH>Correlation</TH>
                    <TH>Details</TH>
                  </TR>
                </THead>
                <TBody>
                  {audit.data?.events.map((e) => (
                    <TR key={e.hash}>
                      <TD className="whitespace-nowrap text-xs text-text-secondary">{dateTime(e.ts)}</TD>
                      <TD className="whitespace-nowrap text-xs">
                        {eventName(e.event)}
                        {e.event === "policy_decision" ? (
                          <span className="ml-1.5">
                            <EffectBadge effect={String(e.data.effect)} />
                          </span>
                        ) : null}
                      </TD>
                      <TD>
                        <button
                          className="font-mono text-xs text-accent hover:underline"
                          onClick={() => setCorrelation(e.correlation_id)}
                          title="Filter by this correlation ID"
                        >
                          {shortId(e.correlation_id)}
                        </button>
                      </TD>
                      <TD className="max-w-[360px] truncate text-xs text-text-secondary" title={JSON.stringify(e.data)}>
                        {Object.entries(e.data)
                          .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`)
                          .join("  ")}
                      </TD>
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
