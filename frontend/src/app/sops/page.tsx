"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, BadgeCheck, BookOpen, CircleSlash } from "lucide-react";
import { api, type Sop } from "@/lib/api";
import { humanize } from "@/lib/format";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/app-shell";
import { ErrorState, LoadingBlock } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

function StatusBadge({ sop }: { sop: Sop }) {
  return sop.indexed ? (
    <Badge tone="good">
      <BadgeCheck aria-hidden /> Approved · indexed
    </Badge>
  ) : (
    <Badge tone="critical">
      <CircleSlash aria-hidden /> {sop.status ? humanize(sop.status) : "No status"} · not indexed
    </Badge>
  );
}

export default function SopsPage() {
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["sops"], queryFn: api.sops });
  const [selectedId, setSelectedId] = React.useState<string | null>(null);

  if (isLoading) return <LoadingBlock rows={6} />;
  if (error) return <ErrorState error={error} onRetry={() => refetch()} />;
  const sops = data!.sops;
  const selected = sops.find((s) => s.sop_id === selectedId) ?? sops[0];
  const denial = sops.filter((s) => s.indexed && s.kind === "denial");

  return (
    <>
      <PageHeader
        title="SOP library"
        description="Only SOPs whose front matter says status: approved are indexed for search_sop and accepted by the policy engine. Anything else is shown here for reference but can never drive an action."
      />

      <section className="grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <CardTitle>Documents</CardTitle>
              <CardDescription>
                {sops.filter((s) => s.indexed).length} approved and indexed · {sops.filter((s) => !s.indexed).length} excluded
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-2">
            {sops.map((s) => (
              <button
                key={s.sop_id}
                onClick={() => setSelectedId(s.sop_id)}
                aria-pressed={selected?.sop_id === s.sop_id}
                className={cn(
                  "w-full rounded-lg border px-3 py-2.5 text-left transition-colors",
                  selected?.sop_id === s.sop_id ? "border-accent bg-accent-soft" : "border-border hover:bg-surface-muted",
                )}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-text-secondary">{s.sop_id}</span>
                  <StatusBadge sop={s} />
                </div>
                <p className="mt-1 text-sm text-text">{s.title.replace(/^SOP-\d+\s*(\(.*?\))?:?\s*/, "") || s.sop_id}</p>
                <p className="mt-0.5 text-xs text-text-muted">
                  {s.kind === "general" ? "General rules" : s.category ? humanize(s.category) : humanize(s.exclusion_reason)}
                  {s.carc ? ` · CARC ${s.carc}` : ""}
                </p>
              </button>
            ))}
          </CardContent>
        </Card>

        <Card className="xl:col-span-3">
          {selected ? (
            <>
              <CardHeader>
                <div className="min-w-0">
                  <CardTitle className="flex items-center gap-2">
                    <BookOpen className="size-4 text-accent" aria-hidden />
                    {selected.sop_id}
                  </CardTitle>
                  <CardDescription>
                    Owner {selected.owner ?? "—"} · last reviewed {selected.last_reviewed ?? "—"}
                  </CardDescription>
                </div>
                <StatusBadge sop={selected} />
              </CardHeader>
              <CardContent>
                {!selected.indexed ? (
                  <div role="note" className="mb-3 flex items-start gap-2 rounded-lg border border-critical/40 bg-critical/5 px-3 py-2 text-xs text-text">
                    <AlertTriangle className="mt-0.5 size-4 shrink-0 text-critical-text" aria-hidden />
                    Not indexed ({humanize(selected.exclusion_reason)}). The agent cannot retrieve it and the policy engine rejects
                    any action that cites it.
                  </div>
                ) : null}
                {selected.indexed && selected.kind === "denial" ? (
                  <dl className="mb-4 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                    {[
                      ["Category", humanize(selected.category)],
                      ["CARC", selected.carc ?? "—"],
                      ["Action", humanize(selected.action)],
                      ["Work queue", selected.work_queue ?? "—"],
                    ].map(([k, v]) => (
                      <div key={k}>
                        <dt className="text-text-muted">{k}</dt>
                        <dd className="mt-0.5 text-sm text-text">{v}</dd>
                      </div>
                    ))}
                  </dl>
                ) : null}
                <pre className="max-h-[520px] overflow-auto whitespace-pre-wrap rounded-lg border border-border bg-background p-4 font-sans text-sm leading-relaxed text-text">
                  {selected.body}
                </pre>
              </CardContent>
            </>
          ) : null}
        </Card>
      </section>

      <Card className="mt-4">
        <CardHeader>
          <div>
            <CardTitle>Denial mapping</CardTitle>
            <CardDescription>
              Derived from the approved SOP files only. The policy engine checks every routed action against this mapping.
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <THead>
              <TR>
                <TH>CARC</TH>
                <TH>Category</TH>
                <TH>SOP</TH>
                <TH>Action</TH>
                <TH>Work queue</TH>
              </TR>
            </THead>
            <TBody>
              {denial.map((s) => (
                <TR key={s.sop_id}>
                  <TD className="tabular">{s.carc ?? "—"}</TD>
                  <TD>{humanize(s.category)}</TD>
                  <TD className="whitespace-nowrap font-mono text-xs">{s.sop_id}</TD>
                  <TD className="text-text-secondary">{humanize(s.action)}</TD>
                  <TD className="text-text-secondary">{s.work_queue ?? "—"}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </>
  );
}
