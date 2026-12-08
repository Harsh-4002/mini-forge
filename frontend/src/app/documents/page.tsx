"use client";

import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { dateTime, humanize, shortId, TOOL_LABELS, usd } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { DocStatusBadge, ReviewBadge } from "@/components/badges";
import { DocumentDrawer } from "@/components/document-drawer";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states";
import { Card } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export default function DocumentsPage() {
  const batches = useQuery({ queryKey: ["batches"], queryFn: api.batches });
  const [batch, setBatch] = React.useState("latest");
  // Deep link from Batch processing: /documents?batch=<id> (read once on mount, validated as a UUID).
  React.useEffect(() => {
    const requested = new URLSearchParams(window.location.search).get("batch");
    if (requested && /^[0-9a-f-]{36}$/.test(requested)) setBatch(requested);
  }, []);
  const [filter, setFilter] = React.useState<"all" | "review" | "auto" | "denied">("all");
  const [selected, setSelected] = React.useState<string | null>(null);
  const docs = useQuery({ queryKey: ["documents", batch], queryFn: () => api.documents(batch) });

  const rows = (docs.data?.documents ?? []).filter((d) =>
    filter === "all" ? true : filter === "review" ? d.human_review : filter === "auto" ? !d.human_review : d.policy_denials > 0,
  );

  return (
    <>
      <PageHeader
        title="Document results"
        description="Every letter in a batch with its final action, SOP grounding, policy denials and cost. Select a letter for its full timeline."
      />
      <div className="mb-4 flex flex-wrap items-center gap-3">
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
        <div className="flex gap-1" role="group" aria-label="Filter">
          {(["all", "auto", "review", "denied"] as const).map((f) => (
            <button
              key={f}
              onClick={() => setFilter(f)}
              aria-pressed={filter === f}
              className={`h-8 rounded-md px-3 text-xs font-medium ${filter === f ? "bg-accent-soft text-accent" : "text-text-secondary hover:bg-surface-muted"}`}
            >
              {{ all: "All", auto: "Auto-routed", review: "Human review", denied: "With denials" }[f]}
            </button>
          ))}
        </div>
      </div>

      {docs.isLoading ? <LoadingBlock rows={8} /> : null}
      {docs.error ? <ErrorState error={docs.error} onRetry={() => docs.refetch()} /> : null}
      {docs.data && !rows.length ? <EmptyState title="No letters match this filter" /> : null}
      {docs.data && rows.length ? (
        <Card>
          <Table>
            <THead>
              <TR>
                <TH>Letter</TH>
                <TH>Status</TH>
                <TH>Category</TH>
                <TH>Action</TH>
                <TH>SOP</TH>
                <TH>Work queue</TH>
                <TH>Outcome</TH>
                <TH>Tools</TH>
                <TH className="text-right">Denials</TH>
                <TH className="text-right">Cost</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((d) => (
                <TR
                  key={d.correlation_id}
                  tabIndex={0}
                  onClick={() => setSelected(d.correlation_id)}
                  onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && setSelected(d.correlation_id)}
                  className="cursor-pointer hover:bg-surface-muted focus-visible:bg-surface-muted"
                  aria-label={`Open ${d.document_id}`}
                >
                  <TD className="whitespace-nowrap font-mono text-xs">{d.document_id}</TD>
                  <TD>
                    <DocStatusBadge status={d.status} />
                  </TD>
                  <TD>{humanize(d.category)}</TD>
                  <TD className="text-text-secondary">{humanize(d.action)}</TD>
                  <TD className="whitespace-nowrap text-text-secondary">{d.sop_id ?? "—"}</TD>
                  <TD className="text-text-secondary">{d.work_queue ?? "—"}</TD>
                  <TD>
                    <ReviewBadge humanReview={d.human_review} reason={d.human_review_reason} />
                  </TD>
                  <TD className="text-xs text-text-secondary">
                    {d.executed_tools.filter((t) => t !== "search_sop").map((t) => TOOL_LABELS[t] ?? t).join(" → ") || "—"}
                  </TD>
                  <TD className="text-right tabular">{d.policy_denials}</TD>
                  <TD className="text-right tabular">{usd(d.cost_usd, 5)}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </Card>
      ) : null}
      <DocumentDrawer correlationId={selected} onClose={() => setSelected(null)} />
    </>
  );
}
