"use client";

import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCheck, Eye } from "lucide-react";
import { api, type ReviewItem } from "@/lib/api";
import { dateTime, humanize, reviewReason } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { DocStatusBadge } from "@/components/badges";
import { DocumentDrawer } from "@/components/document-drawer";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

function ReviewCard({ item, onOpen }: { item: ReviewItem; onOpen: () => void }) {
  const client = useQueryClient();
  const [confirming, setConfirming] = React.useState(false);
  const ack = useMutation({
    mutationFn: () => api.acknowledge(item.correlation_id),
    onSuccess: () => {
      setConfirming(false);
      client.invalidateQueries({ queryKey: ["review-queue"] });
    },
  });

  return (
    <Card className="p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-text-secondary">{item.document_id}</span>
            <DocStatusBadge status={item.status} />
            {item.acknowledged ? (
              <Badge tone="good">
                <CheckCheck aria-hidden /> Acknowledged
              </Badge>
            ) : (
              <Badge tone="warning">Open</Badge>
            )}
          </div>
          <p className="mt-2 text-sm font-medium text-text">{reviewReason(item.human_review_reason)}</p>
          <p className="mt-0.5 text-xs text-text-secondary">
            {humanize(item.category)} · SOP {item.sop_id ?? "—"} · queue {item.work_queue ?? "Human Review"}
            {item.billed_amount != null ? ` · billed $${item.billed_amount.toLocaleString("en-US", { minimumFractionDigits: 2 })}` : ""}
            {item.carc ? ` · CARC ${item.carc}` : ""}
          </p>
          <p className="mt-1 text-xs text-text-muted">Batch started {dateTime(item.batch_started_at)}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={onOpen}>
            <Eye /> Details
          </Button>
          {!item.acknowledged ? (
            confirming ? (
              <>
                <Button size="sm" onClick={() => ack.mutate()} disabled={ack.isPending}>
                  Confirm acknowledge
                </Button>
                <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
                  Cancel
                </Button>
              </>
            ) : (
              <Button size="sm" variant="outline" onClick={() => setConfirming(true)}>
                Acknowledge
              </Button>
            )
          ) : null}
        </div>
      </div>
      {ack.error ? <p className="mt-2 text-xs text-critical-text">Could not acknowledge: {String(ack.error)}</p> : null}
    </Card>
  );
}

export default function ReviewPage() {
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["review-queue"], queryFn: api.reviewQueue, refetchInterval: 15_000 });
  const [show, setShow] = React.useState<"open" | "all">("open");
  const [selected, setSelected] = React.useState<string | null>(null);
  const items = (data?.items ?? []).filter((i) => show === "all" || !i.acknowledged);

  return (
    <>
      <PageHeader
        title="Human review queue"
        description="Letters escalated by the agent under an SOP, or failed closed by the platform (unreadable, possible PHI, budget, guard blocks). Identifiers stay tokenized here; reviewers resolve them in the source system."
        actions={
          <div className="flex gap-1" role="group" aria-label="Show">
            {(["open", "all"] as const).map((v) => (
              <button
                key={v}
                onClick={() => setShow(v)}
                aria-pressed={show === v}
                className={`h-8 rounded-md px-3 text-xs font-medium ${show === v ? "bg-accent-soft text-accent" : "text-text-secondary hover:bg-surface-muted"}`}
              >
                {v === "open" ? `Open (${data?.open ?? 0})` : `All (${data?.items.length ?? 0})`}
              </button>
            ))}
          </div>
        }
      />
      {isLoading ? <LoadingBlock rows={4} /> : null}
      {error ? <ErrorState error={error} onRetry={() => refetch()} /> : null}
      {data && !items.length ? (
        <EmptyState title={show === "open" ? "No open review items" : "Nothing has been escalated yet"} />
      ) : null}
      <div className="space-y-3">
        {items.map((item) => (
          <ReviewCard key={item.correlation_id} item={item} onOpen={() => setSelected(item.correlation_id)} />
        ))}
      </div>
      <DocumentDrawer correlationId={selected} onClose={() => setSelected(null)} />
    </>
  );
}
