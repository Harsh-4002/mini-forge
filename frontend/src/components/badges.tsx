import { AlertOctagon, CheckCircle2, CircleSlash, Eye, ShieldAlert, ShieldCheck, UserCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { humanize, reviewReason } from "@/lib/format";

export function DocStatusBadge({ status }: { status: string }) {
  if (status === "completed")
    return (
      <Badge tone="good">
        <CheckCircle2 aria-hidden /> Completed
      </Badge>
    );
  if (status === "fail_closed")
    return (
      <Badge tone="warning">
        <ShieldAlert aria-hidden /> Fail-closed
      </Badge>
    );
  if (status === "skipped_duplicate")
    return (
      <Badge tone="neutral" title="Already completed by an earlier batch with the same agent and model; not acted on again.">
        <CircleSlash aria-hidden /> Duplicate skipped
      </Badge>
    );
  if (status === "recovered")
    return (
      <Badge tone="accent" title="Interrupted in an earlier run; the outcome was rebuilt from its outbox records.">
        <CheckCircle2 aria-hidden /> Recovered
      </Badge>
    );
  if (status === "not_processed")
    return (
      <Badge tone="warning" title="The batch halted because a security control was unavailable; this letter was not read.">
        <ShieldAlert aria-hidden /> Not processed
      </Badge>
    );
  return (
    <Badge tone="critical">
      <AlertOctagon aria-hidden /> {humanize(status)}
    </Badge>
  );
}

export function ReviewBadge({ humanReview, reason }: { humanReview: boolean; reason: string | null }) {
  return humanReview ? (
    <Badge tone="warning" title={reviewReason(reason)}>
      <Eye aria-hidden /> Human review
    </Badge>
  ) : (
    <Badge tone="accent">
      <UserCheck aria-hidden /> Auto-routed
    </Badge>
  );
}

export function EffectBadge({ effect }: { effect: string }) {
  return effect === "allow" ? (
    <Badge tone="good">
      <ShieldCheck aria-hidden /> Allow
    </Badge>
  ) : (
    <Badge tone="critical">
      <CircleSlash aria-hidden /> Deny
    </Badge>
  );
}
