import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/utils";

export function StatTile({
  label,
  value,
  sub,
  icon: Icon,
  tone = "neutral",
}: {
  label: string;
  value: string;
  sub?: string;
  icon?: LucideIcon;
  tone?: "neutral" | "good" | "critical" | "warning";
}) {
  return (
    <div className="rounded-xl border border-border bg-surface px-4 py-3.5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-medium text-text-secondary">{label}</p>
        {Icon ? (
          <Icon
            aria-hidden
            className={cn(
              "size-4",
              tone === "good" && "text-good-text",
              tone === "critical" && "text-critical-text",
              tone === "warning" && "text-warning-text",
              tone === "neutral" && "text-text-muted",
            )}
          />
        ) : null}
      </div>
      <p className="mt-2 text-2xl font-semibold tracking-tight text-text">{value}</p>
      {sub ? <p className="mt-0.5 text-xs text-text-muted">{sub}</p> : null}
    </div>
  );
}
