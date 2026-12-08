// Meter: one ratio against a limit (dataviz "meter" form). The track is a lighter step of the same hue;
// the fill turns to the warning/critical status colour near the limit, always with a text figure beside it.
import { cn } from "@/lib/utils";

export function Meter({
  label,
  value,
  limit,
  format,
}: {
  label: string;
  value: number;
  limit: number;
  format: (v: number) => string;
}) {
  const ratio = limit > 0 ? Math.min(value / limit, 1) : 0;
  const pctText = `${(100 * (limit > 0 ? value / limit : 0)).toLocaleString("en-US", { maximumFractionDigits: 1 })}%`;
  const tone = ratio >= 0.9 ? "critical" : ratio >= 0.7 ? "warning" : "ok";
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3 text-xs">
        <span className="text-text-secondary">{label}</span>
        <span className="tabular text-text">
          {format(value)} <span className="text-text-muted">of {format(limit)} · {pctText}</span>
        </span>
      </div>
      <div
        className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-accent-soft"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={limit}
        aria-valuenow={value}
        aria-valuetext={`${format(value)} of ${format(limit)}`}
      >
        <div
          className={cn(
            "h-full rounded-full",
            tone === "ok" && "bg-[var(--series-1)]",
            tone === "warning" && "bg-warning",
            tone === "critical" && "bg-critical",
          )}
          style={{ width: `${Math.max(ratio * 100, value > 0 ? 1 : 0)}%` }}
        />
      </div>
    </div>
  );
}
