import { AlertTriangle, Inbox, PlugZap } from "lucide-react";
import { ApiError, apiBase } from "@/lib/api";
import { Skeleton } from "@/components/ui/skeleton";

export function LoadingBlock({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-3" role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  );
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border px-6 py-14 text-center">
      <Inbox className="mb-3 size-6 text-text-muted" aria-hidden />
      <p className="text-sm font-medium text-text">{title}</p>
      {hint ? <p className="mt-1 max-w-md text-xs text-text-secondary">{hint}</p> : null}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const offline = !(error instanceof ApiError);
  return (
    <div role="alert" className="flex items-start gap-3 rounded-xl border border-critical/40 bg-critical/5 px-4 py-3">
      {offline ? (
        <PlugZap className="mt-0.5 size-4 shrink-0 text-critical-text" aria-hidden />
      ) : (
        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-critical-text" aria-hidden />
      )}
      <div className="min-w-0 flex-1 text-sm">
        <p className="font-medium text-text">{offline ? "Mini-Forge API is not reachable" : "The API returned an error"}</p>
        <p className="mt-0.5 text-xs text-text-secondary">
          {offline
            ? `Start it with: backend/.venv/bin/python serve_api.py (expected at ${apiBase()}). No placeholder data is shown.`
            : `${(error as ApiError).status} · ${(error as ApiError).code}`}
        </p>
      </div>
      {onRetry ? (
        <button onClick={onRetry} className="text-xs font-medium text-accent hover:underline">
          Retry
        </button>
      ) : null}
    </div>
  );
}
