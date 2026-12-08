"use client";

import * as React from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Loader2, Play, Upload, XCircle } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { dateTime, humanize, shortId, usd } from "@/lib/format";
import { PageHeader } from "@/components/app-shell";
import { DocumentDrawer } from "@/components/document-drawer";
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

type Provider = "mock" | "anthropic";

function JobBadge({ status }: { status: string }) {
  if (status === "running")
    return (
      <Badge tone="accent">
        <Loader2 className="animate-spin" aria-hidden /> Running
      </Badge>
    );
  if (status === "completed")
    return (
      <Badge tone="good">
        <CheckCircle2 aria-hidden /> Completed
      </Badge>
    );
  return (
    <Badge tone="critical">
      <XCircle aria-hidden /> {humanize(status)}
    </Badge>
  );
}

/** Live (paid) runs need MINIFORGE_API_ALLOW_LIVE (default true) and ANTHROPIC_API_KEY on the server. */
function useLiveEnabled(): boolean {
  const health = useQuery({ queryKey: ["health"], queryFn: api.health });
  return health.data?.live_runs_enabled === true;
}

function useLiveHint(): string {
  const health = useQuery({ queryKey: ["health"], queryFn: api.health });
  const reason = health.data?.live_runs_unavailable;
  if (reason === "no_api_key") return " · add ANTHROPIC_API_KEY to .env and restart the API";
  if (reason === "disabled_on_server") return " · disabled on the server";
  return "";
}

function errorText(error: unknown): string {
  if (error instanceof ApiError) return `${error.status} · ${humanize(error.code)}`;
  return "The API is not reachable.";
}

function StartBatch({ roots }: { roots: string[] }) {
  const client = useQueryClient();
  const [root, setRoot] = React.useState(roots[0] ?? "documents");
  const [subdir, setSubdir] = React.useState("");
  const [provider, setProvider] = React.useState<Provider>("mock");
  const [confirming, setConfirming] = React.useState(false);
  const liveEnabled = useLiveEnabled();
  const liveHint = useLiveHint();
  const validSubdir = subdir === "" || /^[A-Za-z0-9_-]{1,64}$/.test(subdir);

  const start = useMutation({
    mutationFn: () => api.startBatch({ root, subdir: subdir || undefined, provider }),
    onSettled: () => {
      setConfirming(false);
      client.invalidateQueries({ queryKey: ["batches"] });
      client.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Start a batch</CardTitle>
          <CardDescription>
            Letters are read only from approved roots. Every letter runs unattended through the PHI gate, the agent and the
            policy engine.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <label className="text-xs text-text-secondary">
            Input root
            <select
              value={root}
              onChange={(e) => setRoot(e.target.value)}
              className="mt-1 h-9 w-full rounded-md border border-border bg-surface px-2 text-sm text-text"
            >
              {roots.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-text-secondary">
            Sub-folder (optional)
            <input
              value={subdir}
              onChange={(e) => setSubdir(e.target.value.trim())}
              placeholder="e.g. week_49"
              aria-invalid={!validSubdir}
              className="mt-1 h-9 w-full rounded-md border border-border bg-surface px-2 text-sm text-text placeholder:text-text-muted aria-[invalid=true]:border-critical"
            />
          </label>
          <label className="text-xs text-text-secondary">
            Model provider
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as Provider)}
              className="mt-1 h-9 w-full rounded-md border border-border bg-surface px-2 text-sm text-text"
            >
              <option value="mock">Mock (offline)</option>
              <option value="anthropic" disabled={!liveEnabled}>
                Claude Haiku 5.5 (live){liveEnabled ? "" : liveHint}
              </option>
            </select>
          </label>
        </div>
        {!validSubdir ? (
          <p className="text-xs text-critical-text">Use a single folder name: letters, digits, hyphen or underscore.</p>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          {confirming ? (
            <>
              <Button onClick={() => start.mutate()} disabled={start.isPending}>
                {start.isPending ? <Loader2 className="animate-spin" /> : <Play />}
                Confirm: run {root}
                {subdir ? `/${subdir}` : ""} with {provider === "mock" ? "mock" : "Claude Haiku 5.5"}
              </Button>
              <Button variant="ghost" onClick={() => setConfirming(false)}>
                Cancel
              </Button>
            </>
          ) : (
            <Button onClick={() => setConfirming(true)} disabled={!validSubdir}>
              <Play /> Start batch
            </Button>
          )}
          {provider === "anthropic" ? (
            <span className="text-xs text-text-secondary">Live runs cost real money; each letter is capped by the agent's budget.</span>
          ) : null}
        </div>
        {start.data ? (
          <p className="text-xs text-text-secondary">
            Started batch <span className="font-mono">{shortId(start.data.batch_id)}</span>. Status updates below.
          </p>
        ) : null}
        {start.error ? <p className="text-xs text-critical-text">Could not start: {errorText(start.error)}</p> : null}
      </CardContent>
    </Card>
  );
}

function UploadLetter({ onDone }: { onDone: (correlationId: string) => void }) {
  const client = useQueryClient();
  const [file, setFile] = React.useState<File | null>(null);
  const [provider, setProvider] = React.useState<Provider>("mock");
  const liveEnabled = useLiveEnabled();
  const liveHint = useLiveHint();
  const upload = useMutation({
    mutationFn: () => api.uploadLetter(file!, provider),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["batches"] });
      client.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Upload one letter</CardTitle>
          <CardDescription>
            Plain-text (.txt, UTF-8, up to 256 KB). It is stored under a generated name; the file name is never used.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="file"
            accept=".txt,text/plain"
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
              upload.reset();
            }}
            className="max-w-full text-sm text-text-secondary file:mr-3 file:rounded-md file:border file:border-border file:bg-surface-muted file:px-3 file:py-1.5 file:text-sm file:text-text"
            aria-label="Letter file"
          />
          <select
            value={provider}
            onChange={(e) => setProvider(e.target.value as Provider)}
            aria-label="Model provider"
            className="h-9 rounded-md border border-border bg-surface px-2 text-sm text-text"
          >
            <option value="mock">Mock</option>
            <option value="anthropic" disabled={!liveEnabled}>
              Claude Haiku 5.5{liveEnabled ? "" : liveHint}
            </option>
          </select>
          <Button onClick={() => upload.mutate()} disabled={!file || upload.isPending}>
            {upload.isPending ? <Loader2 className="animate-spin" /> : <Upload />} Process letter
          </Button>
        </div>
        {upload.data ? (
          <div className="flex flex-wrap items-center gap-3 text-xs text-text-secondary">
            <span>
              Correlation ID <span className="font-mono text-text">{upload.data.correlation_id}</span>
            </span>
            <Button size="sm" variant="outline" onClick={() => onDone(upload.data!.correlation_id)}>
              View result
            </Button>
          </div>
        ) : null}
        {upload.error ? <p className="text-xs text-critical-text">Rejected: {errorText(upload.error)}</p> : null}
      </CardContent>
    </Card>
  );
}

export default function BatchesPage() {
  const [selected, setSelected] = React.useState<string | null>(null);
  const { data, error, isLoading, refetch } = useQuery({
    queryKey: ["batches"],
    queryFn: api.batches,
    // Poll quickly only while something is running.
    refetchInterval: (q) => (q.state.data?.jobs.some((j) => j.status === "running") ? 2_000 : 15_000),
  });

  return (
    <>
      <PageHeader
        title="Batch processing"
        description="Run the denial-triage agent over a folder of letters or a single uploaded letter. Processing is unattended; outcomes go to work queues, not to a chat."
      />
      {isLoading ? <LoadingBlock rows={4} /> : null}
      {error ? <ErrorState error={error} onRetry={() => refetch()} /> : null}
      {data ? (
        <>
          <div className="grid gap-4 xl:grid-cols-2">
            <StartBatch roots={data.roots} />
            <UploadLetter onDone={setSelected} />
          </div>

          {data.jobs.length ? (
            <Card className="mt-4">
              <CardHeader>
                <div>
                  <CardTitle>Jobs this session</CardTitle>
                  <CardDescription>Started from this dashboard since the API was launched</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                <Table>
                  <THead>
                    <TR>
                      <TH>Batch</TH>
                      <TH>Kind</TH>
                      <TH>Status</TH>
                      <TH>Started</TH>
                      <TH>Finished</TH>
                    </TR>
                  </THead>
                  <TBody>
                    {[...data.jobs].reverse().map((j) => (
                      <TR key={j.batch_id}>
                        <TD className="whitespace-nowrap font-mono text-xs">{shortId(j.batch_id)}</TD>
                        <TD className="text-text-secondary">{humanize(j.kind)}</TD>
                        <TD>
                          <JobBadge status={j.status} />
                          {j.error ? <span className="ml-2 text-xs text-critical-text">{humanize(j.error)}</span> : null}
                        </TD>
                        <TD className="whitespace-nowrap text-text-secondary">{dateTime(j.started_at)}</TD>
                        <TD className="whitespace-nowrap text-text-secondary">{dateTime(j.finished_at)}</TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
              </CardContent>
            </Card>
          ) : null}

          <Card className="mt-4">
            <CardHeader>
              <div>
                <CardTitle>Batch history</CardTitle>
                <CardDescription>Every completed batch, newest first (CLI and dashboard runs)</CardDescription>
              </div>
            </CardHeader>
            <CardContent>
              {data.batches.length ? (
                <Table>
                  <THead>
                    <TR>
                      <TH>Batch</TH>
                      <TH>Model</TH>
                      <TH>Started</TH>
                      <TH className="text-right">Letters</TH>
                      <TH className="text-right">Completed</TH>
                      <TH className="text-right">Fail-closed</TH>
                      <TH className="text-right">Review</TH>
                      <TH className="text-right">Denials</TH>
                      <TH className="text-right">Model calls</TH>
                      <TH className="text-right">Cost</TH>
                      <TH />
                    </TR>
                  </THead>
                  <TBody>
                    {data.batches.map((b) => (
                      <TR key={b.batch_id}>
                        <TD className="whitespace-nowrap font-mono text-xs">{shortId(b.batch_id)}</TD>
                        <TD className="whitespace-nowrap text-text-secondary">{b.model}</TD>
                        <TD className="whitespace-nowrap text-text-secondary">{dateTime(b.started_at)}</TD>
                        <TD className="text-right tabular">{b.summary.documents}</TD>
                        <TD className="text-right tabular">{b.summary.completed}</TD>
                        <TD className="text-right tabular">{b.summary.fail_closed}</TD>
                        <TD className="text-right tabular">{b.summary.human_review}</TD>
                        <TD className="text-right tabular">{b.summary.policy_denials}</TD>
                        <TD className="text-right tabular">{b.summary.model_calls}</TD>
                        <TD className="text-right tabular">{usd(b.summary.cost_usd)}</TD>
                        <TD className="whitespace-nowrap text-right">
                          <Link href={`/documents?batch=${b.batch_id}`} className="text-xs font-medium text-accent hover:underline">
                            Letters →
                          </Link>
                        </TD>
                      </TR>
                    ))}
                  </TBody>
                </Table>
              ) : (
                <EmptyState title="No batches yet" hint="Start one above, or run run.py from the command line." />
              )}
            </CardContent>
          </Card>
        </>
      ) : null}
      <DocumentDrawer correlationId={selected} onClose={() => setSelected(null)} />
    </>
  );
}
