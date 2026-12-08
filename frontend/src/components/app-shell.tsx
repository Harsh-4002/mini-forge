"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  BookOpen,
  ClipboardCheck,
  FlaskConical,
  Gauge,
  PlayCircle,
  FileText,
  LayoutDashboard,
  Moon,
  ScanSearch,
  ShieldHalf,
  Sun,
} from "lucide-react";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useTheme } from "@/components/providers";

const NAV = [
  { href: "/", label: "Operations overview", icon: LayoutDashboard },
  { href: "/batches", label: "Batch processing", icon: PlayCircle },
  { href: "/documents", label: "Document results", icon: FileText },
  { href: "/review", label: "Human review queue", icon: ClipboardCheck },
  { href: "/sops", label: "SOP library", icon: BookOpen },
  { href: "/policy", label: "Policy & audit trail", icon: ShieldHalf },
  { href: "/evaluation", label: "Evaluation & security", icon: FlaskConical },
  { href: "/usage", label: "Model usage & cost", icon: Gauge },
];

function LeakScanChip() {
  // Honest scan status: detections with scope, never a blanket "PHI-safe" claim.
  const { data } = useQuery({ queryKey: ["overview"], queryFn: api.overview, refetchInterval: 15_000 });
  const scan = data?.latest_batch?.leak_scan;
  if (!data?.latest_batch) return null;
  if (!scan)
    return (
      <span
        className="hidden items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs text-text-secondary md:inline-flex"
        title="No evaluation has been run for the latest batch. Run evaluate.py to scan the logged model requests."
      >
        <ScanSearch className="size-3.5" aria-hidden />
        Leak scan: not run
      </span>
    );
  const clean = scan.total_detections === 0 && scan.self_test_passed;
  return (
    <span
      title={`${scan.disclaimer} Scope: every logged model request, model response, audit event and the results file.`}
      className={cn(
        "hidden items-center gap-1.5 rounded-md border px-2 py-1 text-xs md:inline-flex",
        clean ? "border-border text-text-secondary" : "border-critical/50 text-critical-text",
      )}
    >
      <ScanSearch className="size-3.5" aria-hidden />
      Leak scan: {scan.detections_model_requests} detected · {scan.requests_scanned} requests scanned
    </span>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { theme, toggle } = useTheme();
  const health = useQuery({ queryKey: ["health"], queryFn: api.health, refetchInterval: 30_000 });

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-border bg-surface lg:flex">
        <div className="flex h-14 items-center gap-2 border-b border-border px-5">
          <div className="flex size-7 items-center justify-center rounded-md bg-accent text-accent-foreground">
            <Activity className="size-4" aria-hidden />
          </div>
          <div className="leading-tight">
            <p className="text-sm font-semibold text-text">Mini-Forge</p>
            <p className="text-[11px] text-text-muted">Denial triage operations</p>
          </div>
        </div>
        <nav className="flex-1 space-y-0.5 p-3" aria-label="Main">
          {NAV.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors",
                  active ? "bg-accent-soft font-medium text-accent" : "text-text-secondary hover:bg-surface-muted hover:text-text",
                )}
              >
                <Icon className="size-4" aria-hidden />
                {label}
              </Link>
            );
          })}
        </nav>
        <div className="border-t border-border p-4 text-[11px] leading-relaxed text-text-muted">
          Identifiers are shown as tokens. Real values stay in the encrypted vault and reach only policy-approved
          work-queue records.
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-3 border-b border-border bg-background/90 px-4 backdrop-blur sm:px-6">
          <nav className="flex gap-1 overflow-x-auto lg:hidden" aria-label="Main (compact)">
            {NAV.map(({ href, icon: Icon, label }) => (
              <Link key={href} href={href} aria-label={label} className="rounded-md p-2 text-text-secondary hover:bg-surface-muted">
                <Icon className="size-4" aria-hidden />
              </Link>
            ))}
          </nav>
          <span className="rounded-md border border-border px-2 py-1 text-xs text-text-secondary">Local</span>
          {health.data ? (
            <span className="hidden rounded-md border border-border px-2 py-1 text-xs text-text-secondary sm:inline">
              Default provider: {health.data.provider === "mock" ? "mock" : health.data.model} · NER {health.data.ner}
            </span>
          ) : health.isError ? (
            <span className="rounded-md border border-critical/50 px-2 py-1 text-xs text-critical-text">API offline</span>
          ) : null}
          <div className="ml-auto flex items-center gap-2">
            <LeakScanChip />
            <button
              onClick={toggle}
              className="rounded-md p-2 text-text-secondary hover:bg-surface-muted hover:text-text"
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            >
              {theme === "dark" ? <Sun className="size-4" /> : <Moon className="size-4" />}
            </button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6">{children}</main>
      </div>
    </div>
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: string; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-text">{title}</h1>
        {description ? <p className="mt-1 max-w-3xl text-sm text-text-secondary">{description}</p> : null}
      </div>
      {actions}
    </div>
  );
}
