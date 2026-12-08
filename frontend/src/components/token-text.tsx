import { Lock } from "lucide-react";
import { Fragment } from "react";
import { cn } from "@/lib/utils";

// System tokens are [[TYPE_N_nonce]] (8 hex chars, random per document); legacy [[TYPE_N]] is still shown.
const TOKEN = /(\[\[[A-Z_]+_\d+(?:_[0-9a-f]{8})?\]\])/g;

/** A PHI token rendered as a chip. The value behind it is never available to the UI. */
export function TokenChip({ token, className }: { token: string; className?: string }) {
  // The nonce only makes tokens unguessable; the chip shows the readable part.
  const label = token.replace(/^\[\[|\]\]$/g, "").replace(/_[0-9a-f]{8}$/, "");
  return (
    <span
      title="Tokenized identifier. The real value stays in the encrypted vault and is released only to policy-approved tools."
      className={cn(
        "inline-flex items-center gap-1 rounded border border-[var(--token-border)] bg-[var(--token-bg)] px-1.5 py-px align-baseline font-mono text-[0.75em] font-medium text-[var(--token-text)]",
        className,
      )}
    >
      <Lock className="size-3" aria-hidden />
      {label}
    </span>
  );
}

/** Renders text, replacing [[TOKEN_n]] occurrences with token chips. */
export function TokenizedText({ text, className }: { text: string; className?: string }) {
  const parts = text.split(TOKEN);
  return (
    <span className={className}>
      {parts.map((part, i) =>
        TOKEN.test(part) ? <TokenChip key={i} token={part} /> : <Fragment key={i}>{part}</Fragment>,
      )}
    </span>
  );
}
