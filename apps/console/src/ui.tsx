import { useEffect, useState, type ReactNode } from "react";
import { Link } from "@tanstack/react-router";
import * as Dialog from "@radix-ui/react-dialog";
import { ApiError, shortHash } from "./lib";

export function Mark({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <rect width="32" height="32" rx="5" fill="var(--ink)" />
      <path
        d="M7 26V14a9 9 0 0 1 18 0v12"
        fill="none"
        stroke="var(--bg)"
        strokeWidth="2.4"
        strokeLinecap="square"
      />
      <path d="M12 26v-7a4 4 0 0 1 8 0v7" fill="var(--accent)" />
      <path d="M5 26h22" stroke="var(--bg)" strokeWidth="2.4" strokeLinecap="square" />
    </svg>
  );
}

type Tone = "ok" | "warn" | "bad" | "neutral" | "accent";
const TONE: Record<Tone, string> = {
  ok: "text-ok border-ok",
  warn: "text-warn border-warn",
  bad: "text-bad border-bad",
  neutral: "text-muted border-line",
  accent: "text-accent border-accent",
};
const ICON: Record<Tone, string> = { ok: "✓", warn: "•", bad: "✕", neutral: "–", accent: "◆" };
/** Status is always an icon plus a word, never colour alone. */
export function Chip({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center gap-1 border rounded px-2 py-0.5 text-xs font-medium whitespace-nowrap ${TONE[tone]}`}
    >
      <span aria-hidden="true">{ICON[tone]}</span>
      {children}
    </span>
  );
}
export const releaseChip = (status: string) => {
  const m: Record<string, [Tone, string]> = {
    proposed: ["warn", "Waiting for approvals"],
    ready: ["ok", "Ready to install"],
    revoked: ["bad", "Revoked"],
    stale: ["warn", "Stale — maintainer set changed"],
    draft: ["neutral", "Draft"],
  };
  const [t, l] = m[status] ?? ["neutral", status];
  return <Chip tone={t}>{l}</Chip>;
};

export function Button({
  children,
  variant = "primary",
  ...p
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "ghost";
}) {
  const base =
    "inline-flex items-center justify-center gap-2 min-h-[44px] px-4 rounded text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed";
  const v = {
    primary: "bg-accent text-accent-ink hover:opacity-90",
    secondary: "border border-line bg-raised text-ink hover:border-ink",
    danger: "border border-bad text-bad bg-transparent hover:bg-bad hover:text-bg",
    ghost: "text-ink hover:bg-raised",
  }[variant];
  return (
    <button type="button" {...p} className={`${base} ${v} ${p.className ?? ""}`}>
      {children}
    </button>
  );
}
export function LinkButton({
  to,
  params,
  children,
  variant = "primary",
  search,
}: {
  to: string;
  params?: Record<string, string>;
  children: ReactNode;
  variant?: "primary" | "secondary";
  search?: Record<string, string>;
}) {
  const base =
    "inline-flex items-center justify-center gap-2 min-h-[44px] px-4 rounded text-sm font-semibold transition-colors";
  const v =
    variant === "primary"
      ? "bg-accent text-accent-ink hover:opacity-90"
      : "border border-line bg-raised text-ink hover:border-ink";
  return (
    <Link to={to as never} params={params as never} search={search as never} className={`${base} ${v}`}>
      {children}
    </Link>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="mono text-xs border border-line rounded px-2 min-h-[28px] min-w-[44px] text-muted hover:text-ink hover:border-ink"
      aria-label={`${label}: ${shortHash(text, 6)}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          /* clipboard blocked */
        }
      }}
    >
      {done ? "Copied" : label}
      <span className="sr-only" aria-live="polite">
        {done ? "Copied to clipboard" : ""}
      </span>
    </button>
  );
}
/** A hash, address or command, truncated in the middle with a copy button. */
export function Mono({ value, n = 8, full = false }: { value: string; n?: number; full?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2 max-w-full align-middle">
      <span className="mono break-all" title={value}>
        {full ? value : shortHash(value, n)}
      </span>
      <CopyButton text={value} />
    </span>
  );
}
export function Code({ children, copy }: { children: string; copy?: boolean }) {
  return (
    <div className="flex items-start gap-3 bg-raised border border-line rounded p-3">
      <pre tabIndex={0} className="mono whitespace-pre-wrap break-all flex-1 m-0 text-sm">
        {children}
      </pre>
      {copy !== false && <CopyButton text={children} />}
    </div>
  );
}

export function Page({
  title,
  sub,
  actions,
  children,
}: {
  title: string;
  sub?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  // Each console page gets its own browser-tab title; the landing page keeps the one in index.html.
  useEffect(() => {
    document.title = `${title} · Kiln`;
  }, [title]);
  return (
    <div className="mx-auto w-full max-w-6xl px-4 sm:px-6 py-8">
      <div className="flex flex-wrap items-end justify-between gap-4 mb-6">
        <div className="min-w-0">
          <h1 className="text-3xl font-semibold" tabIndex={-1} id="page-title">
            {title}
          </h1>
          {sub && <p className="text-muted mt-1">{sub}</p>}
        </div>
        {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function Panel({
  title,
  children,
  tone,
}: {
  title?: ReactNode;
  children: ReactNode;
  tone?: "danger";
}) {
  return (
    <section
      className={`border rounded bg-panel p-4 sm:p-5 ${tone === "danger" ? "border-bad" : "border-line"}`}
    >
      {title && <h2 className="text-lg font-semibold mb-3">{title}</h2>}
      {children}
    </section>
  );
}

export function Skeleton({ rows = 3, label }: { rows?: number; label: string }) {
  return (
    <div role="status" aria-live="polite" aria-busy="true" className="space-y-3">
      <span className="sr-only">{label}</span>
      <p className="text-muted text-sm" aria-hidden="true">
        {label}
      </p>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skel h-10 w-full" />
      ))}
    </div>
  );
}
export function Empty({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="border border-dashed border-line rounded p-8 text-center bg-panel">
      <p className="text-lg font-medium">{title}</p>
      {children && <p className="text-muted mt-1 max-w-prose mx-auto">{children}</p>}
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  );
}
export function ErrorBox({ error, retry }: { error: unknown; retry?: () => void }) {
  const e =
    error instanceof ApiError
      ? error
      : new ApiError(0, "ERR", error instanceof Error ? error.message : String(error));
  const text =
    e.code === "NETWORK" || e.status === 401
      ? e.message
      : `Something went wrong: ${e.message}. Code ${e.code}.`;
  return (
    <div role="alert" className="border border-bad rounded p-4 bg-panel">
      <p className="font-medium text-bad">
        <span aria-hidden="true">✕ </span>
        {text}
      </p>
      <div className="mt-3 flex flex-wrap gap-2 items-center">
        {retry && (
          <Button variant="secondary" onClick={retry}>
            Try again
          </Button>
        )}
        <CopyButton text={`${e.code} ${e.status}`} label="Copy code" />
      </div>
    </div>
  );
}
export function Banner({ tone = "warn", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <div role="status" className={`border rounded px-4 py-3 bg-panel text-sm ${TONE[tone]}`}>
      <span aria-hidden="true">{ICON[tone]} </span>
      <span className="text-ink">{children}</span>
    </div>
  );
}

export function Modal({
  open,
  onOpenChange,
  title,
  description,
  children,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 bg-black/60 z-40" />
        <Dialog.Content className="fixed z-50 left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 w-[calc(100vw-32px)] max-w-lg max-h-[calc(100vh-32px)] overflow-auto bg-raised border border-line rounded p-5">
          <Dialog.Title className="text-xl font-semibold">{title}</Dialog.Title>
          <Dialog.Description className={description ? "text-muted mt-2" : "sr-only"}>
            {description ?? title}
          </Dialog.Description>
          <div className="mt-4">{children}</div>
          <Dialog.Close asChild>
            <button
              type="button"
              aria-label="Close"
              className="absolute right-3 top-3 min-w-[44px] min-h-[44px] text-muted hover:text-ink"
            >
              ✕
            </button>
          </Dialog.Close>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Field({
  label,
  help,
  children,
  id,
}: {
  label: string;
  help?: string;
  children: ReactNode;
  id: string;
}) {
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block font-medium">
        {label}
      </label>
      {help && (
        <p id={`${id}-help`} className="text-sm text-muted">
          {help}
        </p>
      )}
      {children}
    </div>
  );
}
export const inputCls =
  "w-full min-h-[44px] bg-raised border border-line rounded px-3 text-ink placeholder:text-muted focus:border-accent";
