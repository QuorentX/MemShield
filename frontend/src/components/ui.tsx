import type { ReactNode } from "react";
import { Loader2 } from "lucide-react";

/* ── Buttons ── */

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

const btnBase =
  "inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold uppercase tracking-[0.12em] transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/60 focus-visible:ring-offset-2 focus-visible:ring-offset-ink disabled:pointer-events-none disabled:opacity-50";

const btnVariants: Record<ButtonVariant, string> = {
  primary: "border border-accent/50 bg-accent/15 text-accent hover:bg-accent/25 active:scale-[0.98]",
  secondary:
    "border border-line bg-panel-2/80 text-text hover:border-accent/40 hover:text-accent active:scale-[0.98]",
  ghost: "border border-transparent text-muted hover:bg-panel-2 hover:text-text",
  danger: "border border-danger/40 bg-danger/10 text-danger hover:bg-danger/20",
};

export function Button({
  children,
  variant = "secondary",
  loading,
  className = "",
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  loading?: boolean;
}) {
  return (
    <button
      type="button"
      className={`${btnBase} ${btnVariants[variant]} ${className}`}
      disabled={loading || props.disabled}
      {...props}
    >
      {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
      {children}
    </button>
  );
}

/* ── Form controls ── */

export function Input({
  className = "",
  ...props
}: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={`min-h-10 w-full rounded-lg border border-line bg-ink px-3 py-2 text-sm text-text placeholder:text-muted/70 outline-none transition focus:border-accent focus:ring-2 focus:ring-accent/20 ${className}`}
      {...props}
    />
  );
}

export function Select({
  className = "",
  children,
  ...props
}: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={`min-h-10 rounded-lg border border-line bg-ink px-3 py-2 text-sm text-text outline-none transition focus:border-accent focus:ring-2 focus:ring-accent/20 ${className}`}
      {...props}
    >
      {children}
    </select>
  );
}

/* ── Cards & panels ── */

export function StatsGrid({
  children,
  cols = 6,
}: {
  children: ReactNode;
  cols?: 4 | 6;
}) {
  const gridClass =
    cols === 4
      ? "grid grid-cols-2 gap-3 lg:grid-cols-4"
      : "grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6";
  return <div className={gridClass}>{children}</div>;
}

export function StatCard({
  label,
  value,
  hint,
  tone = "default",
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: "default" | "accent" | "warn" | "danger";
}) {
  const toneClass =
    tone === "accent"
      ? "border-accent/30 shadow-[0_0_24px_-8px_rgba(62,224,196,0.35)]"
      : tone === "warn"
        ? "border-warn/30"
        : tone === "danger"
          ? "border-danger/30"
          : "border-line";

  const displayValue =
    typeof value === "number" ? value.toLocaleString(undefined, { maximumFractionDigits: 0 }) : value;

  return (
    <div
      className={`flex h-full min-h-[96px] flex-col justify-between rounded-xl border bg-panel/80 px-4 py-4 backdrop-blur transition hover:border-line/80 ${toneClass}`}
    >
      <div className="text-[10px] font-medium uppercase leading-snug tracking-[0.14em] text-muted">
        {label}
      </div>
      <div className="stat-value mt-3 text-[2rem] font-semibold text-text sm:text-[2.25rem]">
        {displayValue}
      </div>
      {hint ? <div className="mt-2 text-xs text-muted">{hint}</div> : null}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className = "",
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`min-w-0 overflow-hidden rounded-xl border border-line bg-panel/70 shadow-sm backdrop-blur ${className}`}
    >
      <header className="flex flex-col gap-3 border-b border-line px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h2 className="font-display text-base font-bold tracking-wide sm:text-lg">{title}</h2>
          {subtitle ? (
            <p className="mt-0.5 text-xs leading-relaxed text-muted">{subtitle}</p>
          ) : null}
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
      </header>
      <div className="p-4 sm:p-5">{children}</div>
    </section>
  );
}

/* ── States ── */

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-panel-2/80 ${className}`} aria-hidden />;
}

export function SkeletonGrid({ count = 6 }: { count?: number }) {
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
      {Array.from({ length: count }).map((_, i) => (
        <Skeleton key={i} className="h-24" />
      ))}
    </div>
  );
}

export function LoadingState({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-12 text-muted" role="status">
      <Loader2 className="h-6 w-6 animate-spin text-accent" aria-hidden />
      <span className="text-sm">{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  detail,
  action,
}: {
  title: string;
  detail?: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-xl border border-dashed border-line bg-panel-2/40 px-4 py-12 text-center">
      <div className="font-display text-base font-semibold text-text">{title}</div>
      {detail ? <p className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-muted">{detail}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="rounded-xl border border-danger/40 bg-danger/10 px-4 py-6">
      <div className="font-display font-semibold text-danger">Request failed</div>
      <p className="mt-2 text-sm leading-relaxed text-muted">{message}</p>
      {onRetry ? (
        <Button variant="secondary" className="mt-4" onClick={onRetry}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toUpperCase();
  const cls =
    s === "CRITICAL"
      ? "border-danger/50 text-danger bg-danger/10"
      : s === "HIGH"
        ? "border-warn/50 text-warn bg-warn/10"
        : s === "MEDIUM"
          ? "border-info/50 text-info bg-info/10"
          : s === "LOW"
            ? "border-accent/40 text-accent bg-accent/10"
            : "border-line text-muted bg-panel-2";
  return (
    <span
      className={`inline-flex rounded-md border px-2 py-0.5 text-[10px] font-semibold tracking-wider ${cls}`}
    >
      {s}
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:mb-8 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="font-display text-2xl font-extrabold tracking-tight text-text sm:text-3xl lg:text-4xl">
          {title}
        </h1>
        {subtitle ? (
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-muted">{subtitle}</p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex w-full shrink-0 flex-wrap gap-2 sm:w-auto sm:justify-end">{actions}</div>
      ) : null}
    </div>
  );
}

/* ── Responsive data display ── */

export function DataTable({
  columns,
  rows,
  keyField,
  onRowClick,
  selectedKey,
  mobileCard,
}: {
  columns: Array<{ key: string; label: string; className?: string; hideMobile?: boolean }>;
  rows: Record<string, ReactNode>[];
  keyField: string;
  onRowClick?: (key: string) => void;
  selectedKey?: string | number | null;
  mobileCard?: (row: Record<string, ReactNode>, key: string) => ReactNode;
}) {
  return (
    <>
      {/* Desktop table */}
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full text-left text-sm">
          <thead className="text-[11px] uppercase tracking-wider text-muted">
            <tr className="border-b border-line">
              {columns.map((col) => (
                <th key={col.key} className={`px-3 py-2.5 font-medium ${col.className ?? ""}`}>
                  {col.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const key = String(row[keyField]);
              const selected = selectedKey != null && String(selectedKey) === key;
              return (
                <tr
                  key={key}
                  onClick={onRowClick ? () => onRowClick(key) : undefined}
                  className={`border-b border-line/60 transition ${
                    onRowClick ? "cursor-pointer hover:bg-panel-2/60" : ""
                  } ${selected ? "bg-accent/10" : ""}`}
                >
                  {columns.map((col) => (
                    <td key={col.key} className={`px-3 py-2.5 ${col.className ?? ""}`}>
                      {row[col.key]}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Mobile cards */}
      <div className="space-y-2 md:hidden">
        {rows.map((row) => {
          const key = String(row[keyField]);
          const selected = selectedKey != null && String(selectedKey) === key;
          if (mobileCard) {
            return (
              <div
                key={key}
                onClick={onRowClick ? () => onRowClick(key) : undefined}
                className={onRowClick ? "cursor-pointer" : undefined}
              >
                {mobileCard(row, key)}
              </div>
            );
          }
          return (
            <div
              key={key}
              onClick={onRowClick ? () => onRowClick(key) : undefined}
              className={`rounded-lg border border-line bg-panel-2/50 p-3 transition ${
                onRowClick ? "cursor-pointer active:scale-[0.99]" : ""
              } ${selected ? "border-accent/40 bg-accent/5" : ""}`}
            >
              <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                {columns
                  .filter((c) => !c.hideMobile)
                  .map((col) => (
                    <div key={col.key} className={col.key === columns[1]?.key ? "col-span-2" : ""}>
                      <dt className="text-[10px] uppercase tracking-wider text-muted">{col.label}</dt>
                      <dd className="mt-0.5 text-sm">{row[col.key]}</dd>
                    </div>
                  ))}
              </dl>
            </div>
          );
        })}
      </div>
    </>
  );
}

export function Pagination({
  page,
  pageCount,
  onPrev,
  onNext,
  total,
}: {
  page: number;
  pageCount: number;
  onPrev: () => void;
  onNext: () => void;
  total?: number;
}) {
  return (
    <div className="mt-4 flex flex-col gap-3 border-t border-line pt-4 text-xs text-muted sm:flex-row sm:items-center sm:justify-between">
      <span>
        Page {page + 1} of {pageCount}
        {total != null ? ` · ${total} total` : ""}
      </span>
      <div className="flex gap-2">
        <Button variant="ghost" className="min-h-9 px-3" disabled={page === 0} onClick={onPrev}>
          Previous
        </Button>
        <Button variant="ghost" className="min-h-9 px-3" disabled={page + 1 >= pageCount} onClick={onNext}>
          Next
        </Button>
      </div>
    </div>
  );
}
