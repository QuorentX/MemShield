import type { TooltipProps } from "recharts";

/** Severity palette — matches SeverityBadge + dark SOC theme */
export const SEVERITY_CHART_COLORS: Record<string, string> = {
  INFO: "#6b7d90",
  LOW: "#3ee0c4",
  MEDIUM: "#6eb5f0",
  HIGH: "#f0b429",
  CRITICAL: "#ff5c6c",
};

/** Risk score band colors (low → critical) */
export const RISK_BAND_COLORS: Record<string, string> = {
  "0-30": "#3ee0c4",
  "31-60": "#6eb5f0",
  "61-80": "#f0b429",
  "81-100": "#ff5c6c",
};

/** Anti-forensics band colors */
export const AF_BAND_COLORS: Record<string, string> = {
  LOW: "#3ee0c4",
  MEDIUM: "#6eb5f0",
  HIGH: "#f0b429",
  CRITICAL: "#ff5c6c",
};

export const CHART_AXIS = {
  stroke: "#8b9aab",
  fontSize: 10,
  tickLine: false as const,
};

export const CHART_GRID = { stroke: "#1e2a38", vertical: false };

export const CHART_TOOLTIP_STYLE = {
  background: "#121b26",
  border: "1px solid #1e2a38",
  borderRadius: "8px",
  fontSize: "12px",
  color: "#e8eef5",
};

type ChartTooltipProps = TooltipProps<number, string>;

export function ChartTooltip({ active, payload, label }: ChartTooltipProps) {
  if (!active || !payload?.length) return null;

  const entry = payload[0];
  const name = String(label ?? entry.name ?? "");
  const value = entry.value ?? 0;
  const color =
    (entry.payload as { fill?: string } | undefined)?.fill ??
    entry.color ??
    SEVERITY_CHART_COLORS[name] ??
    "#3ee0c4";

  return (
    <div className="rounded-lg border border-line bg-panel-2/95 px-3 py-2 text-xs shadow-lg backdrop-blur-md">
      <div className="flex items-center gap-2">
        <span
          className="h-2.5 w-2.5 shrink-0 rounded-sm"
          style={{ backgroundColor: color }}
          aria-hidden
        />
        <span className="font-medium uppercase tracking-wide text-muted">{name}</span>
        <span className="stat-value ml-1 font-semibold text-text">{value}</span>
      </div>
    </div>
  );
}

export function ChartLegend({
  payload,
}: {
  payload?: Array<{ value: string; color: string }>;
}) {
  if (!payload?.length) return null;
  return (
    <ul className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1 px-2">
      {payload.map((entry) => (
        <li key={entry.value} className="flex items-center gap-1.5 text-[10px] uppercase tracking-wide text-muted">
          <span
            className="h-2 w-2 rounded-sm"
            style={{ backgroundColor: entry.color }}
            aria-hidden
          />
          {entry.value}
        </li>
      ))}
    </ul>
  );
}

export function severityColor(name: string): string {
  return SEVERITY_CHART_COLORS[name.toUpperCase()] ?? "#6b7d90";
}

export function riskBandColor(name: string): string {
  return RISK_BAND_COLORS[name] ?? "#3ee0c4";
}

export function afBandColor(name: string): string {
  return AF_BAND_COLORS[name.toUpperCase()] ?? "#6b7d90";
}
