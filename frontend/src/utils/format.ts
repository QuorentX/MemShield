export function severityClass(severity: string | undefined | null): string {
  switch ((severity ?? "").toUpperCase()) {
    case "CRITICAL":
      return "text-danger border-danger/40 bg-danger/10";
    case "HIGH":
      return "text-warn border-warn/40 bg-warn/10";
    case "MEDIUM":
      return "text-info border-info/40 bg-info/10";
    case "LOW":
      return "text-accent border-accent/30 bg-accent/10";
    default:
      return "text-muted border-line bg-panel-2";
  }
}

export function formatBytes(n?: number | null): string {
  if (n == null) return "—";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatTime(iso?: string | null): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function truncate(s: string | null | undefined, n = 48): string {
  if (!s) return "—";
  return s.length > n ? `${s.slice(0, n)}…` : s;
}
