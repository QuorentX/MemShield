import { useState } from "react";
import { Link } from "react-router-dom";
import { X } from "lucide-react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { formatTime, truncate } from "../utils/format";
import {
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
} from "../components/ui";

export function DetectionsPage() {
  const [severity, setSeverity] = useState("");
  const [selected, setSelected] = useState<number | null>(null);
  const list = useAsync(
    () => api.detections(severity ? { severity } : undefined),
    [severity],
  );
  const detail = useAsync(
    () => (selected ? api.detection(selected) : Promise.resolve(null)),
    [selected],
  );

  const rows = list.data ?? [];

  const tableRows = rows.map((d) => ({
    id: d.id,
    type: d.detection_type,
    pid: (
      <Link to={`/processes/${d.pid}`} className="text-accent hover:underline" onClick={(e) => e.stopPropagation()}>
        {d.pid}
      </Link>
    ),
    time: <span className="text-xs text-muted">{formatTime(d.created_at)}</span>,
    severity: <SeverityBadge severity={d.severity} />,
    score: <span className="font-medium">{d.risk_score}</span>,
    status: <span className="text-muted">{d.status}</span>,
    _key: String(d.id),
  }));

  const detailPanel = selected ? (
    detail.loading ? (
      <LoadingState label="Loading detection…" />
    ) : detail.error ? (
      <ErrorState message={detail.error} />
    ) : detail.data ? (
      <div className="space-y-4 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={detail.data.severity} />
          <span className="font-medium">Score {detail.data.risk_score}</span>
          <span className="text-muted">AF {detail.data.antiforensics_score}</span>
        </div>
        <p className="leading-relaxed text-muted">{detail.data.explanation}</p>
        <div>
          <div className="text-[10px] uppercase tracking-wider text-muted">Process</div>
          <div className="mt-1 font-medium">
            {detail.data.process_name}{" "}
            <Link to={`/processes/${detail.data.pid}`} className="text-accent">
              (pid {detail.data.pid})
            </Link>
          </div>
          <div className="mt-1 break-all text-xs text-muted">{truncate(detail.data.exe, 120)}</div>
        </div>
        <div>
          <div className="text-[10px] uppercase tracking-wider text-muted">Indicators</div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {detail.data.indicators.map((i) => (
              <span
                key={i}
                className="rounded-md border border-line bg-panel-2 px-2 py-1 text-[10px]"
              >
                {i}
              </span>
            ))}
          </div>
        </div>
      </div>
    ) : null
  ) : (
    <EmptyState title="Select a detection" detail="Tap a row in the list to view details." />
  );

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Detection Center"
        subtitle="Stored indicators from runtime scans. Investigative leads — not malware proof."
      />

      <div className="grid gap-4 xl:grid-cols-[1.35fr_1fr]">
        <Panel
          title="Detections"
          subtitle={`${rows.length} records`}
          actions={
            <Select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setSelected(null);
              }}
              className="w-full sm:w-auto"
              aria-label="Filter by severity"
            >
              <option value="">All severities</option>
              {["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </Select>
          }
        >
          {list.loading ? (
            <LoadingState />
          ) : list.error ? (
            <ErrorState message={list.error} onRetry={list.reload} />
          ) : rows.length === 0 ? (
            <EmptyState title="No detections" detail="Run a scan from Overview." />
          ) : (
            <DataTable
              keyField="_key"
              selectedKey={selected}
              onRowClick={(key) => setSelected(Number(key))}
              columns={[
                { key: "id", label: "ID" },
                { key: "type", label: "Type", hideMobile: true },
                { key: "pid", label: "PID" },
                { key: "time", label: "Time", hideMobile: true },
                { key: "severity", label: "Severity" },
                { key: "score", label: "Score" },
                { key: "status", label: "Status", hideMobile: true },
              ]}
              rows={tableRows}
              mobileCard={(row) => (
                <div
                  className={`rounded-xl border p-4 transition ${
                    selected === Number(row._key)
                      ? "border-accent/40 bg-accent/5"
                      : "border-line bg-panel-2/50"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-muted">#{row.id}</span>
                    {row.severity}
                  </div>
                  <div className="mt-2 font-medium">PID {row.pid}</div>
                  <div className="mt-2 flex items-center justify-between text-xs">
                    <span className="text-muted">{row.time}</span>
                    <span>Score {row.score}</span>
                  </div>
                </div>
              )}
            />
          )}
        </Panel>

        {/* Desktop detail panel */}
        <Panel title="Detection Detail" className="hidden xl:block">
          {detailPanel}
        </Panel>
      </div>

      {/* Mobile detail drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 xl:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-ink/70 backdrop-blur-sm"
            aria-label="Close detail"
            onClick={() => setSelected(null)}
          />
          <div className="absolute inset-x-0 bottom-0 max-h-[85vh] overflow-y-auto rounded-t-2xl border border-line bg-panel animate-slide-up">
            <div className="sticky top-0 flex items-center justify-between border-b border-line bg-panel/95 px-4 py-3 backdrop-blur">
              <h3 className="font-display font-bold">Detection #{selected}</h3>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="rounded-lg p-2 text-muted hover:bg-panel-2"
                aria-label="Close"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="p-4">{detailPanel}</div>
          </div>
        </div>
      )}
    </div>
  );
}
