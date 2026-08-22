import { useState } from "react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { formatTime } from "../utils/format";
import {
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
} from "../components/ui";

export function TimelinePage() {
  const [severity, setSeverity] = useState("");
  const timeline = useAsync(() => api.timeline(), []);
  const events = useAsync(
    () => api.events(severity ? { severity } : undefined),
    [severity],
  );

  const items = severity ? events.data ?? [] : timeline.data?.events ?? [];
  const loading = severity ? events.loading : timeline.loading;
  const error = severity ? events.error : timeline.error;

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Event Timeline"
        subtitle="Chronological forensic events from scans, detections, and collectors."
        actions={
          <Select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="w-full sm:w-auto"
            aria-label="Filter by severity"
          >
            <option value="">All events</option>
            {["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </Select>
        }
      />

      <Panel title="Timeline" subtitle={timeline.data?.disclaimer}>
        {loading ? (
          <LoadingState label="Loading timeline…" />
        ) : error ? (
          <ErrorState message={error} />
        ) : items.length === 0 ? (
          <EmptyState title="No events yet" detail="Run a scan to generate timeline entries." />
        ) : (
          <ol className="relative ml-2 space-y-0 border-l border-line pl-6">
            {items.map((e, idx) => (
              <li
                key={e.id}
                className="relative pb-6 animate-fade-in"
                style={{ animationDelay: `${Math.min(idx, 8) * 30}ms` }}
              >
                <span className="absolute -left-[calc(1.5rem+5px)] top-1.5 h-2.5 w-2.5 rounded-full border-2 border-accent bg-ink" />
                <div className="rounded-xl border border-line bg-panel-2/40 p-3 sm:p-4">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <time className="text-muted">{formatTime(e.timestamp)}</time>
                    <SeverityBadge severity={e.severity} />
                    <span className="rounded-md border border-line px-1.5 py-0.5 text-[10px] uppercase">
                      {e.event_type}
                    </span>
                    {e.pid != null ? (
                      <span className="text-muted">pid {e.pid}</span>
                    ) : null}
                  </div>
                  <p className="mt-2 text-sm leading-relaxed">{e.message}</p>
                </div>
              </li>
            ))}
          </ol>
        )}
      </Panel>
    </div>
  );
}
