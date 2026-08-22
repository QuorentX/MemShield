import { RefreshCw } from "lucide-react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { formatTime, truncate } from "../utils/format";
import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
} from "../components/ui";

export function EvidencePage() {
  const { data, error, loading, reload } = useAsync(() => api.evidence(), []);

  const rows = (data ?? []).map((e) => ({
    evidence_id: <span className="font-mono text-xs text-accent">{e.evidence_id}</span>,
    acquired: <span className="text-xs text-muted">{formatTime(e.acquisition_time)}</span>,
    pid: e.pid,
    severity: e.severity ? <SeverityBadge severity={e.severity} /> : "—",
    score: e.risk_score ?? "—",
    hash: <span className="font-mono text-[10px] text-muted">{truncate(e.sha256, 24)}</span>,
    status: <span className="text-muted">{e.analysis_status}</span>,
    _key: String(e.id),
  }));

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Evidence Locker"
        subtitle="Chain-of-custody packages with SHA-256 hashes. Mapping metadata only — not memory dumps."
        actions={
          <Button variant="secondary" onClick={() => void reload()}>
            <RefreshCw className="h-4 w-4" />
            Refresh
          </Button>
        }
      />

      <Panel title="Evidence Records" subtitle={`${data?.length ?? 0} packages`}>
        {loading ? (
          <LoadingState label="Loading evidence…" />
        ) : error ? (
          <ErrorState message={error} onRetry={reload} />
        ) : !data?.length ? (
          <EmptyState title="No evidence yet" detail="Detections from scans create evidence packages." />
        ) : (
          <DataTable
            keyField="_key"
            columns={[
              { key: "evidence_id", label: "Evidence ID" },
              { key: "acquired", label: "Acquired", hideMobile: true },
              { key: "pid", label: "PID" },
              { key: "severity", label: "Severity" },
              { key: "score", label: "Score" },
              { key: "hash", label: "SHA-256", hideMobile: true },
              { key: "status", label: "Status", hideMobile: true },
            ]}
            rows={rows}
            mobileCard={(row, key) => (
              <div key={key} className="rounded-xl border border-line bg-panel-2/50 p-4">
                <div className="font-mono text-xs text-accent">{row.evidence_id}</div>
                <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <span className="text-muted">PID </span>
                    {row.pid}
                  </div>
                  <div>{row.severity}</div>
                  <div>
                    <span className="text-muted">Score </span>
                    {row.score}
                  </div>
                  <div>
                    <span className="text-muted">Status </span>
                    {row.status}
                  </div>
                  <div className="col-span-2">
                    <span className="text-muted">Hash </span>
                    {row.hash}
                  </div>
                </div>
              </div>
            )}
          />
        )}
      </Panel>
    </div>
  );
}
