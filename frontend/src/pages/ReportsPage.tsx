import { useState } from "react";
import { Download, FileText, FlaskConical, RefreshCw } from "lucide-react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { useToast } from "../context/ToastContext";
import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
} from "../components/ui";

export function ReportsPage() {
  const stats = useAsync(() => api.statistics(), []);
  const reports = useAsync(() => api.reports(), []);
  const toast = useToast();
  const [busy, setBusy] = useState<"scenarios" | "report" | "download" | null>(null);

  async function runScenarios() {
    setBusy("scenarios");
    try {
      const result = await api.scenarios();
      toast.push(
        `Scenarios: ${result.passed}/${result.total} passed`,
        result.failed === 0 ? "success" : "error",
      );
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(null);
    }
  }

  async function generateReport() {
    setBusy("report");
    try {
      const report = await api.generateReport();
      toast.push(`Report ${report.report_id} generated`, "success");
      await reports.reload();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(null);
    }
  }

  async function downloadReport(reportId: string) {
    setBusy("download");
    try {
      const payload = await api.report(reportId);
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${reportId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast.push("Report downloaded", "success");
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Reports & Validation"
        subtitle="Generate server-side investigation reports and run benign academic test scenarios."
        actions={
          <>
            <Button
              variant="primary"
              loading={busy === "report"}
              onClick={() => void generateReport()}
            >
              <FileText className="h-4 w-4" />
              Generate Report
            </Button>
            <Button variant="secondary" loading={busy === "scenarios"} onClick={() => void runScenarios()}>
              <FlaskConical className="h-4 w-4" />
              Run Scenarios
            </Button>
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Summary Snapshot">
          {stats.loading ? (
            <LoadingState />
          ) : stats.error ? (
            <ErrorState message={stats.error} onRetry={stats.reload} />
          ) : stats.data ? (
            <dl className="space-y-3 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <dt className="text-muted">Risk level</dt>
                <dd>
                  <SeverityBadge severity={stats.data.current_risk_level} />
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-muted">Detections</dt>
                <dd className="font-medium">{stats.data.total_detections}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-muted">Evidence</dt>
                <dd className="font-medium">{stats.data.total_evidence}</dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-muted">Events</dt>
                <dd className="font-medium">{stats.data.total_events}</dd>
              </div>
            </dl>
          ) : (
            <EmptyState title="No stats" />
          )}
        </Panel>

        <Panel
          title="Server Reports"
          subtitle="GET /api/reports · POST /api/reports/generate"
          actions={
            <Button variant="ghost" className="min-h-8 px-2" onClick={() => void reports.reload()}>
              <RefreshCw className="h-4 w-4" />
            </Button>
          }
        >
          {reports.loading ? (
            <LoadingState />
          ) : reports.error ? (
            <ErrorState message={reports.error} onRetry={reports.reload} />
          ) : reports.data && reports.data.reports.length > 0 ? (
            <ul className="space-y-3">
              {reports.data.reports.map((report) => (
                <li
                  key={report.report_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-panel-2/40 px-3 py-3 text-sm"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-text">{report.report_id}</div>
                    <div className="mt-1 text-xs text-muted">
                      {new Date(report.generated_at).toLocaleString()} · {report.detection_count}{" "}
                      detections · {report.evidence_count} evidence
                    </div>
                  </div>
                  <Button
                    variant="secondary"
                    className="min-h-9"
                    loading={busy === "download"}
                    onClick={() => void downloadReport(report.report_id)}
                  >
                    <Download className="h-4 w-4" />
                    Download
                  </Button>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState
              title="No reports yet"
              detail="Generate a server-side investigation report from stored detections and evidence."
            />
          )}
        </Panel>
      </div>
    </div>
  );
}
