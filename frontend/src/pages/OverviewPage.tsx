import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { RefreshCw, Sparkles } from "lucide-react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { useToast } from "../context/ToastContext";
import {
  CHART_AXIS,
  CHART_GRID,
  ChartLegend,
  ChartTooltip,
  riskBandColor,
  severityColor,
} from "../utils/charts";
import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
  SeverityBadge,
  SkeletonGrid,
  StatCard,
  StatsGrid,
} from "../components/ui";

export function OverviewPage() {
  const stats = useAsync(() => api.statistics(), []);
  const system = useAsync(() => api.system(), []);
  const ebpf = useAsync(() => api.ebpfStatus(), []);
  const toast = useToast();
  const [busy, setBusy] = useState<"scan" | "ebpf" | "demo" | null>(null);
  const [demoHint, setDemoHint] = useState<string | null>(null);

  async function runScan() {
    setBusy("scan");
    try {
      const result = await api.scan({ max_processes: 40, min_score_to_store: 1 });
      toast.push(
        `Scan complete: ${result.scanned} processes · ${result.stored_detections} stored · highest score ${result.highest_score}`,
        "success",
      );
      await stats.reload();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(null);
    }
  }

  async function runDemo() {
    setBusy("demo");
    try {
      const result = await api.runDemo();
      setDemoHint(result.message);
      toast.push(
        `Demo: ${result.demo_detections_stored} scenarios · ${result.scenarios_passed}/${result.scenarios_total} tests passed`,
        "success",
      );
      await stats.reload();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(null);
    }
  }

  async function toggleEbpf() {
    if (!ebpf.data) return;
    setBusy("ebpf");
    try {
      const next = ebpf.data.attached ? await api.ebpfDetach() : await api.ebpfAttach();
      toast.push(
        next.attached ? "eBPF exec monitor attached" : `eBPF: ${next.probe.message}`,
        next.attached ? "success" : "info",
      );
      await ebpf.reload();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setBusy(null);
    }
  }

  if (stats.loading) {
    return (
      <div className="animate-fade-in">
        <PageHeader title="Operations Overview" subtitle="Loading dashboard metrics…" />
        <SkeletonGrid count={6} />
      </div>
    );
  }
  if (stats.error) return <ErrorState message={stats.error} onRetry={stats.reload} />;
  if (!stats.data) return <EmptyState title="No statistics yet" />;

  const s = stats.data;
  const severityData = Object.entries(s.severity_distribution)
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({
      name,
      value,
      fill: severityColor(name),
    }));
  const riskData = Object.entries(s.risk_distribution).map(([name, value]) => ({
    name,
    value,
    fill: riskBandColor(name),
  }));

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Operations Overview"
        subtitle="Runtime visibility for fileless and anti-forensics indicators — suspicion signals, not malware verdicts."
        actions={
          <>
            <Button variant="ghost" onClick={() => void stats.reload()}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
            <Button variant="secondary" loading={busy === "demo"} onClick={() => void runDemo()}>
              <Sparkles className="h-4 w-4" />
              Run Demo
            </Button>
            <Button variant="primary" loading={busy === "scan"} onClick={() => void runScan()}>
              Run Scan
            </Button>
          </>
        }
      />

      {s.total_detections === 0 && !demoHint ? (
        <div className="mb-4 rounded-lg border border-accent/30 bg-accent/5 px-4 py-3 text-sm text-muted">
          Charts are empty until data is stored. Click <strong className="text-accent">Run Demo</strong>{" "}
          to load academic scenarios (TEST-001…006), or use <strong className="text-text">Run Scan</strong>{" "}
          for live processes.
        </div>
      ) : demoHint ? (
        <div className="mb-4 rounded-lg border border-accent/30 bg-accent/5 px-4 py-3 text-sm text-accent">
          {demoHint}
        </div>
      ) : null}

      <StatsGrid>
        <StatCard label="Total Processes" value={s.total_processes} />
        <StatCard label="Monitored" value={s.monitored_processes} tone="accent" />
        <StatCard label="Suspicious" value={s.suspicious_processes} tone="warn" />
        <StatCard label="High Risk" value={s.high_risk_processes} tone="warn" />
        <StatCard label="Critical" value={s.critical_detections} tone="danger" />
        <StatCard label="Events" value={s.total_events} />
      </StatsGrid>

      <div className="mt-6 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="Severity Distribution" subtitle="Stored detections by severity label">
          {severityData.length === 0 ? (
            <EmptyState title="No detections stored" detail="Run a scan to populate charts." />
          ) : (
            <div className="h-56 sm:h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius="48%"
                    outerRadius="72%"
                    paddingAngle={3}
                    stroke="#0d141c"
                    strokeWidth={2}
                  >
                    {severityData.map((entry) => (
                      <Cell key={entry.name} fill={severityColor(entry.name)} />
                    ))}
                  </Pie>
                  <Tooltip content={<ChartTooltip />} />
                  <Legend content={<ChartLegend />} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>

        <Panel title="Risk Score Bands" subtitle="Numeric risk distribution 0–100">
          <div className="h-56 sm:h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid {...CHART_GRID} />
                <XAxis dataKey="name" {...CHART_AXIS} />
                <YAxis {...CHART_AXIS} allowDecimals={false} />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {riskData.map((entry) => (
                    <Cell key={entry.name} fill={riskBandColor(entry.name)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      <div className="mt-6 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="Current Risk Posture">
          <div className="flex flex-wrap items-center gap-3 sm:gap-4">
            <SeverityBadge severity={s.current_risk_level} />
            <div className="text-sm text-muted">
              Highest score:{" "}
              <span className="stat-value inline text-base font-semibold text-text">
                {s.highest_risk_score}
              </span>
            </div>
            <div className="text-sm text-muted">
              Evidence:{" "}
              <span className="stat-value inline text-base font-semibold text-text">
                {s.total_evidence}
              </span>
            </div>
          </div>
          <p className="mt-4 text-xs leading-relaxed text-muted">{s.note}</p>
        </Panel>

        <Panel title="Host">
          {system.loading ? (
            <LoadingState label="Loading host info…" />
          ) : system.data ? (
            <dl className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-[10px] uppercase tracking-wider text-muted">Hostname</dt>
                <dd className="mt-1 break-all">{system.data.hostname}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-wider text-muted">Platform</dt>
                <dd className="mt-1">
                  {system.data.platform} {system.data.platform_release}
                </dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-wider text-muted">Collector</dt>
                <dd className="mt-1">{system.data.collector_version}</dd>
              </div>
              <div>
                <dt className="text-[10px] uppercase tracking-wider text-muted">Arch</dt>
                <dd className="mt-1">{system.data.architecture}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-[10px] uppercase tracking-wider text-muted">eBPF layer</dt>
                <dd className="mt-1 flex flex-wrap items-center gap-2">
                  {ebpf.loading ? (
                    <span className="text-muted">Checking…</span>
                  ) : ebpf.data ? (
                    <>
                      <span className="rounded bg-panel-2 px-2 py-0.5 text-xs uppercase tracking-wide text-accent">
                        {ebpf.data.mode}
                      </span>
                      <span className="text-xs text-muted">{ebpf.data.probe.message}</span>
                      {ebpf.data.probe.can_attach || ebpf.data.attached ? (
                        <Button
                          variant="secondary"
                          className="min-h-8"
                          loading={busy === "ebpf"}
                          onClick={() => void toggleEbpf()}
                        >
                          {ebpf.data.attached ? "Detach" : "Attach"}
                        </Button>
                      ) : null}
                    </>
                  ) : (
                    <span className="text-xs text-muted">Unavailable</span>
                  )}
                </dd>
              </div>
            </dl>
          ) : (
            <ErrorState message={system.error ?? "Unavailable"} onRetry={system.reload} />
          )}
        </Panel>
      </div>
    </div>
  );
}
