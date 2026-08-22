import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import {
  afBandColor,
  CHART_AXIS,
  CHART_GRID,
  ChartTooltip,
} from "../utils/charts";
import {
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

export function RiskPage() {
  const { data, error, loading, reload } = useAsync(() => api.statistics(), []);
  const detections = useAsync(() => api.detections(), []);

  if (loading) {
    return (
      <div>
        <PageHeader title="Risk Overview" subtitle="Loading…" />
        <SkeletonGrid count={4} />
      </div>
    );
  }
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!data) return <EmptyState title="No risk data" />;

  const afData = Object.entries(data.antiforensics_band_distribution).map(
    ([name, value]) => ({ name, value, fill: afBandColor(name) }),
  );

  const top = (detections.data ?? [])
    .slice()
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 8);

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Risk Overview"
        subtitle="Overlap-aware scores (0–100). Indicator severity may elevate display beyond numeric bands."
      />

      <StatsGrid cols={4}>
        <StatCard label="Current Level" value={data.current_risk_level} tone="warn" />
        <StatCard label="Highest Score" value={data.highest_risk_score} />
        <StatCard label="Detections" value={data.total_detections} tone="accent" />
        <StatCard label="Critical" value={data.critical_detections} tone="danger" />
      </StatsGrid>

      <div className="mt-6 grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="Anti-Forensics Bands">
          <div className="h-56 sm:h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={afData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid {...CHART_GRID} />
                <XAxis dataKey="name" {...CHART_AXIS} />
                <YAxis {...CHART_AXIS} allowDecimals={false} />
                <Tooltip content={<ChartTooltip />} />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {afData.map((entry) => (
                    <Cell key={entry.name} fill={afBandColor(entry.name)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Top Risk Detections">
          {detections.loading ? (
            <LoadingState />
          ) : top.length === 0 ? (
            <EmptyState title="No detections" detail="Run a scan from Overview." />
          ) : (
            <ul className="space-y-2">
              {top.map((d) => (
                <li
                  key={d.id}
                  className="flex flex-col gap-2 rounded-xl border border-line bg-panel-2/50 px-3 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <span className="text-xs text-muted">#{d.id}</span>{" "}
                    <span className="font-semibold">{d.process_name}</span>
                    <span className="ml-2 text-xs text-muted">pid {d.pid}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <span className="stat-value text-lg font-semibold">{d.risk_score}</span>
                    <SeverityBadge severity={d.severity} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
