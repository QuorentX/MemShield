import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Search } from "lucide-react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import {
  Button,
  EmptyState,
  ErrorState,
  Input,
  LoadingState,
  PageHeader,
  Panel,
} from "../components/ui";

export function MemoryPage() {
  const [params, setParams] = useSearchParams();
  const [pidInput, setPidInput] = useState(params.get("pid") ?? "");
  const pid = Number(params.get("pid"));
  const valid = Number.isFinite(pid) && pid >= 0 && params.get("pid") != null;

  const memory = useAsync(
    () => (valid ? api.processMemory(pid) : Promise.resolve(null)),
    [pid, valid],
  );

  const suspicious = useMemo(() => {
    if (!memory.data) return [];
    return memory.data.regions.filter(
      (r) =>
        r.flag_anonymous_executable ||
        r.flag_writable_executable ||
        r.flag_memfd ||
        r.flag_deleted,
    );
  }, [memory.data]);

  function loadPid() {
    const n = Number(pidInput);
    if (!Number.isFinite(n) || n < 0) return;
    setParams({ pid: String(n) });
  }

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Memory Forensics"
        subtitle="Inspect /proc maps metadata. Memory contents are never dumped by default."
      />

      <Panel
        title="Target Process"
        actions={
          <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row">
            <Input
              value={pidInput}
              onChange={(e) => setPidInput(e.target.value)}
              placeholder="Enter PID"
              inputMode="numeric"
              className="sm:w-32"
              aria-label="Process ID"
              onKeyDown={(e) => e.key === "Enter" && loadPid()}
            />
            <Button variant="primary" onClick={loadPid}>
              <Search className="h-4 w-4" />
              Analyze
            </Button>
          </div>
        }
      >
        {!valid ? (
          <EmptyState
            title="Enter a PID"
            detail="Open Process Monitor and tap a process, or type a PID above."
          />
        ) : memory.loading ? (
          <LoadingState label="Reading memory maps…" />
        ) : memory.error ? (
          <ErrorState message={memory.error} onRetry={memory.reload} />
        ) : !memory.data ? (
          <EmptyState title="No data" />
        ) : (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
              <Metric label="Regions" value={memory.data.region_count} />
              <Metric label="Executable" value={memory.data.executable_count} />
              <Metric label="Anonymous" value={memory.data.anonymous_count} />
              <Metric label="Anon+X" value={memory.data.anonymous_executable_count} warn />
              <Metric label="RWX" value={memory.data.writable_executable_count} warn />
            </div>
            <p className="text-xs leading-relaxed text-muted">{memory.data.note}</p>

            <div>
              <h3 className="mb-3 font-display text-sm font-bold">Suspicious Mappings</h3>
              {suspicious.length === 0 ? (
                <EmptyState
                  title="No flagged regions"
                  detail="No anon-X, RWX, memfd, or deleted flags in this process."
                />
              ) : (
                <>
                  {/* Mobile cards */}
                  <div className="space-y-2 md:hidden">
                    {suspicious.slice(0, 50).map((r) => (
                      <div
                        key={`${r.start_address}-${r.end_address}`}
                        className="rounded-lg border border-line bg-panel-2/50 p-3 text-xs"
                      >
                        <div className="font-mono text-accent">
                          {r.start_address}–{r.end_address}
                        </div>
                        <div className="mt-2 flex flex-wrap gap-2">
                          <span className="rounded bg-panel px-1.5 py-0.5">{r.permissions}</span>
                          {flags(r).map((f) => (
                            <span key={f} className="rounded bg-warn/10 px-1.5 py-0.5 text-warn">
                              {f}
                            </span>
                          ))}
                        </div>
                        <div className="mt-2 break-all text-muted">{r.pathname ?? "[anon]"}</div>
                      </div>
                    ))}
                  </div>
                  {/* Desktop table */}
                  <div className="hidden overflow-x-auto md:block">
                    <table className="w-full text-left text-xs">
                      <thead className="uppercase tracking-wider text-muted">
                        <tr className="border-b border-line">
                          <th className="px-2 py-2">Range</th>
                          <th className="px-2 py-2">Perms</th>
                          <th className="px-2 py-2">Path</th>
                          <th className="px-2 py-2">Flags</th>
                        </tr>
                      </thead>
                      <tbody>
                        {suspicious.slice(0, 100).map((r) => (
                          <tr
                            key={`${r.start_address}-${r.end_address}`}
                            className="border-b border-line/60"
                          >
                            <td className="px-2 py-2 font-mono">
                              {r.start_address}-{r.end_address}
                            </td>
                            <td className="px-2 py-2">{r.permissions}</td>
                            <td className="max-w-xs truncate px-2 py-2">{r.pathname ?? "[anon]"}</td>
                            <td className="px-2 py-2 text-warn">{flags(r).join(" ")}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}

function Metric({ label, value, warn }: { label: string; value: number; warn?: boolean }) {
  return (
    <div
      className={`rounded-xl border px-3 py-3 ${
        warn && value > 0 ? "border-warn/30 bg-warn/5" : "border-line bg-panel-2/50"
      }`}
    >
      <div className="text-[10px] uppercase tracking-wider text-muted">{label}</div>
      <div className="mt-1 stat-value text-xl font-semibold sm:text-2xl">{value}</div>
    </div>
  );
}

function flags(r: {
  flag_anonymous_executable: boolean;
  flag_writable_executable: boolean;
  flag_memfd: boolean;
  flag_deleted: boolean;
}) {
  return [
    r.flag_anonymous_executable ? "ANON_X" : null,
    r.flag_writable_executable ? "RWX" : null,
    r.flag_memfd ? "MEMFD" : null,
    r.flag_deleted ? "DELETED" : null,
  ].filter(Boolean) as string[];
}
