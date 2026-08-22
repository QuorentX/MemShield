import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { RefreshCw, Search } from "lucide-react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { formatBytes } from "../utils/format";
import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  Input,
  LoadingState,
  PageHeader,
  Pagination,
  Panel,
} from "../components/ui";

const PAGE_SIZE = 20;

export function ProcessesPage() {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const { data, error, loading, reload } = useAsync(() => api.processes(), []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = data ?? [];
    if (!q) return list;
    return list.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        (p.username ?? "").toLowerCase().includes(q) ||
        (p.exe ?? "").toLowerCase().includes(q),
    );
  }, [data, query]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const slice = filtered.slice(page * PAGE_SIZE, page * PAGE_SIZE + PAGE_SIZE);

  const tableRows = slice.map((p) => ({
    pid: (
      <Link className="font-medium text-accent hover:underline" to={`/processes/${p.pid}`}>
        {p.pid}
      </Link>
    ),
    name: <span className="font-semibold">{p.name}</span>,
    user: <span className="text-muted">{p.username ?? "—"}</span>,
    cpu: p.cpu_percent?.toFixed(1) ?? "—",
    memory: (
      <span>
        {p.memory_percent != null ? `${p.memory_percent.toFixed(1)}%` : "—"}
        <span className="ml-1 hidden text-xs text-muted sm:inline">
          {formatBytes(p.memory_rss)}
        </span>
      </span>
    ),
    status: (
      <span className={p.status === "demo_snapshot" ? "text-accent" : "text-muted"}>
        {p.status === "demo_snapshot" ? "demo" : (p.status ?? "—")}
      </span>
    ),
    _key: String(p.pid),
  }));

  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Process Monitor"
        subtitle="Live process inventory via psutil /proc. Tap a row for detail and memory forensics."
        actions={
          <Button variant="secondary" onClick={() => void reload()}>
            <RefreshCw className="h-4 w-4" />
            Refresh
          </Button>
        }
      />

      <Panel
        title="Running Processes"
        subtitle={`${filtered.length} processes`}
        actions={
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <Input
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(0);
              }}
              placeholder="Search PID, name, user…"
              className="pl-9"
              aria-label="Search processes"
            />
          </div>
        }
      >
        {loading ? (
          <LoadingState label="Loading processes…" />
        ) : error ? (
          <ErrorState message={error} onRetry={reload} />
        ) : slice.length === 0 ? (
          <EmptyState
            title="No processes match"
            detail={query ? "Try a different search term." : "No processes returned from the API."}
          />
        ) : (
          <>
            <DataTable
              keyField="_key"
              columns={[
                { key: "pid", label: "PID" },
                { key: "name", label: "Process" },
                { key: "user", label: "User", hideMobile: true },
                { key: "cpu", label: "CPU %" },
                { key: "memory", label: "Memory" },
                { key: "status", label: "Status", hideMobile: true },
              ]}
              rows={tableRows}
              mobileCard={(row) => (
                <Link
                  to={`/processes/${row._key}`}
                  className="block rounded-xl border border-line bg-panel-2/50 p-4 transition active:scale-[0.99] hover:border-accent/30"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-semibold text-text">{row.name}</div>
                      <div className="mt-1 text-xs text-muted">PID {row._key}</div>
                    </div>
                    <span className="text-xs text-muted">{row.status}</span>
                  </div>
                  <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
                    <div>
                      <span className="text-muted">User </span>
                      {row.user}
                    </div>
                    <div>
                      <span className="text-muted">CPU </span>
                      {row.cpu}%
                    </div>
                    <div className="col-span-2">
                      <span className="text-muted">Memory </span>
                      {row.memory}
                    </div>
                  </div>
                </Link>
              )}
            />
            <Pagination
              page={page}
              pageCount={pageCount}
              total={filtered.length}
              onPrev={() => setPage((p) => Math.max(0, p - 1))}
              onNext={() => setPage((p) => p + 1)}
            />
          </>
        )}
      </Panel>
    </div>
  );
}
