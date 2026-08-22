import { useNavigate, useParams } from "react-router-dom";
import { ArrowLeft, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { api } from "../services/api";
import { useAsync } from "../hooks/useAsync";
import { useToast } from "../context/ToastContext";
import { formatBytes } from "../utils/format";
import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  Panel,
} from "../components/ui";

export function ProcessDetailPage() {
  const { pid } = useParams();
  const id = Number(pid);
  const navigate = useNavigate();
  const toast = useToast();
  const [collecting, setCollecting] = useState(false);
  const process = useAsync(() => api.process(id), [id]);
  const memory = useAsync(() => api.processMemory(id), [id]);

  async function collectForensics() {
    setCollecting(true);
    try {
      const result = await api.forensicCollect(id, { min_score_to_store: 1 });
      toast.push(
        `Forensic package ${result.evidence_id} · score ${result.risk.risk_score}`,
        "success",
      );
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setCollecting(false);
    }
  }

  if (process.loading) return <LoadingState label="Loading process…" />;
  if (process.error) return <ErrorState message={process.error} onRetry={process.reload} />;
  if (!process.data) return <EmptyState title="Process not found" />;

  const p = process.data;
  const isDemoSnapshot =
    p.status === "demo_snapshot" ||
    p.notes.some((n) => n.toLowerCase().includes("demo snapshot"));

  return (
    <div className="animate-fade-in">
      <PageHeader
        title={p.name}
        subtitle={`PID ${p.pid} · PPID ${p.ppid ?? "—"} · ${p.username ?? "unknown user"}`}
        actions={
          <>
            <Button variant="ghost" onClick={() => navigate("/processes")}>
              <ArrowLeft className="h-4 w-4" />
              Back
            </Button>
            <Button variant="primary" onClick={() => navigate(`/memory?pid=${p.pid}`)}>
              Memory View
            </Button>
            {!isDemoSnapshot ? (
              <Button variant="secondary" loading={collecting} onClick={() => void collectForensics()}>
                <ShieldCheck className="h-4 w-4" />
                Collect Forensics
              </Button>
            ) : null}
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Process Detail">
          <dl className="space-y-4 text-sm">
            <Row label="Executable" value={p.exe ?? "—"} />
            <Row label="Command" value={p.cmdline ?? "—"} />
            <Row label="CWD" value={p.cwd ?? "—"} />
            <Row label="Parent" value={p.parent_name ?? "—"} />
            <Row label="Children" value={p.children.join(", ") || "none"} />
            <Row label="Threads" value={String(p.num_threads ?? "—")} />
            <Row
              label="Memory RSS"
              value={`${formatBytes(p.memory_rss)} (${p.memory_percent?.toFixed(2) ?? "—"}%)`}
            />
          </dl>
          {p.access_restricted ? (
            <p className="mt-4 rounded-lg border border-warn/30 bg-warn/5 px-3 py-2 text-xs text-warn">
              Some fields were restricted by permissions.
            </p>
          ) : null}
          {p.notes.length > 0 ? (
            <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-muted">
              {p.notes.map((n) => (
                <li key={n} className={isDemoSnapshot ? "text-accent" : undefined}>
                  {n}
                </li>
              ))}
            </ul>
          ) : null}
        </Panel>

        <Panel title="Memory Snapshot" subtitle="Maps metadata only">
          {memory.loading ? (
            <LoadingState />
          ) : memory.error ? (
            <ErrorState message={memory.error} onRetry={memory.reload} />
          ) : memory.data ? (
            <dl className="grid grid-cols-2 gap-4 text-sm">
              <Row label="Regions" value={String(memory.data.region_count)} />
              <Row label="Executable" value={String(memory.data.executable_count)} />
              <Row label="Anonymous" value={String(memory.data.anonymous_count)} />
              <Row label="Anon+X" value={String(memory.data.anonymous_executable_count)} />
              <Row label="RWX" value={String(memory.data.writable_executable_count)} />
              <Row label="Source" value={memory.data.source} />
            </dl>
          ) : (
            <EmptyState title="No memory data" />
          )}
        </Panel>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-[10px] uppercase tracking-wider text-muted">{label}</dt>
      <dd className="mt-1 break-all leading-relaxed">{value}</dd>
    </div>
  );
}
