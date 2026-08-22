const API_BASE = import.meta.env.VITE_API_BASE ?? "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = body.detail ?? JSON.stringify(body);
    } catch {
      /* ignore */
    }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return response.json() as Promise<T>;
}

export const api = {
  health: () => request<import("../types/api").HealthResponse>("/api/health"),
  system: () => request<import("../types/api").SystemInfo>("/api/system"),
  statistics: () => request<import("../types/api").Statistics>("/api/statistics"),
  processes: (nameContains?: string) => {
    const q = nameContains ? `?name_contains=${encodeURIComponent(nameContains)}` : "";
    return request<import("../types/api").ProcessSummary[]>(`/api/processes${q}`);
  },
  process: (pid: number) =>
    request<import("../types/api").ProcessDetail>(`/api/processes/${pid}`),
  processMemory: (pid: number) =>
    request<import("../types/api").ProcessMemoryResponse>(`/api/processes/${pid}/memory`),
  processNetwork: (pid: number) =>
    request<{ pid: number; connection_count: number; connections: unknown[] }>(
      `/api/processes/${pid}/network`,
    ),
  detections: (params?: { severity?: string; pid?: number }) => {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.pid != null) sp.set("pid", String(params.pid));
    const q = sp.toString() ? `?${sp}` : "";
    return request<import("../types/api").Detection[]>(`/api/detections${q}`);
  },
  detection: (id: number) =>
    request<import("../types/api").Detection>(`/api/detections/${id}`),
  evidence: () => request<import("../types/api").Evidence[]>("/api/evidence"),
  events: (params?: { severity?: string; event_type?: string; pid?: number }) => {
    const sp = new URLSearchParams();
    if (params?.severity) sp.set("severity", params.severity);
    if (params?.event_type) sp.set("event_type", params.event_type);
    if (params?.pid != null) sp.set("pid", String(params.pid));
    const q = sp.toString() ? `?${sp}` : "";
    return request<import("../types/api").EventItem[]>(`/api/events${q}`);
  },
  timeline: () => request<import("../types/api").TimelineResponse>("/api/timeline"),
  scan: (body?: {
    pids?: number[];
    max_processes?: number;
    min_score_to_store?: number;
  }) =>
    request<import("../types/api").ScanResponse>("/api/scan", {
      method: "POST",
      body: JSON.stringify(body ?? { max_processes: 50 }),
    }),
  scenarios: () =>
    request<import("../types/api").ScenarioRunResponse>("/api/tests/scenarios", {
      method: "POST",
    }),
  forensicCollect: (
    pid: number,
    body?: {
      min_score_to_store?: number;
      include_memory?: boolean;
      include_fds?: boolean;
      include_network?: boolean;
      include_timeline?: boolean;
    },
  ) =>
    request<import("../types/api").ForensicCollectResponse>(
      `/api/forensics/collect/${pid}`,
      {
        method: "POST",
        body: JSON.stringify(body ?? {}),
      },
    ),
  reports: () => request<import("../types/api").ReportListResponse>("/api/reports"),
  generateReport: () =>
    request<import("../types/api").ReportMetadata>("/api/reports/generate", {
      method: "POST",
    }),
  report: (reportId: string) =>
    request<import("../types/api").InvestigationReport>(`/api/reports/${reportId}`),
  ebpfStatus: () => request<import("../types/api").EbpfStatus>("/api/ebpf/status"),
  ebpfAttach: () =>
    request<import("../types/api").EbpfStatus>("/api/ebpf/attach", { method: "POST" }),
  ebpfDetach: () =>
    request<import("../types/api").EbpfStatus>("/api/ebpf/detach", { method: "POST" }),
  ebpfEvents: (limit = 50) =>
    request<import("../types/api").EbpfEventsResponse>(`/api/ebpf/events?limit=${limit}`),
  runDemo: () =>
    request<import("../types/api").DemoRunResponse>("/api/demo/run", { method: "POST" }),
};
