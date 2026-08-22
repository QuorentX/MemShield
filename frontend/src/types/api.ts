export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | string;

export interface HealthResponse {
  status: string;
  app: string;
  version: string;
  platform_supported: boolean;
  platform: string;
  message: string;
}

export interface SystemInfo {
  hostname: string;
  platform: string;
  platform_release: string;
  architecture: string;
  python_version: string;
  supported_os: boolean;
  warning?: string | null;
  collector_version: string;
  memory_total?: number | null;
  memory_percent?: number | null;
  cpu_count_logical?: number | null;
}

export interface ProcessSummary {
  pid: number;
  ppid?: number | null;
  name: string;
  username?: string | null;
  uid?: number | null;
  exe?: string | null;
  status?: string | null;
  cpu_percent?: number | null;
  memory_percent?: number | null;
  memory_rss?: number | null;
  create_time?: number | null;
}

export interface ProcessDetail extends ProcessSummary {
  cmdline?: string | null;
  cmdline_list: string[];
  parent_name?: string | null;
  children: number[];
  num_threads?: number | null;
  cwd?: string | null;
  access_restricted: boolean;
  notes: string[];
}

export interface MemoryMapRegion {
  start_address: string;
  end_address: string;
  size: number;
  permissions: string;
  readable: boolean;
  writable: boolean;
  executable: boolean;
  private: boolean;
  pathname?: string | null;
  is_anonymous: boolean;
  is_special: boolean;
  flag_anonymous_executable: boolean;
  flag_writable_executable: boolean;
  flag_memfd: boolean;
  flag_deleted: boolean;
}

export interface ProcessMemoryResponse {
  pid: number;
  region_count: number;
  executable_count: number;
  anonymous_count: number;
  anonymous_executable_count: number;
  writable_executable_count: number;
  regions: MemoryMapRegion[];
  source: string;
  note: string;
}

export interface Detection {
  id: number;
  created_at?: string | null;
  pid: number;
  ppid?: number | null;
  process_name: string;
  exe?: string | null;
  cmdline?: string | null;
  detection_type: string;
  severity: Severity;
  risk_score: number;
  antiforensics_score: number;
  antiforensics_band: string;
  indicators: string[];
  explanation: string;
  status: string;
  evidence_id?: number | null;
  details?: Record<string, unknown> | null;
}

export interface Evidence {
  id: number;
  evidence_id: string;
  acquisition_time?: string | null;
  collector_version: string;
  source: string;
  analysis_status: string;
  sha256: string;
  file_path?: string | null;
  pid: number;
  process_name?: string | null;
  risk_score?: number | null;
  severity?: string | null;
  indicators: string[];
}

export interface EventItem {
  id: number;
  timestamp?: string | null;
  event_type: string;
  severity: Severity;
  pid?: number | null;
  message: string;
  details?: Record<string, unknown> | null;
  detection_type?: string | null;
}

export interface TimelineResponse {
  total: number;
  events: EventItem[];
  disclaimer: string;
}

export interface Statistics {
  total_processes: number;
  monitored_processes: number;
  suspicious_processes: number;
  high_risk_processes: number;
  critical_detections: number;
  total_detections: number;
  total_events: number;
  total_evidence: number;
  severity_distribution: Record<string, number>;
  risk_distribution: Record<string, number>;
  current_risk_level: string;
  highest_risk_score: number;
  antiforensics_band_distribution: Record<string, number>;
  note: string;
}

export interface ScanResponse {
  scanned: number;
  stored_detections: number;
  highest_score: number;
  results: Array<{
    pid: number;
    process_name: string;
    risk: {
      risk_score: number;
      severity: string;
      indicators: string[];
      explanation: string;
    };
    detection_id?: number | null;
    evidence_id?: string | null;
    memory_available: boolean;
    errors: string[];
  }>;
  disclaimer: string;
}

export interface ScenarioRunResponse {
  total: number;
  passed: number;
  failed: number;
  results: Array<{
    test_id: string;
    name: string;
    expected_severity: string;
    actual_severity: string;
    risk_score: number;
    indicators: string[];
    passed: boolean;
    explanation: string;
  }>;
  disclaimer: string;
}

export interface ForensicCollectResponse {
  pid: number;
  process_name: string;
  evidence_id: string;
  detection_id?: number | null;
  risk: {
    risk_score: number;
    severity: Severity;
    indicators: string[];
    explanation: string;
  };
  antiforensics_band: string;
  memory_available: boolean;
  errors: string[];
  disclaimer: string;
}

export interface ReportMetadata {
  report_id: string;
  generated_at: string;
  generator_version: string;
  sha256: string;
  file_path: string;
  detection_count: number;
  evidence_count: number;
  event_count: number;
}

export interface ReportListResponse {
  total: number;
  reports: ReportMetadata[];
  disclaimer: string;
}

export interface InvestigationReport {
  report_id: string;
  generated_at: string;
  generator_version: string;
  sha256: string;
  product: string;
  disclaimer: string;
  system: Record<string, unknown>;
  statistics: Statistics;
  detections: Detection[];
  evidence_summary: Evidence[];
  timeline: EventItem[];
  chain_of_custody: Record<string, unknown>;
}

export interface EbpfStatus {
  mode: "attached" | "available" | "fallback" | string;
  attached: boolean;
  events_buffered: number;
  program: string;
  probe: {
    linux: boolean;
    bpf_fs_mounted: boolean;
    bcc_available: boolean;
    privileged: boolean;
    kernel_release: string;
    can_attach: boolean;
    message: string;
  };
  disclaimer: string;
}

export interface EbpfEventsResponse {
  total: number;
  events: Array<{
    timestamp: string;
    pid: number;
    comm: string;
    filename?: string | null;
    source: string;
  }>;
  disclaimer: string;
}

export interface DemoRunResponse {
  scan_scanned: number;
  scan_stored: number;
  scenarios_passed: number;
  scenarios_total: number;
  demo_detections_stored: number;
  report_id?: string | null;
  scenario_results: Array<{
    test_id: string;
    name: string;
    expected_severity: string;
    actual_severity: string;
    risk_score: number;
    indicators: string[];
    passed: boolean;
    explanation: string;
  }>;
  message: string;
  disclaimer: string;
}
