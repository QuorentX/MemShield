# Architecture

## Target architecture

```
Linux Kernel
    |
    v
Runtime Monitoring Layer
    +-- Process Monitor
    +-- Memory Monitor
    +-- File Descriptor Monitor
    +-- Network Monitor
    +-- Optional eBPF Monitor
    |
    v
Evidence Collector
    |
    v
Detection Engine (fileless / memory anomaly / anti-forensics)
    |
    v
Correlation Engine → Risk Scoring Engine
    |
    v
SQLite (PostgreSQL-ready) → FastAPI → React Dashboard
```

## Phase 1 implemented

- System / process / memory-map collectors
- SQLite foundation
- FastAPI health, system, processes, memory

## Phase 2 implemented

```
Collectors (process, maps, FD targets)
        |
        v
Fileless Detector ──┐
                    ├──> Risk Scoring (overlap-aware) ──> Evidence + Detections
Anti-Forensics ─────┘
```

- `POST /api/scan`
- `GET /api/detections`, `GET /api/evidence`
- SHA-256 evidence packages under `evidence/`

## Phase 3 implemented

- Network collector + `SUSPICIOUS_NETWORK_CONNECTION`
- Events / timeline / statistics APIs
- Benign scenario suite (`TEST-001` … `TEST-006`)

## Phase 4 implemented

- React dashboard (Vite + TypeScript + Tailwind + Recharts)
- Routes: overview, risk, processes, detections, memory, timeline, evidence, reports

## Phase 5 implemented

- `POST /api/forensics/collect/{pid}` — privileged single-process forensic collection
- Evidence source `forensic_collect` with extended payload (system snapshot, prior detections, related events)
- `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/{report_id}`
- JSON reports under `reports/` with SHA-256 chain-of-custody metadata

## Phase 6 implemented

- Optional BCC loader (`sched_process_exec` tracepoint)
- `GET/POST /api/ebpf/*` status, attach, detach, events
- Automatic fallback to `/proc` + `psutil` when eBPF unavailable
- Reference BPF sources under `ebpf/`

## Design principles

1. Defensive observation only
2. Indicators ≠ malware proof
3. No default memory content dumps
4. Graceful degradation without eBPF / without root
5. Database URL abstraction for later PostgreSQL
