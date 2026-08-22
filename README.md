# MemShield

**MemShield: Dynamic Runtime Memory Forensics and Anti-Forensics Detection Framework for Fileless Malware on Linux Kernels**

Subtitle: **Dynamic Runtime Memory Forensics & Anti-Forensics Detection**

---

## Abstract

Fileless malware and memory-resident threats can execute with little or no conventional filesystem footprint. Traditional scanners that rely primarily on on-disk artifacts may therefore miss critical runtime activity. **MemShield** is a defensive Linux security and digital-forensics research framework that continuously monitors processes, memory mappings, file descriptors, and related runtime signals to surface **indicators of suspicion**—not proof of malice—and to preserve forensic evidence for investigation.

## Problem Statement

Conventional malware detection leans heavily on filesystem artifacts (binaries, scripts, persistence files). Fileless and memory-backed execution techniques may leave only volatile traces in process address spaces, anonymous mappings, `memfd` regions, or deleted-but-mapped executables. Investigators need runtime visibility into `/proc`, memory permissions, and process relationships.

## Motivation

Academic and SOC environments need a transparent, rule-based platform to:

- observe Linux runtime state safely,
- flag fileless and anti-forensics **indicators**,
- correlate signals into risk scores,
- retain chain-of-custody-oriented evidence,
- present findings in a professional dashboard.

## Objectives

- Monitor Linux runtime processes
- Analyze `/proc/<pid>/maps` memory mappings
- Identify fileless-execution indicators
- Detect anti-forensic indicators
- Correlate signals and generate risk scores
- Preserve forensic evidence
- Provide a security dashboard (later phase)

## Current Status — Phase 6 Complete (MVP)

| Component | Status |
|-----------|--------|
| Backend collectors + detectors | Done (Phases 1–3) |
| React SOC dashboard | Done (Phase 4) |
| Forensic collect + reports APIs | Done (Phase 5) |
| Optional eBPF exec telemetry | Done (Phase 6) |

## Features (Phase 6)

- `GET /api/ebpf/status` — probe BCC/BPF availability
- `POST /api/ebpf/attach` / `detach` — optional `sched_process_exec` monitor
- `GET /api/ebpf/events` — buffered exec metadata when attached
- Graceful fallback to `/proc` + `psutil` when eBPF unavailable
- Dashboard Host panel shows eBPF mode + attach control

## Features (Phase 5)

- `POST /api/forensics/collect/{pid}` — operator-initiated forensic metadata collection (always writes evidence)
- `GET /api/reports` — list server-generated investigation reports
- `POST /api/reports/generate` — build JSON report from stored detections, evidence, and timeline
- Dashboard: **Collect Forensics** on process detail, **Generate Report** on Reports page

## Features (Phase 4)

- React + TypeScript + Vite + Tailwind dashboard
- Overview, Risk, Processes, Detections, Memory, Timeline, Evidence, Reports
- Live scan button and benign scenario runner
- Charts via Recharts

### Frontend setup

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173 (backend must be on :8000).

**Live demo:** see [docs/demo.md](docs/demo.md) and run `./scripts/demo.sh` from WSL/Ubuntu.

## Installation

### Prerequisites

- Python **3.12+**
- Linux recommended for full `/proc` memory monitoring (Ubuntu 22.04+ / 24.04+)
- Git

> On Windows/macOS the API still starts for development. Process listing via `psutil` works; `/proc` memory-map collection returns HTTP 501 unless a test `proc_root` is used.

### Backend setup

```bash
cd backend
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

### Environment (optional)

```bash
# Linux example
export MEMSHIELD_DEBUG=true
# Windows PowerShell
$env:MEMSHIELD_DEBUG="true"
```

## Usage — Run the backend

From the `backend` directory (with venv active):

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open interactive docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

### Example scan (Ubuntu)

```bash
curl -s -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"pids":[1],"max_processes":1}' | python3 -m json.tool

curl -s http://127.0.0.1:8000/api/detections | python3 -m json.tool | head
curl -s http://127.0.0.1:8000/api/evidence | python3 -m json.tool | head
```

## Testing

```bash
cd backend
pytest -v
```

## Detection Methodology

Phase 2 classifies runtime signals as **indicators of suspicion**. See `docs/detection-rules.md`.

## Risk Scoring

Overlap-aware rule weights normalized to 0–100. Related indicators in the same overlap group are not fully double-counted.

## API Documentation (Phase 1 + 2)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | App metadata |
| GET | `/api/health` | Health + platform support |
| GET | `/api/system` | Host information |
| GET | `/api/processes` | List processes |
| GET | `/api/processes/{pid}` | Process detail |
| GET | `/api/processes/{pid}/memory` | Memory map metadata |
| POST | `/api/scan` | Run defensive indicator scan |
| GET | `/api/detections` | List detections |
| GET | `/api/detections/{id}` | Detection detail |
| GET | `/api/evidence` | List evidence records |
| GET | `/api/evidence/{id}` | Evidence detail |
| GET | `/api/processes/{pid}/network` | Process network metadata |
| GET | `/api/events` | List events |
| GET | `/api/events/{id}` | Event detail |
| GET | `/api/timeline` | Chronological timeline |
| GET | `/api/statistics` | Dashboard statistics |
| POST | `/api/tests/scenarios` | Run benign academic scenarios |
| POST | `/api/forensics/collect/{pid}` | Forensic metadata collection for one process |
| GET | `/api/reports` | List investigation reports |
| POST | `/api/reports/generate` | Generate investigation report |
| GET | `/api/reports/{report_id}` | Download report JSON |
| GET | `/api/ebpf/status` | eBPF probe + attach state |
| POST | `/api/ebpf/attach` | Attach exec telemetry (Linux + BCC + privileges) |
| POST | `/api/ebpf/detach` | Detach eBPF monitor |
| GET | `/api/ebpf/events` | Buffered exec events |

## Limitations

- eBPF requires Linux, BCC, and elevated privileges to attach
- Memory **content** is never dumped; maps/FD metadata only
- Non-Linux hosts cannot read real `/proc` maps during live scans
- Indicators ≠ malware proof

## Documentation

- `docs/architecture.md` — system design
- `docs/detection-rules.md` — indicator catalog
- `docs/forensic-methodology.md` — evidence and reports
- `docs/demo.md` — viva / presentation walkthrough
- `docs/permissions.md` — `/proc` and eBPF privileges
- `docs/testing.md` — automated and manual tests
- `ebpf/README.md` — optional eBPF setup

## Ethical / Security Considerations

MemShield is strictly a **defensive** research and forensics platform. It must not be used to build malware, steal credentials, escalate privileges, or evade detection. The API does not expose arbitrary command execution.

## License

MIT — see `LICENSE`.
