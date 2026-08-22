# Forensic Methodology

## Phase 1 scope

- Collect process metadata via `psutil`
- Parse memory **mapping** metadata from `/proc/<pid>/maps`
- Persist foundation tables for snapshots and events

## Phase 2 scope

### Detection pipeline

1. Resolve target PIDs (`POST /api/scan`)
2. Collect process metadata
3. Optionally collect `/proc/<pid>/maps` and FD symlink targets
4. Run fileless detector
5. Run anti-forensics detector
6. Score with overlap-aware risk engine
7. If score ≥ threshold, write evidence + detection rows

### Evidence / chain of custody

Each evidence package stores:

| Field | Purpose |
|-------|---------|
| `evidence_id` | Unique evidence identifier (`EVD-…`) |
| `acquisition_time` | UTC acquisition timestamp |
| `collector_version` | MemShield collector version |
| `sha256` | Hash of written evidence JSON bytes |
| `source` | e.g. `runtime_scan` |
| `analysis_status` | e.g. `collected` |
| `file_path` | Path under `evidence/` |

Evidence JSON is written once; the hash covers that file. Payload includes process metadata, suspicious mapping summaries, FD samples, and risk details — **not** raw memory dumps.

## Phase 5 scope

### Forensic collection (`POST /api/forensics/collect/{pid}`)

1. Operator selects a PID (dashboard or API)
2. Collect process, maps, FD, and network metadata
3. Run fileless + anti-forensics + network detectors and risk scoring
4. **Always** write an evidence package (`source=forensic_collect`)
5. Optionally persist a detection when `risk_score >= min_score_to_store`
6. Record `forensics.collected` system event

Extended payload fields: `system_snapshot`, `prior_detections`, `related_events`.

### Investigation reports

- `POST /api/reports/generate` aggregates statistics, detections, evidence summaries, and timeline
- Reports stored as `RPT-*.json` under `reports/` with SHA-256
- `GET /api/reports` lists metadata; `GET /api/reports/{id}` returns full JSON

## Explicitly out of scope

- Dumping process memory contents by default
- Modifying target processes
- Malware payloads or evasion tooling
