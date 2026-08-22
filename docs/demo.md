# MemShield — Demo & Viva Guide

**Duration:** 10–15 minutes (API script + dashboard walkthrough)

---

## Before you present

### Terminal 1 — Backend (WSL/Ubuntu)

```bash
cd /mnt/d/Projects/MemShield/backend   # or your clone path
source .venv/bin/activate
pip install -r requirements.txt        # first time only
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

For **full memory maps** on all PIDs (optional lab demo):

```bash
sudo .venv/bin/uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Terminal 2 — Frontend

```bash
cd /mnt/d/Projects/MemShield/frontend
npm install    # first time only
npm run dev
```

Open **http://127.0.0.1:5173** in your browser (Windows host is fine — Vite proxies `/api` to `:8000`).

### Terminal 3 — Automated API demo (optional opener)

```bash
cd /mnt/d/Projects/MemShield
chmod +x scripts/demo.sh
./scripts/demo.sh
```

---

## 1-minute elevator pitch

> **MemShield** is a defensive Linux runtime forensics framework. It monitors processes, `/proc` memory mappings, file descriptors, and network metadata to surface **indicators of suspicion** for fileless and anti-forensics behavior — not malware verdicts. It scores risk with overlap-aware rules, preserves SHA-256 evidence packages, and presents everything in a SOC-style dashboard.

---

## Dashboard walkthrough (8–10 min)

### Step 1 — Overview

| Show | Say |
|------|-----|
| Stat cards (processes, suspicious, risk) | Live host inventory via `psutil` |
| **Run Scan** button | Triggers `POST /api/scan` — bounded process scan |
| Severity + risk charts | Populated after scan stores detections |
| **Host** panel → eBPF mode | Phase 6 optional layer; `fallback` is normal without BCC/sudo |

**Talking point:** Indicators are suspicion signals for investigation, not proof of malice.

---

### Step 2 — Risk

- Severity distribution and anti-forensics bands
- Highest score and detection count
- Explain **0–100 risk** with overlap groups (related indicators not double-counted)

---

### Step 3 — Processes

- Live process table
- Click a **process you own** (same user as backend) → Process detail
- **Collect Forensics** → `POST /api/forensics/collect/{pid}` (Phase 5)
- **Memory View** → `/proc/maps` metadata only

**If permission error on PID 155:**  
> Expected on Linux — `/proc/<pid>/maps` for another user's process needs root. Use your own shell PID or `sudo` backend. See `docs/permissions.md`.

---

### Step 4 — Detections

- Filter by severity
- Open a detection → indicators, explanation, risk score
- Link to evidence ID

---

### Step 5 — Memory

- Enter **your own PID** (`echo $$` in WSL)
- Show regions: anonymous executable, RWX, memfd, deleted mappings
- Emphasize: **metadata only — no memory dumps**

---

### Step 6 — Timeline

- Chronological events: `scan.completed`, `detection.generated`, `forensics.collected`
- Shows correlation across the investigation

---

### Step 7 — Evidence

- Evidence packages with `EVD-…` IDs
- SHA-256 hash = chain of custody
- Sources: `runtime_scan`, `forensic_collect`

---

### Step 8 — Reports

- **Generate Report** → `POST /api/reports/generate`
- Download JSON — includes statistics, detections, evidence summary, timeline
- **Run Scenarios** → benign TEST-001…006 academic validation

---

### Step 9 — eBPF (optional, Linux + BCC + sudo)

```bash
curl http://127.0.0.1:8000/api/ebpf/status
curl -X POST http://127.0.0.1:8000/api/ebpf/attach
curl http://127.0.0.1:8000/api/ebpf/events
```

Or use **Attach** on Overview → Host panel.

---

## Benign scenarios (examiner question prep)

| ID | What it tests | Expected |
|----|---------------|----------|
| TEST-001 | Normal process | LOW |
| TEST-002 | Anonymous executable mapping | HIGH |
| TEST-003 | Deleted executable | HIGH |
| TEST-004 | Multiple indicators | CRITICAL |
| TEST-005 | memfd FD | HIGH |
| TEST-006 | Short-lived /tmp metadata | MEDIUM |

Run from Reports page or:

```bash
curl -X POST http://127.0.0.1:8000/api/tests/scenarios
```

---

## Common examiner questions

**Q: Is this malware?**  
A: No. MemShield reports indicators of suspicion. It does not execute payloads or dump memory contents.

**Q: Why Linux?**  
A: Fileless indicators come from `/proc` maps, FD targets, and runtime process state — native on Linux kernels.

**Q: What if eBPF is unavailable?**  
A: Graceful fallback to `/proc` + `psutil`. The API still works.

**Q: How is evidence integrity preserved?**  
A: JSON written once; SHA-256 over file bytes; metadata in SQLite.

**Q: Windows development?**  
A: API and dashboard run for dev; full `/proc` collection needs Linux or fake `proc_root` in tests.

---

## Quick API cheat sheet

```bash
# Health
curl -s http://127.0.0.1:8000/api/health | python3 -m json.tool

# Scan
curl -s -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"max_processes": 40, "min_score_to_store": 1}' | python3 -m json.tool

# Forensic collect (your PID)
curl -s -X POST http://127.0.0.1:8000/api/forensics/collect/$$ | python3 -m json.tool

# Report
curl -s -X POST http://127.0.0.1:8000/api/reports/generate | python3 -m json.tool

# Interactive docs
# http://127.0.0.1:8000/docs
```

---

## Troubleshooting during demo

| Problem | Fix |
|---------|-----|
| Dashboard empty | Backend not running on :8000 |
| Memory 403 | Use own PID or `sudo` uvicorn |
| eBPF fallback | Install `python3-bpfcc`, run backend with `sudo` |
| Scan stores 0 detections | Lower `min_score_to_store` or scan more processes |
| `ModuleNotFoundError: fastapi` | `pip install -r requirements.txt` in venv |

---

## Architecture slide (one diagram)

```
Linux /proc + psutil  →  Collectors  →  Detectors  →  Risk Engine
                              ↓              ↓
                        Evidence (SHA-256)  Detections
                              ↓
                         SQLite  →  FastAPI  →  React Dashboard
                              ↑
                    Optional eBPF (exec telemetry)
```

---

## Ethical closing line

> MemShield is strictly defensive — for academic research, SOC visibility, and digital forensics education. It must not be used to build malware or evade detection.
