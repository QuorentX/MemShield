# Testing

## Run tests

```bash
cd backend
pytest -v
```

## Phase 1 coverage

| File | Focus |
|------|--------|
| `test_process_monitor.py` | Process collection |
| `test_memory_detector.py` | Maps parsing + collector with fake `/proc` |
| `test_api.py` | Health, system, process, memory endpoints |
| `test_database.py` | SQLite ORM inserts |
| `test_platform.py` | OS compatibility helper |

## Phase 3 coverage

| File | Focus |
|------|--------|
| `test_phase3.py` | Network detector, events/timeline, statistics, scenarios |

## Phase 5 coverage

| File | Focus |
|------|--------|
| `test_phase5.py` | Forensic collect + reports API |

## Phase 6 coverage

| File | Focus |
|------|--------|
| `test_ebpf.py` | eBPF probe + status/attach API |

## Manual checks (recommended)

See `docs/permissions.md` for `/proc` and eBPF privilege behavior.

Benign scenarios (synthetic metadata only):

| ID | Scenario | Expected |
|----|----------|----------|
| TEST-001 | Normal process | LOW |
| TEST-002 | Anonymous executable mapping | HIGH |
| TEST-003 | Deleted executable | HIGH |
| TEST-004 | Multiple indicators | CRITICAL |
| TEST-005 | Suspicious FD (memfd) | HIGH |
| TEST-006 | Short-lived /tmp metadata | MEDIUM |
