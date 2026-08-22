# Linux permissions (MemShield)

## `/proc/<pid>/maps`

Reading memory **mapping metadata** for another user's process requires matching UID or root.

| Situation | Result |
|-----------|--------|
| Your own PID | Works |
| Another user's PID | `403 Insufficient permissions` |
| Root backend (`sudo uvicorn …`) | Works for all PIDs |

This is **kernel security**, not a MemShield defect.

## eBPF (Phase 6)

Live exec telemetry requires:

1. Linux with BPF FS mounted
2. Python BCC (`python3-bpfcc` / `bpfcc-tools`)
3. Root or `CAP_BPF` to attach tracepoints

Without these, MemShield reports `mode: fallback` and continues with `/proc` + `psutil`.

## Academic lab recommendation

```bash
# Memory maps + eBPF in a controlled VM
sudo .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
curl -X POST http://127.0.0.1:8000/api/ebpf/attach
```

Never run privileged monitoring on production systems without authorization.
