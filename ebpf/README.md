# Optional eBPF monitoring (Phase 6)

MemShield can attach a **defensive** `sched_process_exec` tracepoint via Python BCC when:

- Linux host with BPF filesystem (`/sys/fs/bpf`)
- `bcc` Python package installed (distro package or `pip install bcc` where supported)
- Backend started with sufficient privileges (`sudo` or `CAP_BPF`)

If any requirement is missing, MemShield **falls back** to `/proc` + `psutil` — the default path used in development and on Windows.

## API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/ebpf/status` | Probe + attach state |
| POST | `/api/ebpf/attach` | Attach exec monitor |
| POST | `/api/ebpf/detach` | Detach monitor |
| GET | `/api/ebpf/events` | Buffered exec events (when attached) |

## Ubuntu lab setup

```bash
sudo apt install bpfcc-tools linux-headers-$(uname -r) python3-bpfcc
cd backend
sudo .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
curl -X POST http://127.0.0.1:8000/api/ebpf/attach
curl http://127.0.0.1:8000/api/ebpf/events
```

## Files

| File | Purpose |
|------|---------|
| `process_monitor.bpf.c` | libbpf reference skeleton |
| `filesystem_monitor.bpf.c` | Reserved placeholder |
| `Makefile` | Optional clang BPF object build |
| `../backend/app/ebpf/loader.py` | BCC runtime loader used by the API |

## Ethics

- Exec **metadata** only (pid, comm, filename path string)
- No memory dumps, no syscall blocking, no injection
- Indicators remain suspicion signals, not malware verdicts
