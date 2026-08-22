# Detection Rules

## Important disclaimer

MemShield reports **indicators of suspicion**, not malware verdicts and not attacker intent.

Severity labels: `INFO` | `LOW` | `MEDIUM` | `HIGH` | `CRITICAL`

---

## Phase 1 — map flags

While parsing `/proc/<pid>/maps`, regions may set:

| Flag | Meaning |
|------|---------|
| `flag_anonymous_executable` | Executable anonymous mapping |
| `flag_writable_executable` | RWX permissions |
| `flag_memfd` | Path contains `/memfd:` |
| `flag_deleted` | Path contains `(deleted)` |

`[vdso]` / `[vsyscall]` / `[vvar]` are not flagged as anonymous-executable.

---

## Phase 2 — fileless indicators

| Code | Weight | Default severity | Notes |
|------|--------|------------------|-------|
| `ANONYMOUS_EXECUTABLE_MEMORY` | 30 | HIGH | Anon + executable |
| `RWX_MEMORY` | 30 | HIGH | rwx mapping |
| `MEMFD_EXECUTABLE` | 25 | HIGH | memfd mapping or FD |
| `DELETED_EXECUTABLE` | 20 | HIGH | `(deleted)` exe/map/FD |
| `EXECUTABLE_WITHOUT_NORMAL_BACKING` | 20 | MEDIUM | Overlaps anon group |
| `UNEXPECTED_EXECUTABLE_PATH` | 15 | MEDIUM | `/tmp`, `/dev/shm`, missing, memfd |

## Phase 2 — anti-forensics indicators

| Code | Weight | Default severity |
|------|--------|------------------|
| `MEMORY_ONLY_EXECUTABLE` | 25 | HIGH |
| `DELETED_EXECUTABLE_RUNNING` | 20 | HIGH |
| `EXE_METADATA_FS_INCONSISTENCY` | 15 | MEDIUM |
| `SUSPICIOUS_PROCESS_RELATIONSHIP` | 10 | LOW |

Anti-forensics score: **0–100** with bands LOW (0–30), MEDIUM (31–60), HIGH (61–80), CRITICAL (81–100).

## Risk scoring (overlap-aware)

Weights are **not** naively summed across related signals.

Overlap groups (max weight kept):

- `exec_backing`: anonymous / without-backing / memory-only
- `rwx`
- `memfd`
- `deleted`
- `unexpected_path`
- `fs_inconsistency`
- `relationship`
- `network` (reserved)

Final risk score is clamped to **0–100**. A small boost (≤10) may be added from the anti-forensics score when AF-category indicators are present.

`SUSPICIOUS_NETWORK_CONNECTION` (+15) fires when connection metadata correlates with fileless/deleted indicators (e.g. listen + anon/memfd, deleted exe + established, abused ports).
