#!/usr/bin/env bash
# MemShield academic demo — run from WSL/Ubuntu with backend on :8000
set -euo pipefail

API="${MEMSHIELD_API:-http://127.0.0.1:8000}"
BOLD='\033[1m'
DIM='\033[2m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

section() { echo -e "\n${BOLD}${CYAN}=== $1 ===${NC}"; }
ok()      { echo -e "${GREEN}✓${NC} $1"; }
note()    { echo -e "${DIM}→ $1${NC}"; }
warn()    { echo -e "${YELLOW}!${NC} $1"; }

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required"
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required (for JSON formatting)"
  exit 1
fi

json() { python3 -m json.tool 2>/dev/null || cat; }

section "MemShield live demo"
note "API: $API"
note "Dashboard: http://127.0.0.1:5173 (start with: cd frontend && npm run dev)"

section "1. Health & platform"
curl -sf "$API/api/health" | json
HEALTH=$(curl -sf "$API/api/health")
VERSION=$(echo "$HEALTH" | python3 -c "import sys,json; print(json.load(sys.stdin)['version'])")
ok "Backend v$VERSION responding"

section "2. System snapshot"
curl -sf "$API/api/system" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Host:     {d['hostname']}\")
print(f\"  Platform: {d['platform']} {d['platform_release']}\")
print(f\"  Arch:     {d['architecture']}\")
print(f\"  Collector:{d['collector_version']}\")
"

section "3. Process inventory (sample)"
curl -sf "$API/api/processes" | python3 -c "
import sys, json
procs = json.load(sys.stdin)
for p in procs[:8]:
    print(f\"  PID {p['pid']:>6}  {p['name']:<20}  user={p.get('username') or '?'}\")
if len(procs) > 8:
    print(f'  … and {len(procs) - 8} more')
"
PROC_COUNT=$(curl -sf "$API/api/processes" | python3 -c "import sys,json; print(len(json.load(sys.stdin)))")
ok "$PROC_COUNT processes visible"

section "4. Runtime scan"
SCAN=$(curl -sf -X POST "$API/api/scan" \
  -H "Content-Type: application/json" \
  -d '{"max_processes": 40, "min_score_to_store": 1}')
echo "$SCAN" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Scanned:   {d['scanned']}\")
print(f\"  Stored:    {d['stored_detections']} detections\")
print(f\"  Highest:   {d['highest_score']}\")
"
ok "Scan complete"

section "5. Detections (top 5)"
DET=$(curl -sf "$API/api/detections?limit=5")
echo "$DET" | python3 -c "
import sys, json
rows = json.load(sys.stdin)[:5]
if not rows:
    print('  (none stored — try lower min_score or scan more processes)')
for r in rows:
    ind = ', '.join((r.get('indicators') or [])[:3])
    print(f\"  [{r['severity']}] PID {r['pid']} {r['process_name']} score={r['risk_score']}  {ind}\")
"

section "6. Evidence chain-of-custody"
curl -sf "$API/api/evidence?limit=3" | python3 -c "
import sys, json
for e in json.load(sys.stdin)[:3]:
    print(f\"  {e['evidence_id']}  sha256={e['sha256'][:16]}…  source={e['source']}\")
"

section "7. Benign academic scenarios (TEST-001…006)"
SCEN=$(curl -sf -X POST "$API/api/tests/scenarios")
echo "$SCEN" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Passed: {d['passed']}/{d['total']}\")
for r in d['results']:
    mark = 'PASS' if r['passed'] else 'FAIL'
    print(f\"    {r['test_id']} {mark}  {r['name']}  → {r['actual_severity']} ({r['risk_score']})\")
"
ok "Scenario validation"

MY_PID=$$
section "8. Forensic collect (your shell PID $MY_PID)"
FC=$(curl -sf -X POST "$API/api/forensics/collect/$MY_PID" \
  -H "Content-Type: application/json" \
  -d '{"min_score_to_store": 100}')
echo "$FC" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Evidence: {d.get('evidence_id') or 'n/a'}\")
print(f\"  Score:    {d['risk']['risk_score']}  ({d['risk']['severity']})\")
print(f\"  Memory:   {'yes' if d.get('memory_available') else 'no / permission limited'}\")
" || warn "Forensic collect failed (process may have exited)"

section "9. Investigation report"
REPORT=$(curl -sf -X POST "$API/api/reports/generate")
REPORT_ID=$(echo "$REPORT" | python3 -c "import sys,json; print(json.load(sys.stdin)['report_id'])")
echo "$REPORT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Report:    {d['report_id']}\")
print(f\"  SHA-256:   {d['sha256'][:32]}…\")
print(f\"  Detections:{d['detection_count']}  Evidence:{d['evidence_count']}  Events:{d['event_count']}\")
"
ok "Report saved to reports/${REPORT_ID}.json"

section "10. eBPF status (optional)"
EBPF=$(curl -sf "$API/api/ebpf/status")
echo "$EBPF" | python3 -c "
import sys, json
d = json.load(sys.stdin)
p = d['probe']
print(f\"  Mode:      {d['mode']}\")
print(f\"  Message:   {p['message']}\")
print(f\"  BCC:       {p['bcc_available']}  Privileged: {p['privileged']}\")
"
if echo "$EBPF" | python3 -c "import sys,json; exit(0 if json.load(sys.stdin)['probe']['can_attach'] else 1)" 2>/dev/null; then
  note "Attaching eBPF monitor…"
  curl -sf -X POST "$API/api/ebpf/attach" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f\"  Attached: {d['attached']}\")"
  ls /bin/ls >/dev/null
  sleep 1
  curl -sf "$API/api/ebpf/events?limit=5" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(f\"  Buffered exec events: {d['total']}\")
for e in d['events'][-3:]:
    print(f\"    PID {e['pid']} {e['comm']}\")
" || true
  curl -sf -X POST "$API/api/ebpf/detach" >/dev/null
  ok "eBPF attach/detach demo"
else
  warn "eBPF attach skipped (needs Linux + BCC + sudo backend)"
fi

section "11. Statistics summary"
curl -sf "$API/api/statistics" | python3 -c "
import sys, json
s = json.load(sys.stdin)
print(f\"  Risk level:   {s['current_risk_level']}\")
print(f\"  Detections:   {s['total_detections']}\")
print(f\"  Evidence:     {s['total_evidence']}\")
print(f\"  Suspicious:   {s['suspicious_processes']} processes\")
"

section "Demo complete"
echo -e "${GREEN}${BOLD}Open the dashboard for the visual walkthrough:${NC}"
echo "  http://127.0.0.1:5173"
echo ""
echo "Suggested UI order:"
echo "  Overview → Run Scan → Detections → Memory (your PID) →"
echo "  Timeline → Evidence → Reports → Generate Report"
echo ""
note "Full presenter guide: docs/demo.md"
