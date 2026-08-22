/* MemShield — defensive process exec telemetry (reference / libbpf path).
 *
 * Phase 6 uses the BCC loader in backend/app/ebpf/loader.py with an inline
 * TRACEPOINT_PROBE(sched, sched_process_exec) program for academic demos.
 *
 * This file documents the equivalent libbpf-oriented skeleton.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct exec_event {
	__u32 pid;
	char comm[16];
	char filename[96];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} exec_events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int memshield_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct exec_event event = {};

	event.pid = ctx->pid;
	bpf_get_current_comm(&event.comm, sizeof(event.comm));
	bpf_probe_read_user_str(&event.filename, sizeof(event.filename), (void *)ctx->filename);
	bpf_ringbuf_output(&exec_events, &event, sizeof(event), 0);
	return 0;
}
