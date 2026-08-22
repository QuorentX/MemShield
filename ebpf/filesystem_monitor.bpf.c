/* MemShield — filesystem observation placeholder (future work).
 *
 * Intentionally not enabled in Phase 6. MemShield remains defensive and does
 * not implement stealthy hooks or anti-forensics evasion.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";
