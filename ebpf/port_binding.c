#include "vmlinux.h"
#include "events.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char __license[] __attribute__((section("license"), used)) = "GPL";

#define AF_INET 2
#define AF_INET6 10

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("kprobe/__sys_bind")
int kprobe____sys_bind(struct pt_regs *ctx)
{
    struct sockaddr *umyaddr = (struct sockaddr *)PT_REGS_PARM2(ctx);

    struct sockaddr sa = {};
    if (bpf_probe_read_user(&sa, sizeof(sa), umyaddr))
        return 0;

    if (sa.sa_family != AF_INET && sa.sa_family != AF_INET6)
        return 0;

    struct bind_event_t *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;

    __u64 id = bpf_get_current_pid_tgid();
    evt->pid = id >> 32;
    evt->uid = bpf_get_current_uid_gid();
    evt->family = sa.sa_family;

    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));

    if (sa.sa_family == AF_INET)
    {
        struct sockaddr_in sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), umyaddr);
        evt->port = __builtin_bswap16(sin.sin_port);
        __builtin_memcpy(evt->addr4, &sin.sin_addr.s_addr, 4);
    }
    else
    {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), umyaddr);
        evt->port = __builtin_bswap16(sin6.sin6_port);
        __builtin_memcpy(evt->addr6, &sin6.sin6_addr, 16);
    }

    bpf_ringbuf_submit(evt, 0);
    return 0;
}