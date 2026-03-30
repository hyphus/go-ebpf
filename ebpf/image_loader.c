#include "vmlinux.h"
#include "events.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define EVENT_EXEC 1
#define EVENT_MMAP 2

char __license[] __attribute__((section("license"), used)) = "GPL";

struct
{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("kprobe/security_bprm_check")
int kprobe__security_bprm_check(struct pt_regs *ctx)
{
    struct linux_binprm *bprm = (struct linux_binprm *)PT_REGS_PARM1(ctx);

    struct image_event_t *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;

    evt->event_type = EVENT_EXEC;

    __u64 id = bpf_get_current_pid_tgid();
    evt->pid = id >> 32;
    evt->uid = bpf_get_current_uid_gid();

    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    evt->ppid = BPF_CORE_READ(task, real_parent, tgid);

    const char *fname = BPF_CORE_READ(bprm, filename);
    bpf_probe_read_kernel_str(evt->filename, sizeof(evt->filename), fname);

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/security_mmap_file")
int kprobe__security_mmap_file(struct pt_regs *ctx)
{
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    if (!file)
        return 0;

    struct path path = {};
    if (BPF_CORE_READ_INTO(&path, file, f_path))
        return 0;

    struct dentry *dentry = path.dentry;
    if (!dentry)
        return 0;

    struct qstr d_name = {};
    if (BPF_CORE_READ_INTO(&d_name, dentry, d_name))
        return 0;

    const unsigned char *name = d_name.name;

    struct image_event_t *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;

    evt->event_type = EVENT_MMAP;

    __u64 id = bpf_get_current_pid_tgid();
    evt->pid = id >> 32;
    evt->uid = bpf_get_current_uid_gid();

    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    evt->ppid = BPF_CORE_READ(task, real_parent, tgid);

    /* bpf_d_path helper may not be available; use basename from dentry */
    bpf_probe_read_kernel_str(evt->filename, sizeof(evt->filename), name);

    bpf_ringbuf_submit(evt, 0);
    return 0;
}