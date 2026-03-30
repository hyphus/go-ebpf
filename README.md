# go-ebpf PoC

A PoC real-time eBPF-based process monitoring tool written in Go. It tracks process executions, file mappings (shared libraries, executables), and network port bindings using Linux kernel probes.

## Features

- **Container-Aware Monitoring**: Detects and differentiates processes running in Docker containers, Kubernetes pods, or on the host system.
- **Dynamic Process Table**: Displays a live-updating table of processes with their container context, bound ports, and loaded files (shared libraries, mapped executables).
- **Event Streaming**: In verbose mode, streams detailed event logs for each kernel event.
- **Multi-Object Support**: Loads multiple eBPF object files independently, with failure isolation.
- **Auto-Attachment**: Automatically attaches kprobes and tracepoints based on program names.
- **Flexible Configuration**: Supports environment variables and command-line flags.

## What it does

The tool loads eBPF programs from `.o` files in a specified directory, attaches them to kernel hooks for process execution (`security_bprm_check`), file mapping (`security_mmap_file`), and port binding events. It aggregates and displays process activities in a user-friendly format.

- **Default Mode**: Shows a table grouped by process name, listing unique ports and files each process has accessed.
- **Verbose Mode**: Outputs raw event details for debugging and detailed monitoring.

## Requirements

- Linux kernel with eBPF support (v4.14+ recommended).
- `clang` and `llvm` for compiling eBPF code.
- Go 1.19+ for building the Go application.
- Privileged access (e.g., `sudo` or container with `--privileged`).

## Build

1. Install dependencies:
   ```sh
   go install github.com/cilium/ebpf/cmd/bpf2go@latest
   ```

2. Generate vmlinux.h (for kernel types):
   ```sh
   bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/vmlinux.h
   ```

3. Build eBPF and Go binary:
   ```sh
   ./build.sh
   ```

## Usage

Run the tool with sudo for eBPF access:

```sh
sudo ./go-ebpf [flags]
```

### Command-Line Flags

- `--objects-dir` (default: `./ebpf`): Directory containing eBPF `.o` files.
- `--objects`: Comma-separated list of eBPF object file paths (overrides `--objects-dir`).
- `--event-maps`: Comma-separated map names to monitor (auto-detects if empty).
- `--attach-mode` (default: `auto`): `auto` or `none` for probe attachment.
- `--perf-buffer-bytes` (default: `4096`): Buffer size for perf event readers.
- `--stdout-queue` (default: `1024`): Queue size for stdout buffering.
- `--verbose`: Enable verbose event logging instead of the summary table.

### Environment Variables (with defaults)

- `EBPF_OBJECTS_DIR` (default: `./ebpf`)
- `EBPF_OBJECTS` (default: empty)
- `EBPF_EVENT_MAPS` (default: empty)
- `EBPF_ATTACH_MODE` (default: `auto`)
- `EBPF_PERF_BUFFER_BYTES` (default: `4096`)
- `EBPF_STDOUT_QUEUE` (default: `1024`)
- `EBPF_VERBOSE` (default: `false`)

### Expected Naming for Auto-Attach

Programs are attached based on names:
- kprobe: `kprobe:<symbol>`, `kprobe__<symbol>`, `kprobe/<symbol>`
- tracepoint: `tracepoint:<group>:<name>`, `tracepoint__<group>__<name>`, `tracepoint/<group>/<name>`

## Container Detection

The tool automatically detects container context by analyzing process cgroups:

- **Docker**: Detected via `/docker/<container-id>` patterns in `/proc/[pid]/cgroup`. Shows the first 12 characters of the container ID.
- **Kubernetes**: Detected via `/kubepods` patterns in `/proc/[pid]/cgroup`. Extracts pod UID and namespace information from cgroup paths.
- **Host**: Processes not in any container show as `host`.

Note: Container detection works on any system with cgroup access. Cgroup v1 and v2 hierarchies are supported.

## Output Formats

### Default Mode (Table View)
A live-updating table showing processes and their activities, grouped by process name and container context:

```
PROCESS    CONTAINER           PORTS    FILENAMES
bash       host                -        /usr/bin/ls,libc.so.6,...
dockerd    docker:a1b2c3d4     2376     /usr/bin/runc,local-kv.db,...
nginx      k8s:default:nginx   80,443   /usr/sbin/nginx,libc.so.6,...
```

- Refreshes every 2 seconds.
- Groups by process name and container context.
- Container column shows:
  - `host` - process on the host system
  - `docker:<short-id>` - process in a Docker container
  - `k8s:<namespace>:<pod>` - process in a Kubernetes pod
- Lists unique ports and files per process.

### Verbose Mode
Streams one line per event:

```
task=image_loader.o map=events source=ringbuf lost=0 len=288 event_type=2 pid=1234 ppid=567 uid=1000 command=sshd filename=ld-linux-x86-64.so.2
```

## License

GPL (due to eBPF GPL requirements).
