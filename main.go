package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

type stdoutWriter struct {
	w    *bufio.Writer
	ch   chan []byte
	done chan struct{}

	dropped atomic.Uint64

	// Reuse buffers to avoid per-event allocations.
	pool sync.Pool
}

func newStdoutWriter(ctx context.Context, queueSize int, logDropsEvery time.Duration) *stdoutWriter {
	if queueSize < 1 {
		queueSize = 1
	}

	sw := &stdoutWriter{
		w:    bufio.NewWriterSize(os.Stdout, 64*1024),
		ch:   make(chan []byte, queueSize),
		done: make(chan struct{}),
	}

	sw.pool.New = func() any {
		// Typical event lines are short; grow if needed.
		b := make([]byte, 0, 1024)
		return b
	}

	go func() {
		ticker := time.NewTicker(logDropsEvery)
		defer ticker.Stop()
		defer close(sw.done)

		defer func() { _ = sw.w.Flush() }()

		var lastLogDropped uint64
		for {
			select {
			case <-ctx.Done():
				// Drain what we can quickly; shutdown path will close the channel.
				for {
					select {
					case line, ok := <-sw.ch:
						if !ok {
							return
						}
						_, _ = sw.w.Write(line)
						_ = sw.w.Flush()
						line = line[:0]
						sw.pool.Put(line)
					default:
						return
					}
				}
			case line, ok := <-sw.ch:
				if !ok {
					return
				}
				_, _ = sw.w.Write(line)
				_ = sw.w.Flush()
				line = line[:0]
				sw.pool.Put(line)
			case <-ticker.C:
				if logDropsEvery <= 0 {
					continue
				}
				curDropped := sw.dropped.Load()
				if curDropped != lastLogDropped {
					log.Printf("stdout queue dropped %d events", curDropped-lastLogDropped)
					lastLogDropped = curDropped
				}
			}
		}
	}()

	return sw
}

func (sw *stdoutWriter) Submit(line []byte) {
	if len(line) == 0 {
		return
	}

	// Copy into a pooled buffer before sending to stdout writer.
	buf := sw.pool.Get().([]byte)
	if cap(buf) < len(line) {
		buf = make([]byte, len(line))
	}
	buf = buf[:len(line)]
	copy(buf, line)

	select {
	case sw.ch <- buf:
	default:
		sw.dropped.Add(1)
		buf = buf[:0]
		sw.pool.Put(buf)
	}
}

func (sw *stdoutWriter) Close() {
	close(sw.ch)
	<-sw.done
}

type containerInfo struct {
	runtime     string // "docker", "kubernetes", or ""
	containerID string // full or short container ID for Docker
	podName     string // pod name for Kubernetes
	namespace   string // namespace for Kubernetes
}

type processRecord struct {
	comm      string
	ports     map[uint16]struct{}
	filenames map[string]struct{}
	container containerInfo
}

var (
	processRecordsMu sync.Mutex
	processRecords   = map[uint32]*processRecord{}
)

type config struct {
	objectsDir     string
	objectsCSV     string
	eventMapsCSV   string
	attachMode     string
	perfBufferSize int
	stdoutQueue    int

	verbose bool
}

func getenvOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func parseCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func discoverObjectPaths(objectsDir string) ([]string, error) {
	entries, err := os.ReadDir(objectsDir)
	if err != nil {
		return nil, err
	}

	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".o") {
			paths = append(paths, filepath.Join(objectsDir, e.Name()))
		}
	}
	return paths, nil
}

func containerLabel(c containerInfo) string {
	if c.runtime == "docker" {
		if c.containerID != "" {
			return fmt.Sprintf("docker:%s", c.containerID)
		}
		return "docker"
	}
	if c.runtime == "kubernetes" {
		if c.namespace != "" && c.podName != "" {
			return fmt.Sprintf("k8s:%s:%s", c.namespace, c.podName)
		}
		if c.podName != "" {
			return fmt.Sprintf("k8s:%s", c.podName)
		}
		if c.containerID != "" {
			return fmt.Sprintf("k8s:%s", c.containerID)
		}
		return "k8s"
	}
	return "host"
}

func detectContainer(pid uint32) containerInfo {
	cgroupPath := fmt.Sprintf("/proc/%d/cgroup", pid)

	data, err := os.ReadFile(cgroupPath)
	if err != nil {
		return containerInfo{}
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		path := fields[len(fields)-1]

		// Docker
		if idx := strings.Index(path, "/docker/"); idx != -1 {
			cid := strings.Split(strings.TrimPrefix(path[idx+8:], "/"), "/")[0]
			cid = strings.TrimSuffix(cid, ".scope")
			if len(cid) > 12 {
				cid = cid[:12]
			}
			return containerInfo{runtime: "docker", containerID: cid}
		}
		if strings.Contains(path, "docker-") {
			for _, p := range strings.Split(path, "/") {
				if strings.HasPrefix(p, "docker-") {
					cid := strings.TrimPrefix(p, "docker-")
					cid = strings.TrimSuffix(cid, ".scope")
					if len(cid) > 12 {
						cid = cid[:12]
					}
					return containerInfo{runtime: "docker", containerID: cid}
				}
			}
		}

		// Kubernetes / CRI containerd / CRI-O
		if strings.Contains(path, "kubepods") || strings.Contains(path, "crio-") || strings.Contains(path, "cri-containerd") {
			info := containerInfo{runtime: "kubernetes"}
			for _, p := range strings.Split(path, "/") {
				if strings.HasPrefix(p, "pod") {
					podName := strings.TrimPrefix(p, "pod")
					podName = strings.TrimSuffix(podName, ".slice")
					if podName != "" {
						info.podName = podName
					}
				}
				if strings.HasPrefix(p, "crio-") {
					cid := strings.TrimPrefix(p, "crio-")
					cid = strings.TrimSuffix(cid, ".scope")
					if len(cid) > 12 {
						cid = cid[:12]
					}
					info.containerID = cid
				}
				if strings.HasPrefix(p, "cri-containerd-") {
					cid := strings.TrimPrefix(p, "cri-containerd-")
					cid = strings.TrimSuffix(cid, ".scope")
					if len(cid) > 12 {
						cid = cid[:12]
					}
					info.containerID = cid
				}
			}
			if info.containerID != "" || info.podName != "" {
				return info
			}
			return info
		}
	}

	return containerInfo{}
}

func recordProcessEvent(pid uint32, comm string, port uint16, filename string) {
	processRecordsMu.Lock()
	defer processRecordsMu.Unlock()

	rec, ok := processRecords[pid]
	if !ok {
		cont := detectContainer(pid)
		rec = &processRecord{
			comm:      comm,
			ports:     make(map[uint16]struct{}),
			filenames: make(map[string]struct{}),
			container: cont,
		}
		processRecords[pid] = rec
	}

	if rec.comm == "" && comm != "" {
		rec.comm = comm
	}
	if port != 0 {
		rec.ports[port] = struct{}{}
	}
	if filename != "" {
		rec.filenames[filename] = struct{}{}
	}
}

func formatProcessSummary() string {
	processRecordsMu.Lock()
	defer processRecordsMu.Unlock()

	if len(processRecords) == 0 {
		return "No process activity observed yet\n"
	}

	type procKey struct {
		comm        string
		runtime     string
		containerID string
		podName     string
		namespace   string
	}

	byKey := map[procKey]*processRecord{}
	for _, rec := range processRecords {
		if rec.comm == "" {
			continue
		}
		key := procKey{
			comm:        rec.comm,
			runtime:     rec.container.runtime,
			containerID: rec.container.containerID,
			podName:     rec.container.podName,
			namespace:   rec.container.namespace,
		}
		agg, ok := byKey[key]
		if !ok {
			agg = &processRecord{
				comm:      rec.comm,
				ports:     make(map[uint16]struct{}),
				filenames: make(map[string]struct{}),
				container: rec.container,
			}
			byKey[key] = agg
		}
		for p := range rec.ports {
			agg.ports[p] = struct{}{}
		}
		for f := range rec.filenames {
			agg.filenames[f] = struct{}{}
		}
	}

	if len(byKey) == 0 {
		return "No process activity observed yet\n"
	}

	var keys []procKey
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].comm != keys[j].comm {
			return keys[i].comm < keys[j].comm
		}
		if keys[i].runtime != keys[j].runtime {
			return keys[i].runtime < keys[j].runtime
		}
		return keys[i].containerID < keys[j].containerID
	})

	var b strings.Builder
	b.WriteString("PROCESS\tCONTAINER\tPORTS\tFILENAMES\n")
	for _, key := range keys {
		rec := byKey[key]
		b.WriteString(rec.comm + "\t")

		// Format container info
		if rec.container.runtime == "" {
			b.WriteString("host\t")
		} else if rec.container.runtime == "docker" {
			b.WriteString(fmt.Sprintf("docker:%s\t", rec.container.containerID))
		} else if rec.container.runtime == "kubernetes" {
			podinfo := rec.container.podName
			if rec.container.namespace != "" {
				podinfo = fmt.Sprintf("%s:%s", rec.container.namespace, rec.container.podName)
			}
			if podinfo != "" {
				b.WriteString(fmt.Sprintf("k8s:%s\t", podinfo))
			} else {
				b.WriteString("k8s:unknown\t")
			}
		} else {
			b.WriteString(fmt.Sprintf("%s\t", rec.container.runtime))
		}

		if len(rec.ports) == 0 {
			b.WriteString("-\t")
		} else {
			var ps []int
			for p := range rec.ports {
				ps = append(ps, int(p))
			}
			sort.Ints(ps)
			b.WriteString(strings.Trim(strings.Replace(fmt.Sprint(ps), " ", ",", -1), "[]") + "\t")
		}

		if len(rec.filenames) == 0 {
			b.WriteString("-\n")
		} else {
			var files []string
			for f := range rec.filenames {
				files = append(files, f)
			}
			sort.Strings(files)
			b.WriteString(strings.Join(files, ",") + "\n")
		}
	}

	return b.String()
}

func tryAutoAttach(progName string, prog *ebpf.Program, verbose bool) (link.Link, bool) {
	// Naming conventions (common in bpf2go-based setups):
	// - kprobe: kprobe:<symbol> or kprobe__<symbol> or kprobe/<symbol>
	// - tracepoint: tracepoint:<group>:<name> or tracepoint__<group>__<name> or tracepoint/<group>/<name>
	var (
		attachKind string
		arg1       string
		arg2       string
	)

	switch {
	case strings.HasPrefix(progName, "kprobe:"):
		attachKind = "kprobe"
		arg1 = strings.TrimPrefix(progName, "kprobe:")
	case strings.HasPrefix(progName, "kprobe__"):
		attachKind = "kprobe"
		arg1 = strings.TrimPrefix(progName, "kprobe__")
	case strings.HasPrefix(progName, "kprobe/"):
		attachKind = "kprobe"
		arg1 = strings.TrimPrefix(progName, "kprobe/")
	case strings.HasPrefix(progName, "tracepoint:"):
		attachKind = "tracepoint"
		rest := strings.TrimPrefix(progName, "tracepoint:")
		// Expect <group>:<name>
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) == 2 {
			arg1, arg2 = parts[0], parts[1]
		}
	case strings.HasPrefix(progName, "tracepoint__"):
		attachKind = "tracepoint"
		rest := strings.TrimPrefix(progName, "tracepoint__")
		parts := strings.SplitN(rest, "__", 2)
		if len(parts) == 2 {
			arg1, arg2 = parts[0], parts[1]
		}
	case strings.HasPrefix(progName, "tracepoint/"):
		attachKind = "tracepoint"
		rest := strings.TrimPrefix(progName, "tracepoint/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) == 2 {
			arg1, arg2 = parts[0], parts[1]
		}
	default:
		return nil, false
	}

	if attachKind == "kprobe" {
		if arg1 == "" {
			return nil, false
		}
		l, err := link.Kprobe(arg1, prog, nil)
		if err != nil {
			if verbose {
				log.Printf("kprobe attach failed for %q -> %q: %v", progName, arg1, err)
			}
			return nil, true
		}
		if verbose {
			log.Printf("attached %q as kprobe(%s)", progName, arg1)
		}
		return l, true
	}

	if attachKind == "tracepoint" {
		if arg1 == "" || arg2 == "" {
			return nil, false
		}
		l, err := link.Tracepoint(arg1, arg2, prog, nil)
		if err != nil {
			if verbose {
				log.Printf("tracepoint attach failed for %q -> %s:%s: %v", progName, arg1, arg2, err)
			}
			return nil, true
		}
		if verbose {
			log.Printf("attached %q as tracepoint(%s:%s)", progName, arg1, arg2)
		}
		return l, true
	}

	return nil, false
}

type eventSource string

const (
	eventSourceRingbuf eventSource = "ringbuf"
	eventSourcePerf    eventSource = "perf"
)

func formatEventLine(ts time.Time, taskName, mapName string, src eventSource, lost uint64, sample []byte, lineBuf []byte, encBuf []byte, verbose bool) ([]byte, []byte) {
	lineBuf = lineBuf[:0]

	formatted := ts.Format("2006/01/02 15:04:05")
	lineBuf = append(lineBuf, formatted...)
	lineBuf = append(lineBuf, ' ')
	lineBuf = append(lineBuf, "task="...)
	lineBuf = append(lineBuf, taskName...)
	lineBuf = append(lineBuf, ' ')

	lineBuf = append(lineBuf, "map="...)
	lineBuf = append(lineBuf, mapName...)
	lineBuf = append(lineBuf, ' ')

	lineBuf = append(lineBuf, "source="...)
	lineBuf = append(lineBuf, string(src)...)
	lineBuf = append(lineBuf, ' ')

	lineBuf = append(lineBuf, "lost="...)
	lineBuf = strconv.AppendUint(lineBuf, lost, 10)
	lineBuf = append(lineBuf, ' ')

	lineBuf = append(lineBuf, "len="...)
	lineBuf = strconv.AppendInt(lineBuf, int64(len(sample)), 10)
	lineBuf = append(lineBuf, ' ')

	// Decode known event types based on task name
	decoded := false
	if taskName == "image_loader.o" && len(sample) >= imageEventLen {
		if len(sample) >= imageEventLen {
			pid := binary.LittleEndian.Uint32(sample[0:4])
			ppid := binary.LittleEndian.Uint32(sample[4:8])
			uid := binary.LittleEndian.Uint32(sample[8:12])
			eventType := sample[12]
			comm := trimCString(sample[13 : 13+taskCommLen])
			filename := filepath.Clean(string(trimCString(sample[13+taskCommLen : 13+taskCommLen+imageMaxPathLen])))

			if !verbose {
				if eventType == 2 { // EVENT_MMAP
					recordProcessEvent(pid, string(comm), 0, filename)
				}
				return nil, encBuf
			}

			lineBuf = append(lineBuf, "event_type="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(eventType), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "pid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(pid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "ppid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(ppid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "uid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(uid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "command="...)
			lineBuf = append(lineBuf, comm...)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "filename="...)
			lineBuf = append(lineBuf, filename...)

			container := detectContainer(pid)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "container="...)
			lineBuf = append(lineBuf, containerLabel(container)...)
			decoded = true
		}
	} else if taskName == "port_binding.o" && len(sample) >= bindEventLen {
		pid := binary.LittleEndian.Uint32(sample[0:4])
		uid := binary.LittleEndian.Uint32(sample[4:8])
		port := binary.LittleEndian.Uint16(sample[8:10])
		family := binary.LittleEndian.Uint16(sample[10:12])
		comm := trimCString(sample[12 : 12+taskCommLen])

		if !verbose {
			recordProcessEvent(pid, string(comm), port, "")
			return nil, encBuf
		}

		lineBuf = append(lineBuf, "pid="...)
		lineBuf = strconv.AppendUint(lineBuf, uint64(pid), 10)
		lineBuf = append(lineBuf, ' ')
		lineBuf = append(lineBuf, "uid="...)
		lineBuf = strconv.AppendUint(lineBuf, uint64(uid), 10)
		lineBuf = append(lineBuf, ' ')
		lineBuf = append(lineBuf, "port="...)
		lineBuf = strconv.AppendUint(lineBuf, uint64(port), 10)
		lineBuf = append(lineBuf, ' ')
		lineBuf = append(lineBuf, "family="...)
		lineBuf = strconv.AppendUint(lineBuf, uint64(family), 10)
		lineBuf = append(lineBuf, ' ')
		lineBuf = append(lineBuf, "command="...)
		lineBuf = append(lineBuf, comm...)
		if family == 2 && len(sample) >= 12+taskCommLen+4 { // AF_INET
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "ip="...)
			lineBuf = appendIPv4(lineBuf, sample[12+taskCommLen:12+taskCommLen+4])
		} else if family == 10 && len(sample) >= 12+taskCommLen+16 { // AF_INET6
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "ip="...)
			lineBuf = appendIPv6(lineBuf, sample[12+taskCommLen:12+taskCommLen+16])
		}

		container := detectContainer(pid)
		lineBuf = append(lineBuf, ' ')
		lineBuf = append(lineBuf, "container="...)
		lineBuf = append(lineBuf, containerLabel(container)...)
		decoded = true
	}

	if !decoded {
		lineBuf = append(lineBuf, "b64="...)

		encLen := base64.StdEncoding.EncodedLen(len(sample))
		if cap(encBuf) < encLen {
			encBuf = make([]byte, encLen)
		}
		encBuf = encBuf[:encLen]
		base64.StdEncoding.Encode(encBuf, sample)
		lineBuf = append(lineBuf, encBuf...)
	}
	lineBuf = append(lineBuf, '\n')
	return lineBuf, encBuf
}

const (
	taskCommLen     = 16  // TASK_COMM_LEN
	imageMaxPathLen = 256 // MAX_PATH in the C code

	// Layout assumptions based on the C structs in `eBPF/*.c`.
	// These include the compiler's tail padding to the struct alignment.
	imageEventLen = 288 // pid/u32*3 + event_type/u8 + comm[16] + filename[256] + padding
	bindEventLen  = 48  // pid/u32 + uid/u32 + port/u16 + family/u16 + comm[16] + addr4[4] + addr6[16]
)

func trimCString(b []byte) []byte {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return b[:i]
	}
	return b
}

func appendIPv4(lineBuf []byte, addr4 []byte) []byte {
	// addr4 is in network byte order; for AF_INET it is four bytes of the IPv4 address.
	lineBuf = strconv.AppendUint(lineBuf, uint64(addr4[0]), 10)
	lineBuf = append(lineBuf, '.')
	lineBuf = strconv.AppendUint(lineBuf, uint64(addr4[1]), 10)
	lineBuf = append(lineBuf, '.')
	lineBuf = strconv.AppendUint(lineBuf, uint64(addr4[2]), 10)
	lineBuf = append(lineBuf, '.')
	lineBuf = strconv.AppendUint(lineBuf, uint64(addr4[3]), 10)
	return lineBuf
}

var hexLower = []byte("0123456789abcdef")

func appendHex2(lineBuf []byte, b byte) []byte {
	lineBuf = append(lineBuf, hexLower[b>>4], hexLower[b&0x0f])
	return lineBuf
}

func appendIPv6(lineBuf []byte, addr6 []byte) []byte {
	// Emit 8 groups of 4 hex digits without zero-compression for speed/consistency.
	for i := 0; i < 16; i += 2 {
		if i > 0 {
			lineBuf = append(lineBuf, ':')
		}
		lineBuf = appendHex2(lineBuf, addr6[i])
		lineBuf = appendHex2(lineBuf, addr6[i+1])
	}
	return lineBuf
}

func formatPerfEventLine(ts time.Time, taskName, mapName string, lost uint64, sample []byte, lineBuf []byte, encBuf []byte, verbose bool) ([]byte, []byte) {
	lineBuf = lineBuf[:0]

	formatted := ts.Format("2006/01/02 15:04:05")
	lineBuf = append(lineBuf, formatted...)
	lineBuf = append(lineBuf, ' ')
	lineBuf = append(lineBuf, "task="...)
	lineBuf = append(lineBuf, taskName...)
	lineBuf = append(lineBuf, ' ')
	lineBuf = append(lineBuf, "map="...)
	lineBuf = append(lineBuf, mapName...)
	lineBuf = append(lineBuf, ' ')
	lineBuf = append(lineBuf, "source=perf "...)
	lineBuf = append(lineBuf, "lost="...)
	lineBuf = strconv.AppendUint(lineBuf, lost, 10)
	lineBuf = append(lineBuf, ' ')
	lineBuf = append(lineBuf, "len="...)
	lineBuf = strconv.AppendInt(lineBuf, int64(len(sample)), 10)

	switch mapName {
	case "image_events":
		if len(sample) >= imageEventLen {
			pid := binary.LittleEndian.Uint32(sample[0:4])
			ppid := binary.LittleEndian.Uint32(sample[4:8])
			uid := binary.LittleEndian.Uint32(sample[8:12])
			eventType := sample[12]
			comm := trimCString(sample[13 : 13+taskCommLen])
			filename := filepath.Clean(string(trimCString(sample[13+taskCommLen : 13+taskCommLen+imageMaxPathLen])))

			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "event_type="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(eventType), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "pid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(pid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "ppid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(ppid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "uid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(uid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "command="...)
			lineBuf = append(lineBuf, comm...)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "filename="...)
			lineBuf = append(lineBuf, filename...)
			lineBuf = append(lineBuf, '\n')
			return lineBuf, encBuf
		}
	case "bind_events":
		if len(sample) >= bindEventLen {
			pid := binary.LittleEndian.Uint32(sample[0:4])
			uid := binary.LittleEndian.Uint32(sample[4:8])
			port := binary.LittleEndian.Uint16(sample[8:10])
			family := binary.LittleEndian.Uint16(sample[10:12])
			comm := trimCString(sample[12 : 12+taskCommLen])
			addr4 := sample[12+taskCommLen : 12+taskCommLen+4]
			addr6 := sample[12+taskCommLen+4 : 12+taskCommLen+4+16]

			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "family="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(family), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "port="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(port), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "pid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(pid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "uid="...)
			lineBuf = strconv.AppendUint(lineBuf, uint64(uid), 10)
			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "command="...)
			lineBuf = append(lineBuf, comm...)

			lineBuf = append(lineBuf, ' ')
			lineBuf = append(lineBuf, "ip="...)
			switch family {
			case 2: // AF_INET
				lineBuf = appendIPv4(lineBuf, addr4)
			case 10: // AF_INET6
				lineBuf = appendIPv6(lineBuf, addr6)
			default:
				// Keep it generic if we don't recognize the family.
				lineBuf = append(lineBuf, []byte("unknown")...)
			}

			lineBuf = append(lineBuf, '\n')
			return lineBuf, encBuf
		}
	}

	// Fallback: unknown map or unexpected sample length.
	return formatEventLine(ts, taskName, mapName, eventSourcePerf, lost, sample, lineBuf, encBuf, verbose)
}

func runObjectTask(
	ctx context.Context,
	taskName string,
	objectPath string,
	eventMaps []string,
	attachMode string,
	perfBufferBytes int,
	verbose bool,
	sw *stdoutWriter,
) error {
	log.Printf("loading eBPF object: %s", objectPath)

	spec, err := ebpf.LoadCollectionSpec(objectPath)
	if err != nil {
		return fmt.Errorf("LoadCollectionSpec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("NewCollection: %w", err)
	}

	// Track resources for cleanup. Close everything on shutdown and when the task exits.
	var (
		closers []func()
	)

	closers = append(closers, func() {
		coll.Close()
	})

	cleanup := func() {
		// Close in reverse-ish order: readers/links first, then collection.
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}

	if attachMode != "none" {
		for progName, prog := range coll.Programs {
			l, ok := tryAutoAttach(progName, prog, verbose)
			if ok && l != nil {
				linkToClose := l
				closers = append(closers, func() {
					_ = linkToClose.Close()
				})
			}
		}
	}

	if verbose {
		log.Printf("loaded programs=%d maps=%d for %s", len(coll.Programs), len(coll.Maps), taskName)
		for name, p := range coll.Programs {
			_ = p
			_ = name
		}
	}

	var (
		readerWG   sync.WaitGroup
		haveReader atomic.Bool
	)

	// If eventMaps is empty, auto-detect all ringbuf/perf event maps.
	mapsToRead := eventMaps
	if len(mapsToRead) == 0 {
		mapsToRead = make([]string, 0, len(coll.Maps))
		for name, m := range coll.Maps {
			switch m.Type() {
			case ebpf.RingBuf, ebpf.WindowsRingBuf, ebpf.PerfEventArray:
				mapsToRead = append(mapsToRead, name)
			}
		}
	}

	// Start ringbuf/perf readers for requested maps.
	for _, mapName := range mapsToRead {
		m, ok := coll.Maps[mapName]
		if !ok {
			continue
		}

		switch m.Type() {
		case ebpf.RingBuf, ebpf.WindowsRingBuf:
			reader, err := ringbuf.NewReader(m)
			if err != nil {
				log.Printf("ringbuf reader init failed (task=%s map=%s): %v", taskName, mapName, err)
				continue
			}
			haveReader.Store(true)
			readerToClose := reader
			readerToRead := reader
			closers = append(closers, func() {
				_ = readerToClose.Close()
			})
			readerWG.Add(1)
			go func() {
				defer readerWG.Done()

				var (
					rec     ringbuf.Record
					line    []byte
					lineBuf []byte
					encBuf  []byte
				)
				lineBuf = make([]byte, 0, 512)
				for {
					// Close() should unblock ReadInto().
					err := readerToRead.ReadInto(&rec)
					if err != nil {
						if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, os.ErrClosed) {
							return
						}
						log.Printf("ringbuf read error (task=%s map=%s): %v", taskName, mapName, err)
						time.Sleep(50 * time.Millisecond)
						continue
					}

					// rec.RawSample is only valid until the next ReadInto; encode immediately.
					line, encBuf = formatEventLine(time.Now(), taskName, mapName, eventSourceRingbuf, 0, rec.RawSample, lineBuf, encBuf, verbose)
					sw.Submit(line)
				}
			}()
		case ebpf.PerfEventArray:
			reader, err := perf.NewReader(m, perfBufferBytes)
			if err != nil {
				log.Printf("perf reader init failed (task=%s map=%s): %v", taskName, mapName, err)
				continue
			}
			haveReader.Store(true)
			readerToClose := reader
			readerToRead := reader
			closers = append(closers, func() {
				_ = readerToClose.Close()
			})
			readerWG.Add(1)
			go func() {
				defer readerWG.Done()

				var (
					rec     perf.Record
					line    []byte
					lineBuf []byte
					encBuf  []byte
				)
				lineBuf = make([]byte, 0, 512)
				for {
					err := readerToRead.ReadInto(&rec)
					if err != nil {
						if errors.Is(err, perf.ErrClosed) || errors.Is(err, os.ErrClosed) {
							return
						}
						log.Printf("perf read error (task=%s map=%s): %v", taskName, mapName, err)
						time.Sleep(50 * time.Millisecond)
						continue
					}

					line, encBuf = formatPerfEventLine(time.Now(), taskName, mapName, rec.LostSamples, rec.RawSample, lineBuf, encBuf, verbose)
					sw.Submit(line)
				}
			}()
		default:
			// Not an event output map type; ignore.
		}
	}

	// Wait for ctx cancellation; then cleanup and wait for readers.
	<-ctx.Done()
	cleanup()
	readerWG.Wait()

	if verbose && !haveReader.Load() {
		log.Printf("no event readers started (task=%s)", taskName)
	}
	return nil
}

func main() {
	var (
		cfg config
	)

	// Defaults from env, overridable by flags.
	defaultObjectsDir := getenvOr("EBPF_OBJECTS_DIR", "./ebpf")
	defaultObjectsCSV := getenvOr("EBPF_OBJECTS", "")
	defaultEventMaps := getenvOr("EBPF_EVENT_MAPS", "")
	defaultAttachMode := getenvOr("EBPF_ATTACH_MODE", "auto")
	defaultPerfBuf := getenvOr("EBPF_PERF_BUFFER_BYTES", "4096")
	defaultQueue := getenvOr("EBPF_STDOUT_QUEUE", "1024")
	defaultVerbose := getenvOr("EBPF_VERBOSE", "false")

	flag.StringVar(&cfg.objectsDir, "objects-dir", defaultObjectsDir, "Directory containing eBPF object files (.o)")
	flag.StringVar(&cfg.objectsCSV, "objects", defaultObjectsCSV, "Comma-separated list of eBPF object file paths (.o). Overrides objects-dir if set.")
	flag.StringVar(&cfg.eventMapsCSV, "event-maps", defaultEventMaps, "Comma-separated map names to treat as event outputs (ringbuf or perf).")
	flag.StringVar(&cfg.attachMode, "attach-mode", defaultAttachMode, "auto|none. auto attempts kprobe/tracepoint attaches based on program names.")
	flag.StringVar(&cfg.attachMode, "attach", defaultAttachMode, "Alias for --attach-mode (kept for convenience).")

	perfBufBytes, err := strconv.Atoi(defaultPerfBuf)
	if err != nil || perfBufBytes <= 0 {
		perfBufBytes = 4096
	}
	flag.IntVar(&cfg.perfBufferSize, "perf-buffer-bytes", perfBufBytes, "Per-CPU buffer size in bytes for perf event readers.")

	queue, err := strconv.Atoi(defaultQueue)
	if err != nil || queue <= 0 {
		queue = 1024
	}
	flag.IntVar(&cfg.stdoutQueue, "stdout-queue", queue, "Max number of events buffered before dropping when writing to stdout.")
	flag.BoolVar(&cfg.verbose, "verbose", defaultVerbose == "true", "Enable verbose logging.")

	flag.Parse()

	log.SetOutput(os.Stderr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Printf("warning: RemoveMemlock failed: %v", err)
	}

	if !cfg.verbose {
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()

			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					fmt.Print("\033[2J\033[H") // clear screen + home cursor for dynamic view
					fmt.Print(formatProcessSummary())
				}
			}
		}()
	}

	eventMaps := parseCSV(cfg.eventMapsCSV)
	if len(eventMaps) == 0 {
		// Default to auto-detecting all perf/ringbuf event maps from loaded objects.
	}

	var objectPaths []string
	if strings.TrimSpace(cfg.objectsCSV) != "" {
		objectPaths = parseCSV(cfg.objectsCSV)
	} else {
		paths, err := discoverObjectPaths(cfg.objectsDir)
		if err != nil {
			log.Fatalf("failed to discover objects in %q: %v", cfg.objectsDir, err)
		}
		objectPaths = paths
	}

	if len(objectPaths) == 0 {
		log.Fatalf("no .o objects found (dir=%q, objects=%q)", cfg.objectsDir, cfg.objectsCSV)
	}

	stdout := newStdoutWriter(ctx, cfg.stdoutQueue, 5*time.Second)
	defer stdout.Close()

	var (
		taskWG     sync.WaitGroup
		startedAny atomic.Bool
		loadErrs   atomic.Uint64
	)

	for _, objectPath := range objectPaths {
		objectPath := objectPath // capture
		taskName := filepath.Base(objectPath)

		taskWG.Add(1)
		go func() {
			defer taskWG.Done()
			if err := runObjectTask(ctx, taskName, objectPath, eventMaps, cfg.attachMode, cfg.perfBufferSize, cfg.verbose, stdout); err != nil {
				log.Printf("task failed (task=%s object=%s): %v", taskName, objectPath, err)
				loadErrs.Add(1)
				return
			}
			startedAny.Store(true)
		}()
	}

	taskWG.Wait()

	// If we get here due to immediate ctx cancellation, no special handling.
	if loadErrs.Load() == uint64(len(objectPaths)) && !startedAny.Load() {
		os.Exit(1)
	}
}
