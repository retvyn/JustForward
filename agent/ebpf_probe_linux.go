//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var justforwardCap struct {
	mu        sync.Mutex
	cached    ebpfCapability
	checkedAt time.Time
}

func readLinuxKernelRelease() string {
	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return ""
	}
	b := uts.Release[:]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

func ensureMQChildrenFQ(linkIdx int, qdiscs []netlink.Qdisc) error {
	idx := slices.IndexFunc(qdiscs, func(q netlink.Qdisc) bool { return q.Attrs().Parent == netlink.HANDLE_ROOT && q.Type() == "mq" })
	if idx < 0 {
		return errors.New("mq root qdisc missing")
	}
	rootMajor, childCount, firstErr := qdiscs[idx].Attrs().Handle&0xffff0000, 0, error(nil)
	for _, q := range qdiscs {
		p := q.Attrs().Parent
		if p == netlink.HANDLE_ROOT || p == netlink.HANDLE_CLSACT || p == netlink.HANDLE_INGRESS || (p&0xffff0000) != rootMajor || (p&0x0000ffff) == 0 {
			continue
		}
		if childCount++; q.Type() != "fq" {
			if err := netlink.QdiscReplace(&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: linkIdx, Parent: p}, QdiscType: "fq"}); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if childCount == 0 {
		return errors.New("mq root qdisc has no per-queue child qdiscs")
	}
	return firstErr
}

func ensureInterfaceFqQdisc(l netlink.Link) error {
	attrs := l.Attrs()
	if attrs == nil {
		return errors.New("link attributes unavailable")
	}
	if raw, err := os.ReadFile("/proc/sys/net/core/default_qdisc"); err != nil || strings.TrimSpace(string(raw)) != "fq" {
		_ = os.WriteFile("/proc/sys/net/core/default_qdisc", []byte("fq\n"), 0644)
	}
	qdiscs, listErr := netlink.QdiscList(l)
	rootQ := func(typ string) *netlink.GenericQdisc {
		return &netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: attrs.Index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT}, QdiscType: typ}
	}
	if selectInterfaceRootQdiscType(countInterfaceTxQueues(attrs.Name, attrs.NumTxQueues)) == "mq" {
		if listErr == nil && ensureMQChildrenFQ(attrs.Index, qdiscs) == nil {
			return nil
		}
		if netlink.QdiscReplace(rootQ("mq")) == nil {
			if after, err := netlink.QdiscList(l); err == nil && ensureMQChildrenFQ(attrs.Index, after) == nil {
				return nil
			}
		}
	}
	if listErr == nil && slices.ContainsFunc(qdiscs, func(q netlink.Qdisc) bool { return q.Attrs().Parent == netlink.HANDLE_ROOT && q.Type() == "fq" }) {
		return nil
	}
	return netlink.QdiscReplace(rootQ("fq"))
}

func ensureBusinessInterfacesFqQdisc(explicit map[string]bool) (bool, string) {
	links, err := netlink.LinkList()
	if err != nil {
		return false, fmt.Sprintf("netlink list failed: %v", err)
	}
	checked, lastErr := 0, error(nil)
	for _, l := range links {
		if attrs := l.Attrs(); attrs != nil && isBusinessNetworkInterface(attrs.Name, attrs.Flags, explicit) {
			checked++
			if err := ensureInterfaceFqQdisc(l); err == nil {
				return true, ""
			} else {
				lastErr = err
			}
		}
	}
	if checked == 0 {
		return false, "no active business network interface found for fq qdisc"
	}
	if lastErr != nil {
		return false, fmt.Sprintf("fq qdisc unavailable: %v", lastErr)
	}
	return false, "fq qdisc unavailable"
}

func probeJustForwardBPFSyscalls() error {
	_ = rlimit.RemoveMemlock()
	sh, err := ebpf.NewMap(&ebpf.MapSpec{Name: "jf_probe_sh", Type: ebpf.SockHash, KeySize: 8, ValueSize: 4, MaxEntries: 4})
	if err != nil {
		return fmt.Errorf("BPF SOCKHASH probe failed (requires CAP_BPF/CAP_NET_ADMIN): %w", err)
	}
	defer sh.Close()
	pc, err := ebpf.NewMap(&ebpf.MapSpec{Name: "jf_probe_pc", Type: ebpf.PerCPUHash, KeySize: 4, ValueSize: 32, MaxEntries: 4})
	if err != nil {
		return fmt.Errorf("BPF PERCPU_HASH probe failed: %w", err)
	}
	_ = pc.Close()
	tcProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "jf_probe_tc", Type: ebpf.SchedCLS, License: "GPL", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		return fmt.Errorf("TC BPF program probe failed: %w", err)
	}
	_ = tcProg.Close()
	skProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "jf_probe_sk", Type: ebpf.SkSKB, AttachType: ebpf.AttachSkSKBStreamVerdict, License: "GPL", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 1), asm.Return()}})
	if err != nil {
		return fmt.Errorf("SkSKB sockmap probe failed: %w", err)
	}
	defer skProg.Close()
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{Target: sh.FD(), Program: skProg, Attach: ebpf.AttachSkSKBVerdict}); err != nil {
		if err2 := link.RawAttachProgram(link.RawAttachProgramOptions{Target: sh.FD(), Program: skProg, Attach: ebpf.AttachSkSKBStreamVerdict}); err2 != nil {
			return fmt.Errorf("SkSKB sockmap attach unsupported (verdict=%v, stream_verdict=%v)", err, err2)
		}
	}
	_ = sh.Close()
	_, err = loadJustForwardCollectionSpec(runtime.GOARCH)
	return err
}

func probeJustForwardCapability() ebpfCapability {
	justforwardCap.mu.Lock()
	defer justforwardCap.mu.Unlock()
	if !justforwardCap.checkedAt.IsZero() && time.Since(justforwardCap.checkedAt) < 60*time.Second {
		return justforwardCap.cached
	}
	justforwardCap.cached, justforwardCap.checkedAt = runJustForwardCapabilityProbe(), time.Now()
	return justforwardCap.cached
}

func runJustForwardCapabilityProbe() ebpfCapability {
	rel := readLinuxKernelRelease()
	res := ebpfCapability{KernelVersion: rel}
	if !isKernelAtLeast510(rel) {
		res.Reason = fmt.Sprintf("kernel %s < 5.10", rel)
		return res
	}
	if st, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil || st.IsDir() {
		res.Reason = "missing BTF (/sys/kernel/btf/vmlinux)"
		return res
	}
	res.BtfAvailable = true
	if err := probeJustForwardBPFSyscalls(); err != nil {
		s := strings.TrimSpace(err.Error())
		res.Reason = s[:min(len(s), 180)]
		return res
	}
	if res.FqAvailable, res.Reason = ensureBusinessInterfacesFqQdisc(nil); !res.FqAvailable {
		return res
	}
	if err := ensureBPFFSMounted(); err != nil {
		res.Reason = fmt.Sprintf("bpffs unavailable: %v", err)
		return res
	}
	res.Supported = true
	return res
}

func ensureBPFFSMounted() error {
	const bpffsPath = "/sys/fs/bpf"
	isMounted := func() bool {
		var st unix.Statfs_t
		return unix.Statfs(bpffsPath, &st) == nil && uint64(st.Type) == uint64(unix.BPF_FS_MAGIC)
	}
	if isMounted() {
		return nil
	}
	if err := os.MkdirAll(bpffsPath, 0755); err != nil {
		return err
	}
	if err := syscall.Mount("bpffs", bpffsPath, "bpf", 0, ""); err != nil && !isMounted() {
		return err
	}
	return nil
}

func refreshJustForwardCapabilityCache() ebpfCapability {
	justforwardCap.mu.Lock()
	justforwardCap.checkedAt = time.Time{}
	justforwardCap.mu.Unlock()
	return probeJustForwardCapability()
}

var _ net.Flags
