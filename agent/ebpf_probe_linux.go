//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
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

var (
	justforwardCapMu        sync.Mutex
	justforwardCapCached    ebpfCapability
	justforwardCapCheckedAt time.Time
)

func readLinuxKernelRelease() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return ""
	}
	b := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return strings.TrimSpace(string(b))
}

func ensureDefaultQdiscFQ() {
	const path = "/proc/sys/net/core/default_qdisc"
	if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) == "fq" {
		return
	}
	_ = os.WriteFile(path, []byte("fq\n"), 0644)
}

func ensureMQChildrenFQ(linkIdx int, qdiscs []netlink.Qdisc) error {
	var mqRootHandle uint32
	hasMQ := false
	for _, q := range qdiscs {
		if q.Attrs().Parent == netlink.HANDLE_ROOT && q.Type() == "mq" {
			mqRootHandle = q.Attrs().Handle
			hasMQ = true
			break
		}
	}
	if !hasMQ {
		return errors.New("mq root qdisc missing")
	}
	rootMajor := mqRootHandle & 0xffff0000
	childCount := 0
	var firstErr error
	for _, q := range qdiscs {
		p := q.Attrs().Parent
		if p == netlink.HANDLE_ROOT || p == netlink.HANDLE_CLSACT || p == netlink.HANDLE_INGRESS {
			continue
		}
		if (p&0xffff0000) != rootMajor || (p&0x0000ffff) == 0 {
			continue
		}
		childCount++
		if q.Type() == "fq" {
			continue
		}
		childFQ := &netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{
				LinkIndex: linkIdx,
				Handle:    0,
				Parent:    p,
			},
			QdiscType: "fq",
		}
		if err := netlink.QdiscReplace(childFQ); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if childCount == 0 {
		return errors.New("mq root qdisc has no per-queue child qdiscs")
	}
	return firstErr
}

func ensureInterfaceFqQdisc(link netlink.Link) error {
	attrs := link.Attrs()
	if attrs == nil {
		return errors.New("link attributes unavailable")
	}
	ensureDefaultQdiscFQ()

	txQueues := countInterfaceTxQueues(attrs.Name, attrs.NumTxQueues)
	wantRoot := selectInterfaceRootQdiscType(txQueues)
	qdiscs, listErr := netlink.QdiscList(link)

	if wantRoot == "mq" {
		if listErr == nil {
			for _, q := range qdiscs {
				if q.Attrs().Parent == netlink.HANDLE_ROOT && q.Type() == "mq" {
					if err := ensureMQChildrenFQ(attrs.Index, qdiscs); err == nil {
						return nil
					}
					break
				}
			}
		}
		mq := &netlink.GenericQdisc{
			QdiscAttrs: netlink.QdiscAttrs{
				LinkIndex: attrs.Index,
				Handle:    netlink.MakeHandle(1, 0),
				Parent:    netlink.HANDLE_ROOT,
			},
			QdiscType: "mq",
		}
		if err := netlink.QdiscReplace(mq); err == nil {
			if after, err2 := netlink.QdiscList(link); err2 == nil {
				if err3 := ensureMQChildrenFQ(attrs.Index, after); err3 == nil {
					return nil
				}
			}
		}
		// Fallback to single root fq on virtual NICs that do not support mq.
	}

	if listErr == nil {
		for _, q := range qdiscs {
			if q.Attrs().Parent == netlink.HANDLE_ROOT && q.Type() == "fq" {
				return nil
			}
		}
	}
	fq := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: attrs.Index,
			Handle:    netlink.MakeHandle(1, 0),
			Parent:    netlink.HANDLE_ROOT,
		},
		QdiscType: "fq",
	}
	return netlink.QdiscReplace(fq)
}

func ensureBusinessInterfacesFqQdisc(explicit map[string]bool) (bool, string) {
	links, err := netlink.LinkList()
	if err != nil {
		return false, fmt.Sprintf("netlink list failed: %v", err)
	}
	checked := 0
	var lastErr error
	for _, link := range links {
		attrs := link.Attrs()
		if attrs == nil || !isBusinessNetworkInterface(attrs.Name, attrs.Flags, explicit) {
			continue
		}
		checked++
		if err := ensureInterfaceFqQdisc(link); err != nil {
			lastErr = err
			continue
		}
		return true, ""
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

	// Verify CAP_BPF + BPF_MAP_TYPE_SOCKHASH + BPF_MAP_TYPE_PERCPU_HASH creation.
	sh, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "jf_probe_sh",
		Type:       ebpf.SockHash,
		KeySize:    8,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		return fmt.Errorf("BPF SOCKHASH probe failed (requires CAP_BPF/CAP_NET_ADMIN): %w", err)
	}
	defer sh.Close()

	pc, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "jf_probe_pc",
		Type:       ebpf.PerCPUHash,
		KeySize:    4,
		ValueSize:  32,
		MaxEntries: 4,
	})
	if err != nil {
		return fmt.Errorf("BPF PERCPU_HASH probe failed: %w", err)
	}
	_ = pc.Close()

	// Verify minimal SchedCLS (TC) and SkSKB program load.
	tcProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:    "jf_probe_tc",
		Type:    ebpf.SchedCLS,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	if err != nil {
		return fmt.Errorf("TC BPF program probe failed: %w", err)
	}
	_ = tcProg.Close()

	skProg, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       "jf_probe_sk",
		Type:       ebpf.SkSKB,
		AttachType: ebpf.AttachSkSKBStreamVerdict,
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 1),
			asm.Return(),
		},
	})
	if err != nil {
		return fmt.Errorf("SkSKB sockmap probe failed: %w", err)
	}
	defer skProg.Close()

	// Verify sockhash actually accepts sk_skb verdict attach (either AttachSkSKBVerdict or stream_parser+stream_verdict).
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sh.FD(),
		Program: skProg,
		Attach:  ebpf.AttachSkSKBVerdict,
	}); err != nil {
		if err2 := link.RawAttachProgram(link.RawAttachProgramOptions{
			Target:  sh.FD(),
			Program: skProg,
			Attach:  ebpf.AttachSkSKBStreamVerdict,
		}); err2 != nil {
			return fmt.Errorf("SkSKB sockmap attach unsupported (verdict=%v, stream_verdict=%v)", err, err2)
		}
	}
	_ = sh.Close()

	// Validate embedded CO-RE ELF parses cleanly for this arch.
	if _, err := loadJustForwardCollectionSpec(runtime.GOARCH); err != nil {
		return err
	}
	return nil
}

func probeJustForwardCapability() ebpfCapability {
	justforwardCapMu.Lock()
	defer justforwardCapMu.Unlock()
	if !justforwardCapCheckedAt.IsZero() && time.Since(justforwardCapCheckedAt) < 60*time.Second {
		return justforwardCapCached
	}
	capRes := runJustForwardCapabilityProbe()
	justforwardCapCached = capRes
	justforwardCapCheckedAt = time.Now()
	return capRes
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
		res.Reason = compactBPFReason(err)
		return res
	}

	fqOK, fqReason := ensureBusinessInterfacesFqQdisc(nil)
	res.FqAvailable = fqOK
	if !fqOK {
		res.Reason = fqReason
		return res
	}

	// Verify /sys/fs/bpf is mounted (or mountable) for pinning maps across upgrades.
	if err := ensureBPFFSMounted(); err != nil {
		res.Reason = fmt.Sprintf("bpffs unavailable: %v", err)
		return res
	}

	res.Supported = true
	return res
}

func ensureBPFFSMounted() error {
	const bpffsPath = "/sys/fs/bpf"
	var st unix.Statfs_t
	if err := unix.Statfs(bpffsPath, &st); err == nil && uint64(st.Type) == uint64(unix.BPF_FS_MAGIC) {
		return nil
	}
	if err := os.MkdirAll(bpffsPath, 0755); err != nil {
		return err
	}
	if err := syscall.Mount("bpffs", bpffsPath, "bpf", 0, ""); err != nil {
		// Re-check in case another process mounted concurrently.
		if err2 := unix.Statfs(bpffsPath, &st); err2 == nil && uint64(st.Type) == uint64(unix.BPF_FS_MAGIC) {
			return nil
		}
		return err
	}
	return nil
}

func compactBPFReason(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if len(s) > 180 {
		return s[:180]
	}
	return s
}

func refreshJustForwardCapabilityCache() ebpfCapability {
	justforwardCapMu.Lock()
	justforwardCapCheckedAt = time.Time{}
	justforwardCapMu.Unlock()
	return probeJustForwardCapability()
}

// Keep unused import guard clean if net is only referenced via netlink Attrs.Flags.
var _ net.Flags
