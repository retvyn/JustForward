package main

import (
	"bytes"
	_ "embed"
	"fmt"

	"github.com/cilium/ebpf"
)

//go:embed ebpf_assets/jf_bpf_amd64.o
var embeddedJustForwardBPFAmd64 []byte

//go:embed ebpf_assets/jf_bpf_arm64.o
var embeddedJustForwardBPFArm64 []byte

func embeddedJustForwardBPFObject(arch string) ([]byte, error) {
	var raw []byte
	switch arch {
	case "amd64", "x86_64":
		raw = embeddedJustForwardBPFAmd64
	case "arm64", "aarch64":
		raw = embeddedJustForwardBPFArm64
	default:
		return nil, fmt.Errorf("unsupported JustForward native engine arch %q", arch)
	}
	if len(raw) < 4 || raw[0] != 0x7f || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F' {
		return nil, fmt.Errorf("embedded JustForward BPF object for %s is invalid", arch)
	}
	return raw, nil
}

func loadJustForwardCollectionSpec(arch string) (*ebpf.CollectionSpec, error) {
	raw, err := embeddedJustForwardBPFObject(arch)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("parse embedded JustForward BPF spec (%s): %w", arch, err)
	}
	return spec, nil
}
