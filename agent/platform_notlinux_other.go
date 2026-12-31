//go:build !linux

package main

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
)

func configureSpeedProcess(cmd *exec.Cmd) {
	configureSupervisedProcessCommand(cmd)
}

func applySocketMarkControl(_ uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}

func applySocketOutboundControl(_ uint32, _ string) func(network, address string, c syscall.RawConn) error {
	return nil
}

func processExeMatchesBinaryOnDisk(exeTarget, expectedBin string) bool {
	trimmed := strings.TrimSpace(exeTarget)
	if trimmed == "" {
		return true
	}
	if strings.HasSuffix(trimmed, " (deleted)") {
		return false
	}
	expected := strings.TrimSpace(expectedBin)
	if expected == "" {
		return true
	}
	fiExe, err1 := os.Stat(trimmed)
	fiBin, err2 := os.Stat(expected)
	if err1 == nil && err2 == nil {
		return os.SameFile(fiExe, fiBin)
	}
	return true
}

func processMatchesBinaryOnDisk(_ int, _ string) bool {
	return true
}

func listenUDPReplyConn(network, address string) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

func listenUDPReplyConnWithMark(network, address string, _ uint32) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

type agentSpliceOptions struct {
	onBytes  func(int64)
	hasPace  func() bool
	waitPace func(int64) error
}

func spliceTCPConnHalf(_, _ *net.TCPConn, _ <-chan struct{}, _ *atomic.Int64) (bool, error) {
	return false, nil
}

func spliceTCPConnHalfWithOptions(_, _ *net.TCPConn, _ <-chan struct{}, _ *atomic.Int64, _ agentSpliceOptions) (bool, error) {
	return false, nil
}
