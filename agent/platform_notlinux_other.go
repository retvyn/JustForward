//go:build !linux

package main

import (
	"net"
	"os/exec"
	"sync/atomic"
)

func configureSpeedProcess(cmd *exec.Cmd) {
	configureSupervisedProcessCommand(cmd)
}

func listenUDPReplyConn(network, address string) (net.PacketConn, error) {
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
