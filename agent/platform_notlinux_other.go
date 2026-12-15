//go:build !linux

package main

import (
	"net"
	"os/exec"
	"sync/atomic"
)

func configureSpeedProcess(cmd *exec.Cmd) {}

func listenUDPReplyConn(network, address string) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

func spliceTCPConnHalf(_, _ *net.TCPConn, _ <-chan struct{}, _ *atomic.Int64) (bool, error) {
	return false, nil
}
