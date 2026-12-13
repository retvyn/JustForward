//go:build !linux

package main

import (
	"net"
	"os/exec"
)

func configureSpeedProcess(cmd *exec.Cmd) {}

func listenUDPReplyConn(network, address string) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}
