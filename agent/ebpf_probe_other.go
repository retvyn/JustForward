//go:build !linux

package main

func probeJustForwardCapability() ebpfCapability {
	return ebpfCapability{
		Supported: false,
		Reason:    "JustForward native engine requires Linux >= 5.10",
	}
}

func refreshJustForwardCapabilityCache() ebpfCapability {
	return probeJustForwardCapability()
}
