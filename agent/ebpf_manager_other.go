//go:build !linux

package main

import (
	"fmt"
	"strings"
)

func applyJustForwardForward(spec PortForwardSpec) error {
	if err := validateJustForwardRuleID(spec.RuleID, spec.RuleID >= jfExitRuleIDBit); err != nil {
		return err
	}
	return fmt.Errorf("JustForward native engine requires Linux >= 5.10 (rule=%d)", spec.RuleID)
}

func removeJustForwardForwardForPort(ruleID, port int, proto string) {}

func reconcileJustForwardExitRules(desiredRuleIDs map[int]bool) bool { return false }

func justforwardNativeTrafficSnapshot(states []localRuleState) map[string]nativeTrafficSample {
	return justforwardNativeTrafficSnapshotWithDP(states, nil)
}

func justforwardNativeTrafficSnapshotWithDP(states []localRuleState, preFetchedDP map[string]nativeTrafficSample) map[string]nativeTrafficSample {
	var jfStates []localRuleState
	for _, s := range states {
		if strings.EqualFold(strings.TrimSpace(s.ForwardType), "justforward") {
			jfStates = append(jfStates, s)
		}
	}
	if len(jfStates) == 0 {
		return nil
	}
	dpSamples := preFetchedDP
	if dpSamples == nil {
		dpSamples = rustDataplane.trafficSnapshot(jfStates)
	}
	return justforwardDPOnlySamples(jfStates, mergeUserspaceDataplaneTrafficSamples(dpSamples, goProtocolGuardTrafficSnapshotForJustForward(jfStates)))
}

func justforwardSockmapPaths() (string, string, bool) {
	return "", "", false
}

func stopJustForwardEBPFManager(preserveForExecUpgrade bool) {}

func isJustForwardActionReady(a action) bool { return false }

func isJustForwardLocalRuleReady(state localRuleState, r *localRuntimeReadiness) bool { return false }

func activeJustForwardFirewallPorts() []hostFirewallPortSpec {
	return activeJustForwardTunnelProbeFirewallPorts()
}
