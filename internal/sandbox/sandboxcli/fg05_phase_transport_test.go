// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import "testing"

// rel-1-0-2 FG-05 E2: any reason with "grpc: " in it was put in words as a
// closed gateway connection, so a gRPC refusal that names its own cause (a
// message over the size limit, a request the gateway could not read) lost
// it. Only transport text is put in words now.
func TestFG05GatewayTransportTextKeepsAGRPCReasonThatIsNotTransport(t *testing.T) {
	for _, reason := range []string{
		"rpc error: code = ResourceExhausted desc = grpc: received message larger than max (5000000 vs. 4194304)",
		"rpc error: code = Internal desc = grpc: error unmarshalling request: proto: cannot parse invalid wire-format data",
	} {
		if got := gatewayTransportText(reason); got != reason {
			t.Fatalf("%q changed to %q", reason, got)
		}
	}
	if got := gatewayTransportText("Cancelled: grpc: the client connection is closing"); got != "the connection to the OpenShell gateway closed" {
		t.Fatalf("transport text = %q", got)
	}
}

// rel-1-0-2 FG-05 E1: a sandbox whose phase OpenShell reports as unknown may
// be running, so the policy note counts it among the sandboxes that can
// match another profile, as lifecycle does; a stopped or deleted one not.
func TestFG05UnknownPhaseMayRun(t *testing.T) {
	for _, phase := range []string{"unknown", "Unknown", "ready", "provisioning"} {
		if !sandboxMayRunPhase(phase) {
			t.Fatalf("%q must count as a sandbox that may run", phase)
		}
	}
	for _, phase := range []string{"stopped", "deleting", "error", ""} {
		if sandboxMayRunPhase(phase) {
			t.Fatalf("%q counted as running", phase)
		}
	}
}
