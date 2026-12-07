// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

// TestStandaloneServiceStopWaitsForTheProcessToExit pins rel-1-0-10
// GAP-2332: a Go service reports SERVICE_STOPPED before its process exits,
// and the standalone stop returned then, so an uninstall with purge right
// after a gateway restart found the runtime folder still held and failed
// 1603. The standalone stop takes the process identity before its request
// and waits for that process after the service stopped, on both paths. The
// Secure Client branch is unchanged.
func TestStandaloneServiceStopWaitsForTheProcessToExit(t *testing.T) {
	module := readEnterpriseSetupContractFile(t, "packaging/windows/DefenseClawEnterprise.psm1")
	body := moduleFunction(t, module, "Stop-DefenseClawService")
	split := strings.Index(body, "if (-not (Test-DefenseClawStandaloneProfile)) {")
	if split < 0 {
		t.Fatal("Stop-DefenseClawService has no Secure Client branch")
	}
	secureClientEnd := strings.Index(body[split:], "\n        return\n    }\n")
	if secureClientEnd < 0 {
		t.Fatal("the Secure Client branch of Stop-DefenseClawService does not end with its return")
	}
	secureClient, standalone := body[split:split+secureClientEnd], body[split+secureClientEnd:]
	if strings.Contains(secureClient, "Wait-DefenseClawServiceProcessExit") ||
		strings.Contains(secureClient, "Get-DefenseClawServiceProcessIdentity") {
		t.Fatal("the Secure Client stop changed: it must keep Stop-Service and its own wait")
	}
	identity := strings.Index(standalone, "$processIdentity = Get-DefenseClawServiceProcessIdentity -Name $Name")
	request := strings.Index(standalone, "Start-DefenseClawServiceStopRequest -Name $Name")
	if identity < 0 || request < 0 || identity > request {
		t.Fatal("the standalone stop must take the process identity before it sends the stop request")
	}
	wait := "Wait-DefenseClawServiceProcessExit -Name $Name -Identity $processIdentity"
	if got := strings.Count(standalone, wait); got != 2 {
		t.Fatalf("the standalone stop waits for the process %d times, want after the answered stop and after the termination", got)
	}
	answered := standalone[strings.Index(standalone, "if (Wait-DefenseClawServiceStopped -Service $service -Timeout $budget) {"):]
	if first := strings.Index(answered, wait); first < 0 || first > strings.Index(answered, "            return\n") {
		t.Fatal("the answered stop returns before it waits for the process to exit")
	}
}
