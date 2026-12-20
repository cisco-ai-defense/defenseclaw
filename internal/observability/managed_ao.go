// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package observability

const ManagedAOInspectionProducer = "gateway.inspect.trace"

// ManagedAOReportableDecision keeps clean allows on the activity path.
func ManagedAOReportableDecision(action string, wouldBlock bool) bool {
	switch action {
	case "block", "deny", "redact", "monitor", "alert":
		return true
	default:
		return wouldBlock
	}
}
