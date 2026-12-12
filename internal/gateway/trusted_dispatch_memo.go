// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import "context"

// trustedDispatchRunHook is a test-only seam notified of each trusted action
// dispatch. Production never sets it.
var trustedDispatchRunHook func(trustedActionRequest)

func trustedDispatchRun(request trustedActionRequest) {
	if trustedDispatchRunHook != nil {
		trustedDispatchRunHook(request)
	}
}

// dispatchTrustedAction routes single-call tool inspection through Detection
// Engine v2 (v2DispatchTrustedAction) and preserves floor raise-only marking.
func dispatchTrustedAction(parent context.Context, request trustedActionRequest) []RuleFinding {
	return withFloorRaiseOnlyMark(request, v2DispatchTrustedAction(parent, request), 0)
}

func cloneRuleFindings(findings []RuleFinding) []RuleFinding {
	if len(findings) == 0 {
		return nil
	}
	out := make([]RuleFinding, len(findings))
	copy(out, findings)
	return out
}
