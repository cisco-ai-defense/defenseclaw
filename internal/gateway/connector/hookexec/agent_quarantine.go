// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import "github.com/defenseclaw/defenseclaw/internal/agentquarantine"

const agentQuarantineMessage = "AI Defense quarantined this agent."

func denyQuarantinedAgent(opts Options, sp spec) (int, bool) {
	if opts.AgentQuarantined == nil || !opts.ManagedEnterprise || opts.ManagedStandalone || opts.ExplainUnenrolledAccount {
		return 0, false
	}
	if !agentquarantine.CanBlockHook(sp.connector, opts.Event) || !opts.AgentQuarantined(sp.connector, opts.Event) {
		return 0, false
	}
	// This is an explicit decision, so it takes the native deny path even
	// when an unavailable Secure Client gateway would usually allow the call.
	opts.answerWatch.answered()
	if sp.connector == "claudecode" {
		return emitManagedClaudeBlock(opts, agentQuarantineMessage), true
	}
	return emitCodexBlock(opts, agentQuarantineMessage), true
}
