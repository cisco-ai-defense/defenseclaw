// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

func agentIsQuarantined(opts Options, sp spec) bool {
	if opts.AgentQuarantined == nil || !opts.ManagedEnterprise || opts.ManagedStandalone || opts.ExplainUnenrolledAccount {
		return false
	}
	if !agentquarantine.CanBlockHook(sp.connector, opts.Event) {
		return false
	}
	if sp.connector == "claudecode" && !opts.eventBound && quarantineEventFromPrefix(opts.failurePayload) != opts.Event {
		return false
	}
	return opts.AgentQuarantined(sp.connector, opts.Event)
}

func emitAgentQuarantine(opts Options, sp spec) int {
	opts.answerWatch.answered()
	if sp.connector == "claudecode" {
		return emitManagedClaudeBlock(opts, agentquarantine.Message)
	}
	return emitCodexBlock(opts, agentquarantine.Message)
}

// denyQuarantinedOversizedAgent runs before the usual Secure Client oversized
// fallback. An installer-bound Codex event remains known without a complete
// body. An unbound Claude Code hook needs canonical, unambiguous event fields
// in the bounded prefix. Ambiguous events retain the ordinary fallback.
func denyQuarantinedOversizedAgent(opts Options, sp spec, prefix []byte) (int, bool) {
	if opts.AgentQuarantined == nil {
		return 0, false
	}
	opts.Event = strings.TrimSpace(opts.Event)
	switch sp.connector {
	case "codex":
		if !codexContractAllowsEvent(opts.HookContractID, opts.Event) {
			return 0, false
		}
	case "claudecode":
		if !opts.eventBound {
			opts.Event = quarantineEventFromPrefix(prefix)
		}
	}
	if !agentIsQuarantined(opts, sp) {
		return 0, false
	}
	return emitAgentQuarantine(opts, sp), true
}

func quarantineEventFromPrefix(prefix []byte) string {
	fields, ambiguous := scanPayloadPrefixFields(prefix)
	if ambiguous {
		return ""
	}
	event, _ := pickHookEvent(fields["hook_event_name"], fields["event"])
	return event
}
