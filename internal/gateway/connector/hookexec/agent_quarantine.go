// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

const quarantineReplyCheckWait = 100 * time.Millisecond

func readAgentQuarantine(opts Options, sp spec) (version int, blocked bool) {
	if opts.AgentQuarantined == nil || !opts.ManagedEnterprise || opts.ManagedStandalone || opts.ExplainUnenrolledAccount {
		return 0, false
	}
	if !agentquarantine.CanBlockHook(sp.connector, opts.Event) {
		return 0, false
	}
	switch sp.connector {
	case "claudecode", "cursor":
		if !opts.eventBound || sp.connector == "claudecode" {
			event, cursorOrigin := quarantineEventFromPrefix(opts.failurePayload)
			// Cursor can invoke an imported Claude hook. Only the native
			// Cursor hook can enforce Cursor's product quarantine.
			if (!opts.eventBound && event != opts.Event) || (sp.connector == "claudecode" && cursorOrigin) {
				return 0, false
			}
		}
	case "codex":
		if !opts.eventBound {
			return 0, false
		}
	case "copilot":
		if !opts.eventBound || sp.dialect != "" || !validCopilotEventForOptions(opts) {
			return 0, false
		}
	default:
		return 0, false
	}
	version, blocked = opts.AgentQuarantined(sp.connector, opts.Event)
	if version <= 0 {
		return 0, false
	}
	return version, blocked
}

func agentQuarantineEngagedBeforeReply(opts Options, sp spec) bool {
	// A fresh, verified denial can supersede an allow. A stalled read
	// leaves the authenticated gateway response in force.
	useGateway := heldWithin(func() bool {
		_, blocked := readAgentQuarantine(opts, sp)
		return !blocked
	}, quarantineReplyCheckWait)
	return !useGateway
}

func emitAgentQuarantine(opts Options, sp spec) int {
	opts.answerWatch.answered()
	switch sp.connector {
	case "claudecode":
		if opts.Event == "PreToolUse" {
			output := map[string]any{"hookSpecificOutput": map[string]string{
				"hookEventName": opts.Event, "permissionDecision": "deny", "permissionDecisionReason": agentquarantine.Message,
			}}
			agentquarantine.AddNativeTurnStop(sp.connector, opts.Event, output)
			_ = json.NewEncoder(opts.Stdout).Encode(output)
			return 0
		}
		return emitManagedClaudeBlock(opts, agentquarantine.Message)
	case "codex":
		return emitCodexBlock(opts, agentquarantine.Message)
	case "cursor":
		fmt.Fprintln(opts.Stdout, cursorActionOutput(opts.Event, "block", agentquarantine.Message))
	case "copilot":
		message := mustJSONString(agentquarantine.Message)
		switch opts.Event {
		case "preToolUse":
			fmt.Fprintln(opts.Stdout, `{"permissionDecision":"deny","permissionDecisionReason":`+message+`}`)
		case "permissionRequest":
			output := map[string]any{"behavior": "deny", "message": agentquarantine.Message}
			agentquarantine.AddNativeTurnStop(sp.connector, opts.Event, output)
			_ = json.NewEncoder(opts.Stdout).Encode(output)
		}
	}
	return 0
}

// denyQuarantinedOversizedAgent runs before the usual Secure Client oversized
// fallback. An installer-bound event can remain known without a complete
// body. A payload-selected event needs unambiguous fields in the prefix.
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
	case "claudecode", "cursor":
		if !opts.eventBound {
			opts.Event, _ = quarantineEventFromPrefix(prefix)
		}
	}
	if _, blocked := readAgentQuarantine(opts, sp); !blocked {
		return 0, false
	}
	return emitAgentQuarantine(opts, sp), true
}

func quarantineEventFromPrefix(prefix []byte) (event string, cursorOrigin bool) {
	fields, ambiguous := scanPayloadPrefixFields(prefix)
	cursorOrigin = fields["cursor_version"] != ""
	if ambiguous {
		return "", cursorOrigin
	}
	event = strings.TrimSpace(fields["hook_event_name"])
	alternate := strings.TrimSpace(fields["event"])
	if event == "" {
		return alternate, cursorOrigin
	}
	if alternate != "" && alternate != event {
		return "", cursorOrigin
	}
	return event, cursorOrigin
}
