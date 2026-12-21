// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
)

const quarantineReplyCheckWait = 100 * time.Millisecond

func agentQuarantineEligible(opts Options, sp spec) bool {
	if opts.AgentQuarantined == nil || !opts.ManagedEnterprise || opts.ManagedStandalone || opts.ExplainUnenrolledAccount ||
		!agentquarantine.CanBlockHook(sp.connector, opts.Event) {
		return false
	}
	switch sp.connector {
	case "claudecode", "cursor":
		return opts.eventBound || quarantineEventFromPrefix(opts.failurePayload) == opts.Event
	case "codex":
		return opts.eventBound
	case "copilot":
		return opts.eventBound && sp.dialect == "" && validCopilotEventForOptions(opts)
	default:
		return false
	}
}

func readAgentQuarantine(opts Options, sp spec) (version int, blocked bool) {
	if !agentQuarantineEligible(opts, sp) {
		return 0, false
	}
	version, blocked = opts.AgentQuarantined(sp.connector, opts.Event)
	if version <= 0 {
		return 0, false
	}
	return version, blocked
}

func agentQuarantineEngagedBeforeReply(opts Options, sp spec) bool {
	// The caller verified the event is eligible. A fresh, verified denial
	// can supersede an allow. A stalled read leaves the Gateway answer in force.
	useGateway := heldWithin(func() bool {
		version, blocked := opts.AgentQuarantined(sp.connector, opts.Event)
		return version <= 0 || !blocked
	}, quarantineReplyCheckWait)
	return !useGateway
}

func recordAgentQuarantineDecision(opts Options, sp spec) {
	if !opts.ManagedEnterprise || opts.renderOnly {
		return
	}
	// Explicit quarantine is a policy denial even when transport fails open.
	sp.failOpenOnly = false
	logHookFailure(opts, sp, agentquarantine.Message, "policy", "closed", true)
}

func emitAgentQuarantine(opts Options, sp spec) int {
	code := renderAgentQuarantine(opts, sp)
	if !opts.ManagedEnterprise || opts.renderOnly {
		return code
	}
	// The denial is ready. The watchdog's failure-log claim still prevents a
	// second record if its deadline already supplied the answer.
	opts.answerWatch.answered()
	done := make(chan struct{})
	go func() {
		defer close(done)
		recordAgentQuarantineDecision(opts, sp)
	}()
	// Secure Client hooks have no answer watchdog. Bound their audit wait as
	// well, so a stalled recorder or account lookup cannot hold the denial.
	waitForLog(done)
	return code
}

func renderAgentQuarantine(opts Options, sp spec) int {
	switch sp.connector {
	case "claudecode":
		switch opts.Event {
		case "PreToolUse":
			output := map[string]any{"hookSpecificOutput": map[string]string{
				"hookEventName": opts.Event, "permissionDecision": "deny", "permissionDecisionReason": agentquarantine.Message,
			}}
			agentquarantine.AddNativeTurnStop(sp.connector, opts.Event, output)
			_ = json.NewEncoder(opts.Stdout).Encode(output)
			return 0
		case "PermissionRequest":
			return emitPermissionRequestBlock(opts, agentquarantine.Message)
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
			opts.Event = quarantineEventFromPrefix(prefix)
		}
	case "copilot":
		if sp.dialect == copilotVSCodeLocalSurface {
			event := copilotargs.LocalBindingCLIEventPrefix(opts.Event, prefix)
			if event == "" {
				return 0, false
			}
			opts.Event, opts.HookSurface = event, ""
			sp, _ = specFor("copilot")
		}
	}
	if _, blocked := readAgentQuarantine(opts, sp); !blocked {
		return 0, false
	}
	return emitAgentQuarantine(opts, sp), true
}

func quarantineEventFromPrefix(prefix []byte) string {
	fields, ambiguous := scanPayloadPrefixFields(prefix)
	if ambiguous {
		return ""
	}
	event := strings.TrimSpace(fields["hook_event_name"])
	alternate := strings.TrimSpace(fields["event"])
	if event == "" {
		return alternate
	}
	if alternate != "" && alternate != event {
		return ""
	}
	return event
}
