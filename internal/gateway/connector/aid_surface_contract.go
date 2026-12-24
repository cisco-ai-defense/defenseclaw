// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package connector

import "sync"

// AID surface names used by HookContract.AIDSurfaces.
const (
	AIDSurfacePrompt       = "prompt"
	AIDSurfaceToolCall     = "tool_call"
	AIDSurfaceToolResult   = "tool_result"
	AIDSurfaceEventContent = "event_content"
)

// AIDWireVersionChatToolCalls names the encoding a hook surface is sent in:
// the flattened text as a user message, the same one sent before tool calls
// were carried, and for a tool invocation an assistant tool call whose
// arguments are a JSON string, placed ahead of that text so the text stays the
// last message. A tool output (PostToolUse and the other result events that
// carry one) goes as that tool call followed by a tool message with the
// call's id and the output, once: the tool message is the last message and no
// text form is sent. Changing the encoding takes a new version here, which the
// manifest parity test then requires.
const AIDWireVersionChatToolCalls = "chat-tool-calls-v1"

// aidPromptSurfaceEvents and aidToolResultSurfaceEvents are the canonical
// spellings each surface accepts, copied from the runtime classification in
// isPromptLikeEvent / isResultLikeEvent. Every spelling those switches accept
// is listed here and nothing else, which TestAIDSurfaceEventListsMatchRuntime
// checks against the runtime.
var aidPromptSurfaceEvents = map[string]bool{
	"userpromptsubmit": true, "userpromptsubmitted": true, "userprompttransformed": true,
	"beforesubmitprompt": true, "preuserprompt": true, "subagentstart": true,
	"prellmcall": true, "beforeagent": true, "beforemodel": true, "agentstart": true,
	"sessionprompt": true,
}

var aidToolResultSurfaceEvents = map[string]bool{
	"posttooluse": true, "posttoolusefailure": true, "permissiondenied": true,
	"aftertool": true, "posttoolcall": true, "postreadcode": true, "postwritecode": true,
	"postruncommand": true, "postmcptooluse": true, "aftershellexecution": true,
	"aftermcpexecution": true, "afterfileedit": true, "aftertabfileedit": true,
	"afteragentresponse": true, "afteragentthought": true, "afteragent": true,
	"aftermodel": true, "postllmcall": true, "toolexecuteafter": true,
	"toolresult": true, "agentend": true,
}

// AIDSurfaceEventSpellings returns the canonical spellings the registry
// assigns to the prompt or tool_result surface, for the test that holds them
// to the runtime classification. Nil for any other surface.
func AIDSurfaceEventSpellings(surface string) []string {
	var set map[string]bool
	switch surface {
	case AIDSurfacePrompt:
		set = aidPromptSurfaceEvents
	case AIDSurfaceToolResult:
		set = aidToolResultSurfaceEvents
	default:
		return nil
	}
	out := make([]string, 0, len(set))
	for spelling := range set {
		out = append(out, spelling)
	}
	return out
}

// aidSurfaceEventsFor names the contract's own events per AID surface, taken
// from what the contract already declares: the tool-call lifecycle routing for
// tool_call, and the canonical spellings above for the others. A surface the
// contract does not list is absent. event_content stays kind-level: it has no
// event set of its own, it is whatever content a connector-specific decoder
// projects.
func aidSurfaceEventsFor(contract HookContract) map[string][]string {
	declared := make(map[string]bool, len(contract.AIDSurfaces))
	for _, surface := range contract.AIDSurfaces {
		declared[surface] = true
	}

	events := make(map[string][]string)
	if declared[AIDSurfaceToolCall] {
		if routed := intersectEvents(
			contract.Routing().StructuredActionEvents, contract.Events,
		); len(routed) > 0 {
			events[AIDSurfaceToolCall] = routed
		}
	}
	if declared[AIDSurfacePrompt] {
		if matched := filterEvents(contract.Events, aidPromptSurfaceEvents); len(matched) > 0 {
			events[AIDSurfacePrompt] = matched
		}
	}
	if declared[AIDSurfaceToolResult] {
		if matched := filterEvents(contract.Events, aidToolResultSurfaceEvents); len(matched) > 0 {
			events[AIDSurfaceToolResult] = matched
		}
	}
	if len(events) == 0 {
		return nil
	}
	return events
}

// Routing returns the contract's tool-event routing.
func (contract HookContract) Routing() ToolEventRouting {
	return contract.ToolCallLifecycle.Routing
}

func copyAIDSurfaceEvents(events map[string][]string) map[string][]string {
	if events == nil {
		return nil
	}
	out := make(map[string][]string, len(events))
	for surface, names := range events {
		out[surface] = append([]string(nil), names...)
	}
	return out
}

func filterEvents(events []string, canonical map[string]bool) []string {
	var out []string
	for _, event := range events {
		if canonical[canonicalHookEvent(event)] {
			out = append(out, event)
		}
	}
	return out
}

// intersectEvents keeps the routed order and drops anything the contract does
// not also declare as an event it receives.
func intersectEvents(routed, events []string) []string {
	known := make(map[string]bool, len(events))
	for _, event := range events {
		known[canonicalHookEvent(event)] = true
	}
	var out []string
	for _, event := range routed {
		if known[canonicalHookEvent(event)] {
			out = append(out, event)
		}
	}
	return out
}

// AIDToolCallShape declares how one of a contract's tools reaches AID as a tool
// call: the vendor's tool name as function.name, the canonical surface it acts
// on, and the argument key that holds the command for a shell tool. A cloud
// rule reads function.name and the arguments as the vendor sends them; this is
// the registry's record of those names, so a vendor renaming a tool or a
// command key fails the golden test instead of reaching AID unnoticed.
type AIDToolCallShape struct {
	Tool       string      `json:"tool"`
	Surface    ToolSurface `json:"surface"`
	CommandArg string      `json:"command_arg,omitempty"`
}

// aidToolCallShapesByContract lists, per contract, the tools seen reaching AID
// as a tool call: the committed golden payloads (scripts/live-connector-e2e/
// golden), plus the names live agents report where they differ from the
// goldens (Codex 0.163 reports its shell tool as "Bash", and Cursor reports
// "Shell", "Grep" and "Read"; captured from the gateway's [aid] log lines on
// macOS and Windows). A connector's later contract keeps the tool names of the
// one before it. Every shell tool sends its command as "command" after
// decoding, except antigravity, whose run_command keeps its vendor key
// "CommandLine".
var aidToolCallShapesByContract = map[string][]AIDToolCallShape{
	"claudecode-hooks-v1": {{Tool: "Bash", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"claudecode-hooks-v2": {{Tool: "Bash", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"codex-hooks-v4": {
		{Tool: "shell", Surface: ToolSurfaceShell, CommandArg: "command"},
		{Tool: "Bash", Surface: ToolSurfaceShell, CommandArg: "command"},
	},
	"cursor-hooks-v1": {
		{Tool: "run_terminal_cmd", Surface: ToolSurfaceShell, CommandArg: "command"},
		{Tool: "Shell", Surface: ToolSurfaceShell, CommandArg: "command"},
		{Tool: "Grep", Surface: ToolSurfaceFileRead},
		{Tool: "Read", Surface: ToolSurfaceFileRead},
	},
	"amp-plugin-v1":        {{Tool: "shell", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"hermes-hooks-v1":      {{Tool: "execute_command", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"hermes-hooks-v2":      {{Tool: "execute_command", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"copilot-hooks-v1":     {{Tool: "shell", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"copilot-hooks-v2":     {{Tool: "shell", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"devin-hooks-v1":       {{Tool: "exec", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"opencode-hooks-v2":    {{Tool: "bash", Surface: ToolSurfaceShell, CommandArg: "command"}},
	"antigravity-hooks-v2": {{Tool: "run_command", Surface: ToolSurfaceShell, CommandArg: "CommandLine"}},
}

// AIDToolCallShapeFor returns the declared shape of one of the contract's
// tools, matched on the exact vendor name.
func (contract HookContract) AIDToolCallShapeFor(tool string) (AIDToolCallShape, bool) {
	for _, shape := range contract.AIDToolCallShapes {
		if shape.Tool == tool {
			return shape, true
		}
	}
	return AIDToolCallShape{}, false
}

// fillAIDDeclaration derives a contract's AID events and wire version from what
// it already declares. A contract with no AID surface gets neither, so the
// send path treats it as undeclared.
func fillAIDDeclaration(contract *HookContract) {
	if contract.AIDSurfaceEvents == nil {
		contract.AIDSurfaceEvents = aidSurfaceEventsFor(*contract)
	}
	if contract.AIDWireVersion == "" && len(contract.AIDSurfaces) > 0 {
		contract.AIDWireVersion = AIDWireVersionChatToolCalls
	}
	if contract.AIDToolCallShapes == nil {
		contract.AIDToolCallShapes = append([]AIDToolCallShape(nil), aidToolCallShapesByContract[contract.ContractID]...)
	}
}

var builtinHookContractsAIDOnce sync.Once

// ensureBuiltinHookContractsAID lazily populates AID surface metadata on
// builtinHookContracts so binaries such as defenseclaw-hook do not pay ~112 KiB
// / ~1,480 init allocations on every tool call.
func ensureBuiltinHookContractsAID() {
	builtinHookContractsAIDOnce.Do(func() {
		for _, contracts := range builtinHookContracts {
			for i := range contracts {
				fillAIDDeclaration(&contracts[i])
			}
		}
	})
}
