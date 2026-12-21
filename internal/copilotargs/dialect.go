// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package copilotargs

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// SurfaceVSCodeLocal is the --hook-surface value of a Copilot hook command
// registered for the VS Code Local harness. The hook forwards it in the
// X-DefenseClaw-Hook-Dialect header.
const SurfaceVSCodeLocal = "vscode-local"

// LocalDialect returns the event a Copilot hook body is judged as and
// whether the gateway reads it in the VS Code Local dialect (tool_name,
// tool_input) rather than the CLI dialect (toolName, toolArgs). Both inputs
// are bound to the registered hook command; no body field selects a route.
//
// A command of the vscode-local surface reads its bound event in the Local
// dialect. A CLI hook document stays bound to its CLI event and capabilities;
// the per-user shared profile can read either body shape under that binding.
// Mixed schemas remain unreadable.
func LocalDialect(surface, boundEvent string) (string, bool) {
	boundEvent = strings.TrimSpace(boundEvent)
	if strings.TrimSpace(surface) == SurfaceVSCodeLocal {
		return boundEvent, true
	}
	return boundEvent, false
}

// localEventOfCLI is the Local harness event of each Copilot CLI event the
// per-user CLI hook document and the Local hook file both bind. The Copilot
// CLI maps the PascalCase keys of a hook file to these camelCase events the
// same way (Stop is agentStop).
var localEventOfCLI = map[string]string{
	"sessionStart":        "SessionStart",
	"userPromptSubmitted": "UserPromptSubmit",
	"preToolUse":          "PreToolUse",
	"postToolUse":         "PostToolUse",
	"preCompact":          "PreCompact",
	"subagentStart":       "SubagentStart",
	"subagentStop":        "SubagentStop",
	"agentStop":           "Stop",
}

// LocalEventOfCLI returns the Local harness event a Copilot CLI event maps
// to, or "" for a CLI event without one.
func LocalEventOfCLI(cliEvent string) string { return localEventOfCLI[cliEvent] }

// CLIHookLocalEvent matches a Local harness event delivered through the
// per-user CLI hook document to the event bound by that document's command.
// It does not infer an event from tool fields or accept a different event.
func CLIHookLocalEvent(boundEvent, bodyEvent string) (string, bool) {
	local := localEventOfCLI[boundEvent]
	return local, local != "" && bodyEvent == local
}

// LocalBindingCLIEvent reads a body delivered to a hook command bound to the
// Local event boundLocal (--hook-surface vscode-local). When the body is the
// Copilot CLI's own camelCase body for that event, it returns the CLI event
// the command is run as. Copilot CLI before 1.0.21 runs a PascalCase hook
// key as the matching CLI event (PreToolUse as preToolUse, Stop as
// agentStop) and sends that event's plain CLI body: sessionId, timestamp,
// cwd and the event's own fields (toolName, toolArgs), without
// hook_event_name. From 1.0.21 it sends the Local body instead.
//
// The event stays the one the command binds; the body only shows which
// harness delivered it. A body that names an event, carries a Local field
// or lacks the CLI envelope is not a CLI body, and a body that is not one
// JSON object is neither.
func LocalBindingCLIEvent(boundLocal string, body []byte) (string, bool) {
	cli := cliEventOfLocal(boundLocal)
	if cli == "" {
		return "", false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		return "", false
	}
	for key := range fields {
		if localBodyField(key) {
			return "", false
		}
	}
	for _, key := range []string{"sessionId", "timestamp", "cwd"} {
		if _, ok := fields[key]; !ok {
			return "", false
		}
	}
	return cli, true
}

// LocalBindingCLIEventPrefix recognizes a CLI delivery whose tool input was
// cut off by the hook's size cap. Require a CLI-only top-level key and no
// visible Local key, including the key of a truncated Local value. The
// installed command still supplies the event.
func LocalBindingCLIEventPrefix(boundLocal string, prefix []byte) string {
	cli := cliEventOfLocal(boundLocal)
	if cli == "" {
		return ""
	}
	decoder := json.NewDecoder(bytes.NewReader(prefix))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return ""
	}
	var cliBody bool
	for decoder.More() {
		token, err := decoder.Token()
		if err == io.ErrUnexpectedEOF || err == io.EOF {
			break
		}
		if err != nil {
			return ""
		}
		key, _ := token.(string)
		if localBodyField(key) {
			return ""
		}
		switch key {
		case "sessionId", "toolName", "toolArgs":
			cliBody = true
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			if err != io.ErrUnexpectedEOF && err != io.EOF {
				return ""
			}
			break
		}
	}
	if cliBody {
		return cli
	}
	return ""
}

func cliEventOfLocal(boundLocal string) string {
	boundLocal = strings.TrimSpace(boundLocal)
	for event, local := range localEventOfCLI {
		if local == boundLocal {
			return event
		}
	}
	return ""
}

// localBodyField identifies a field of the Local body: its event name and
// its snake_case session, tool and transcript fields.
func localBodyField(key string) bool {
	switch key {
	case "hook_event_name", "session_id", "tool_name", "tool_input", "tool_use_id",
		"tool_response", "transcript_path":
		return true
	default:
		return false
	}
}

// CLIHookLocalForeignField identifies a CLI-only envelope field. A Local body
// delivered through the per-user CLI document cannot carry CLI fields beside
// its Local shape, even when the extra value is null.
func CLIHookLocalForeignField(key string) bool {
	switch key {
	case "hookName", "toolName", "toolArgs", "toolCalls", "toolInput",
		"tool_args", "args", "arguments", "sessionId", "permissionSuggestions":
		return true
	default:
		return false
	}
}
