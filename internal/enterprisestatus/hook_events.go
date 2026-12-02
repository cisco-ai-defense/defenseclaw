// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisestatus

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

const (
	// CodeConnectorHookEventsRefused names an agent build whose hook events
	// the gateway refused because they do not match the hook contract.
	CodeConnectorHookEventsRefused = "connector_hook_events_refused"
	// CodeCursorPromptHookUnavailable says Cursor prompts may not be
	// inspected: the gateway has seen no beforeSubmitPrompt hook.
	CodeCursorPromptHookUnavailable = "cursor_agent_prompt_hook_unavailable"
)

// HookEventHealth is the managed gateway's /health "hook_events" object: the
// hook events it answered per connector since it started, and the ones it
// refused because they did not match the hook contract (until the same event
// is answered, for at most 24 hours).
type HookEventHealth struct {
	Answered map[string][]string `json:"answered"`
	Refused  []HookEventRefusal  `json:"refused"`
}

// HookEventRefusal is one refused connector event and reason.
type HookEventRefusal struct {
	Connector string `json:"connector"`
	Event     string `json:"event"`
	Reason    string `json:"reason"`
	Count     int    `json:"count"`
	Last      string `json:"last"`
}

// AddHookEventWarnings adds one connector_hook_events_refused warning per
// connector with refused hook events. The gateway reports a refusal until
// it answers the same connector event or for 24 hours after it was last
// seen. A managed hook answers a refused event
// on its own, closed, so those prompts and tool calls were blocked instead
// of checked. A nil h (no gateway answer) adds nothing.
func (r *Result) AddHookEventWarnings(h *HookEventHealth) {
	if h == nil {
		return
	}
	byConnector := map[string][]HookEventRefusal{}
	for _, refusal := range h.Refused {
		if refusal.Connector == "" || refusal.Count <= 0 {
			continue
		}
		byConnector[refusal.Connector] = append(byConnector[refusal.Connector], refusal)
	}
	connectors := make([]string, 0, len(byConnector))
	for name := range byConnector {
		connectors = append(connectors, name)
	}
	sort.Strings(connectors)
	for _, name := range connectors {
		total, last, parts := 0, "", []string{}
		for _, refusal := range byConnector[name] {
			total += refusal.Count
			if refusal.Last > last {
				last = refusal.Last
			}
			parts = append(parts, fmt.Sprintf("%s: %s x%d", refusal.Event, refusal.Reason, refusal.Count))
		}
		r.AddWarning(CodeConnectorHookEventsRefused, fmt.Sprintf(
			"the gateway refused %d %s hook event(s) because they do not match the hook contract DefenseClaw supports (%s; last at %s), "+
				"so those prompts or tool calls were blocked instead of checked: the agent build on this computer sends hook events DefenseClaw does not support. "+
				"Update the agent to a supported version, start a new agent session and use it, then run verify again: "+
				"a refusal clears once the gateway answers the same hook event, and is no longer reported 24 hours after it was last seen",
			total, name, strings.Join(parts, ", "), last))
	}
}

// AddCursorPromptHookWarning adds cursor_agent_prompt_hook_unavailable
// unless the gateway answered a Cursor beforeSubmitPrompt hook since it
// started. Some Cursor Agent CLI builds send no beforeSubmitPrompt, and
// newer ones do; only a hook the gateway answered shows that prompts reach
// it. A nil h (no gateway answer) cannot show it.
func (r *Result) AddCursorPromptHookWarning(h *HookEventHealth) {
	if h != nil && slices.Contains(h.Answered["cursor"], "beforeSubmitPrompt") {
		return
	}
	r.AddWarning(CodeCursorPromptHookUnavailable, "the gateway has answered no Cursor prompt hook (beforeSubmitPrompt) since it started; "+
		"Cursor Agent CLI builds that do not send it (2026.10.01 among them) have their prompt text not inspected, only their tool calls. "+
		"Check hook_decision rows for actual coverage")
}
