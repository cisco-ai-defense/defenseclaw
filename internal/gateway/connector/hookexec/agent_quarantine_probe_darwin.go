// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"encoding/json"
	"io"
	"os"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

// RunDarwinQuarantineProbe is the installed Secure Client shell hook's
// local fallback. Exit 0 commits one native JSON denial. Exit 1 leaves the
// shell hook to its ordinary response path. The shell uses --oversized
// only when it captured the prefix of an oversized input.
func RunDarwinQuarantineProbe(args []string, stdin io.Reader, stdout io.Writer) int {
	executable, err := os.Executable()
	if err != nil || !agentquarantine.DarwinSecureClientGatewayTrusted(executable) {
		return 1
	}
	projection, verified := agentquarantine.ReadDarwinHookProjection()
	if !verified {
		return 1
	}
	return renderDarwinQuarantineProbe(args, stdin, stdout, projection)
}

func renderDarwinQuarantineProbe(args []string, stdin io.Reader, stdout io.Writer, projection agentquarantine.HookProjection) int {
	oversized := len(args) > 0 && args[0] == "--oversized"
	if oversized {
		args = args[1:]
	}
	if len(args) == 0 || !agentquarantine.SupportsConnectorOn("darwin", args[0]) || !projection.VerifiedFor(args[0]) {
		return 1
	}
	payload, err := io.ReadAll(io.LimitReader(stdin, defaultMaxBody+1))
	if err != nil || int64(len(payload)) > defaultMaxBody {
		return 1
	}
	var answer bytes.Buffer
	opts := Options{Connector: args[0], Stdout: &answer, Stderr: io.Discard}
	switch opts.Connector {
	case "claudecode", "cursor":
		if len(args) != 1 {
			return 1
		}
	case "codex":
		if len(args) != 3 || !codexContractAllowsEvent(args[2], args[1]) {
			return 1
		}
		opts.Event, opts.HookContractID, opts.eventBound = args[1], args[2], true
	case "copilot":
		if len(args) != 2 {
			return 1
		}
		opts.Event, opts.eventBound = args[1], true
	}
	sp, _ := specFor(opts.Connector)
	if oversized {
		if opts.Connector == "claudecode" && payloadPrefixFields(payload)["cursor_version"] != "" {
			return 1
		}
		opts.ManagedEnterprise = true
		opts.failurePayload = payload
		opts.AgentQuarantined = func(connectorName, event string) (int, bool) {
			return projection.Version, projection.Blocks(connectorName, event)
		}
		if code, applied := denyQuarantinedOversizedAgent(opts, sp, payload); code != 0 || !applied {
			return 1
		}
	} else {
		if !darwinQuarantineUnambiguousEvent(&opts, payload) || !projection.Blocks(opts.Connector, opts.Event) {
			return 1
		}
		if emitAgentQuarantine(opts, sp) != 0 {
			return 1
		}
	}
	if answer.Len() == 0 {
		return 1
	}
	if _, err := answer.WriteTo(stdout); err != nil {
		return 1
	}
	return 0
}

func darwinQuarantineUnambiguousEvent(opts *Options, payload []byte) bool {
	if !validUniqueGatewayResponse(payload) {
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		return false
	}
	if opts.Connector == "claudecode" && fields["cursor_version"] != nil {
		// Cursor can import Claude's hook. Its own installed hook owns
		// that event and must use the Cursor projection bit.
		return false
	}
	if opts.Connector == "copilot" {
		// The installed CLI/App command binds the event. Native stdin can
		// omit the event, unlike the separate VS Code Local harness.
		if !darwinQuarantineEventFieldAgrees(fields, "hookName", opts.Event) {
			return false
		}
	} else {
		var event string
		if json.Unmarshal(fields["hook_event_name"], &event) != nil || (opts.eventBound && event != opts.Event) {
			return false
		}
		opts.Event = event
	}
	for _, field := range []string{"hook_event_name", "hookEventName", "event_type", "eventType", "event_name", "eventName", "agent_action_name", "event"} {
		if !darwinQuarantineEventFieldAgrees(fields, field, opts.Event) {
			return false
		}
	}
	return true
}

func darwinQuarantineEventFieldAgrees(fields map[string]json.RawMessage, field, event string) bool {
	raw, present := fields[field]
	if !present {
		return true
	}
	var value string
	return json.Unmarshal(raw, &value) == nil && value == event
}
