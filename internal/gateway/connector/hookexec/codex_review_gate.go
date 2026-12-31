// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"time"
)

// CodexNativeReviewHeader advertises that the bound hook can hold the call and
// resolve an authenticated review before returning to Codex.
const CodexNativeReviewHeader = "X-DefenseClaw-Codex-Native-Review"

type codexReviewGate struct {
	turn    *codexReviewTurn
	request *CodexNativeReviewRequest
	pending bool
}

func (gate *codexReviewGate) bind(home string, payload []byte) string {
	request := codexReviewInvocation(payload)
	if request == nil {
		return "The registered Codex review hook requires a Computer Use call with a valid turn identity."
	}
	turn, err := acquireCodexReviewTurn(home, *request)
	if err != nil {
		return "DefenseClaw could not admit Computer Use for this turn."
	}
	gate.turn = turn
	if turn.stopped {
		return "DefenseClaw is holding Computer Use for this turn or has stopped it."
	}
	gate.request = request
	return ""
}

func codexReviewInvocation(payload []byte) *CodexNativeReviewRequest {
	var call map[string]json.RawMessage
	if !validUniqueGatewayResponse(payload) || json.Unmarshal(payload, &call) != nil ||
		rawStringOr(call, "tool_name", "") != codexReviewToolName || rawStringOr(call, "hook_event_name", "") != "PreToolUse" {
		return nil
	}
	request := CodexNativeReviewRequest{
		Event: "PreToolUse", ToolName: codexReviewToolName, PolicyAction: "confirm",
		SessionID: rawStringOr(call, "session_id", ""), TurnID: rawStringOr(call, "turn_id", ""),
		ToolUseID: rawStringOr(call, "tool_use_id", ""),
	}
	if !request.hasIdentity() {
		return nil
	}
	return &request
}

// First finish the bounded gateway phase. Codex reads its answer only after
// the hook exits, so an outstanding review can use a separate local deadline
// without keeping the gateway connection or its watchdog open.
func runCodexReviewGate(ctx context.Context, opts Options,
	review func(context.Context, CodexNativeReviewOptions, CodexNativeReviewRequest) (bool, error),
) int {
	opts = withDefaults(opts)
	if runtime.GOOS != "darwin" || opts.Connector != "codex" || opts.Event != "PreToolUse" || opts.ManagedEnterprise || opts.SecureClient {
		return emitCodexBlock(opts, "DefenseClaw native review requires a per-user macOS Codex PreToolUse hook.")
	}
	if opts.StartedAt.IsZero() {
		opts.StartedAt = time.Now()
	}
	// This hook is explicitly registered for Computer Use review. A gateway
	// outage leaves it unable to decide whether authentication is required.
	opts.FailMode, opts.StrictAvailability = "closed", true
	gate := &codexReviewGate{}
	opts.codexReview = gate
	defer func() {
		if gate.turn != nil {
			gate.turn.close()
		}
	}()
	code := runAnsweredHook(ctx, opts)
	if code != 0 || !gate.pending {
		return code
	}
	ctx, cancel := context.WithDeadline(ctx, opts.StartedAt.Add(25*time.Second))
	defer cancel()
	if opts.CodexNativeReviewStillEnabled != nil && !opts.CodexNativeReviewStillEnabled() {
		return emitCodexBlock(opts, "DefenseClaw Computer Use review was changed while this call was pending.")
	}
	closeDuringInstall(&opts, "closed")
	if opts.emergencyLatchSeen {
		return emitCodexBlock(opts, "EMERGENCY_STOP")
	}
	if opts.installWindowSeen {
		return emitCodexBlock(opts, "DefenseClaw is being installed or upgraded.")
	}
	approved, err := review(ctx, CodexNativeReviewOptions{
		Enabled: true, TrustedTeamID: opts.CodexNativeReviewTeamID,
	}, *gate.request)
	if errors.Is(err, errCodexReviewStopped) {
		if err := gate.turn.stop(); err != nil {
			return emitCodexBlock(opts, "DefenseClaw stopped this Computer Use call. The turn stop could not be confirmed.")
		}
		return emitCodexBlock(opts, "DefenseClaw stopped Computer Use for this turn.")
	}
	if err != nil || !approved || ctx.Err() != nil {
		return emitCodexBlock(opts, "DefenseClaw did not obtain authenticated approval for this computer-use call.")
	}
	if opts.CodexNativeReviewStillEnabled != nil && !opts.CodexNativeReviewStillEnabled() {
		return emitCodexBlock(opts, "DefenseClaw Computer Use review was changed while this call was pending.")
	}
	closeDuringInstall(&opts, "closed")
	if opts.emergencyLatchSeen {
		return emitCodexBlock(opts, "EMERGENCY_STOP")
	}
	if opts.installWindowSeen || ctx.Err() != nil {
		return emitCodexBlock(opts, "DefenseClaw did not obtain authenticated approval for this computer-use call.")
	}
	return 0
}

func deferCodexNativeReview(opts Options, sp spec, body []byte) (int, bool) {
	if opts.codexReview == nil || gatewayBlocked(body) {
		return 0, false
	}
	var fields map[string]json.RawMessage
	var needReview *bool
	if opts.codexReview.request == nil || !validUniqueGatewayResponse(body) || json.Unmarshal(body, &fields) != nil ||
		json.Unmarshal(fields["codex_native_review"], &needReview) != nil || needReview == nil {
		return failResponse(opts, sp, "closed", "missing or invalid Codex native-review policy response"), true
	}
	if !*needReview {
		return 0, false
	}
	if action, ambiguous := gatewayAction(body); ambiguous || action != "alert" {
		return failResponse(opts, sp, "closed", "Codex native-review policy contradicts the gateway verdict"), true
	}
	opts.codexReview.pending = true
	return 0, true
}
