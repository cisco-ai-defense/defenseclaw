// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/codesig"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

const (
	codexReviewApp      = "/Applications/DefenseClawMac.app"
	codexReviewAppID    = "com.cisco.defenseclaw.macos"
	codexReviewTimeout  = 20 * time.Second
	codexReviewMaxLine  = 4096
	codexReviewMessage  = "Codex is waiting to run this Computer Use call. You can approve this call or stop Computer Use for this turn."
	codexReviewToolName = "mcp__cua_repl__js"
)

var errCodexReviewStopped = errors.New("the DefenseClaw stop control was selected")

// CodexNativeReviewOptions is supplied by the trusted local integration, not
// by the hook payload. The team must be pinned independently of the app.
type CodexNativeReviewOptions struct {
	Enabled       bool
	TrustedTeamID string
}

// CodexNativeReviewRequest identifies the one held invocation. PolicyAction
// must be the effective policy decision, not an observe-only raw verdict.
type CodexNativeReviewRequest struct {
	Event, ToolName, PolicyAction string
	SessionID, TurnID, ToolUseID  string
}

// ReviewCodexNativeAction waits for authenticated approval of a pending Codex
// invocation. The caller must keep it held until this returns true and must
// deny it on any other result. This runs as the interactive macOS user.
func ReviewCodexNativeAction(ctx context.Context, opts CodexNativeReviewOptions, request CodexNativeReviewRequest) (bool, error) {
	return reviewCodexNativeAction(ctx, opts, request, func(ctx context.Context) (*exec.Cmd, error) {
		executable, err := codexReviewExecutable(ctx, opts.TrustedTeamID)
		if err != nil {
			return nil, err
		}
		return exec.CommandContext(ctx, executable, "--action-review-stdio", "--require-operator-authentication",
			"--require-exclusive-operator-review", "--require-explicit-cancel-origin"), nil
	})
}

// CodexNativeReviewAppFiles returns the two installed App files pinned during
// signing validation and checked again when reporting the registration.
func CodexNativeReviewAppFiles() []string {
	return []string{filepath.Join(codexReviewApp, "Contents", "MacOS", "DefenseClawMac"),
		filepath.Join(codexReviewApp, "Contents", "Info.plist")}
}

// VerifyCodexNativeReviewApp checks the installed Mac app without launching it.
func VerifyCodexNativeReviewApp(ctx context.Context, teamID string) error {
	_, err := codexReviewExecutable(ctx, teamID)
	return err
}

func codexReviewExecutable(ctx context.Context, teamID string) (string, error) {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		return "", errors.New("native action review requires an interactive macOS user")
	}
	app, err := winpath.EvalLinks(codexReviewApp)
	if err != nil || app != codexReviewApp {
		return "", errors.New("the installed DefenseClaw app is unavailable")
	}
	files := CodexNativeReviewAppFiles()
	executable := files[0]
	if path, err := winpath.EvalLinks(executable); err != nil || path != executable {
		return "", errors.New("the installed DefenseClaw app executable is unavailable")
	}
	result := codesig.VerifyDarwin(ctx, app, codesig.Darwin{
		TeamID: teamID, Identifier: codexReviewAppID,
	}, codesig.DarwinOptions{Pin: files})
	if !result.Verified {
		return "", errors.New("the installed DefenseClaw app did not match the trusted signing identity")
	}
	return executable, nil
}

func reviewCodexNativeAction(ctx context.Context, opts CodexNativeReviewOptions, request CodexNativeReviewRequest,
	command func(context.Context) (*exec.Cmd, error),
) (bool, error) {
	if !opts.Enabled || request.Event != "PreToolUse" || request.ToolName != codexReviewToolName || request.PolicyAction != "confirm" {
		return false, errors.New("the invocation is outside the enabled native action review scope")
	}
	if !request.hasIdentity() {
		return false, errors.New("the action review has an incomplete invocation identity")
	}
	ctx, cancel := context.WithTimeout(ctx, codexReviewTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	cmd, err := command(ctx)
	if err != nil {
		return false, err
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	input, err := cmd.StdinPipe()
	if err != nil {
		return false, err
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		return false, err
	}
	// Close local pipe ends even if a timed-out child left another writer open.
	stopClosing := context.AfterFunc(ctx, func() {
		_ = input.Close()
		_ = output.Close()
	})
	defer stopClosing()
	approved, err := exchangeCodexNativeReview(ctx, input, output)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if ctx.Err() != nil && !errors.Is(err, errCodexReviewStopped) {
		return false, ctx.Err()
	}
	return approved, err
}

func exchangeCodexNativeReview(ctx context.Context, input io.Writer, output io.Reader) (bool, error) {
	reader := bufio.NewReaderSize(output, codexReviewMaxLine)
	handshake, err := readCodexReviewRecord(reader)
	if err != nil || len(handshake) != 4 || string(handshake["protocol"]) != "1" ||
		string(handshake["operatorAuthentication"]) != "true" || string(handshake["exclusiveOperatorReview"]) != "true" ||
		string(handshake["explicitCancelOrigin"]) != "true" {
		return false, errors.New("the DefenseClaw app did not confirm authenticated Computer Use review and stop support")
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline).Milliseconds()
	if remaining <= 0 {
		return false, context.DeadlineExceeded
	}
	revision := rand.Text()
	update := struct {
		State                     string `json:"state"`
		Message                   string `json:"message"`
		Revision                  string `json:"revision"`
		AllowsTakeControl         bool   `json:"allowsTakeControl"`
		ReviewTimeoutMilliseconds int64  `json:"reviewTimeoutMilliseconds"`
	}{"pending", codexReviewMessage, revision, false, remaining}
	if err := json.NewEncoder(input).Encode(update); err != nil {
		return false, err
	}
	decision, err := readCodexReviewRecord(reader)
	var action, returnedRevision string
	if err != nil || len(decision) != 2 || json.Unmarshal(decision["revision"], &returnedRevision) != nil ||
		returnedRevision != revision || json.Unmarshal(decision["action"], &action) != nil {
		return false, errors.New("the DefenseClaw app did not resolve this action review")
	}
	switch action {
	case "approve":
		return true, nil
	case "cancel":
		return false, nil
	case "cancel_control":
		return false, errCodexReviewStopped
	default:
		return false, errors.New("the DefenseClaw app returned an unsupported action review decision")
	}
}

func (request CodexNativeReviewRequest) hasIdentity() bool {
	for _, id := range []string{request.SessionID, request.TurnID, request.ToolUseID} {
		if len(id) > 512 || strings.TrimSpace(id) == "" {
			return false
		}
	}
	return true
}

func readCodexReviewRecord(reader *bufio.Reader) (map[string]json.RawMessage, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	if !validUniqueGatewayResponse(line) {
		return nil, errors.New("invalid action review response")
	}
	var fields map[string]json.RawMessage
	err = json.Unmarshal(line, &fields)
	return fields, err
}
