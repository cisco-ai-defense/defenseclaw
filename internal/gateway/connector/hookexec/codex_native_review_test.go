// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestCodexNativeReviewScope(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		change  func(*CodexNativeReviewRequest)
	}{
		{"disabled", false, func(*CodexNativeReviewRequest) {}},
		{"other event", true, func(r *CodexNativeReviewRequest) { r.Event = "PermissionRequest" }},
		{"other tool", true, func(r *CodexNativeReviewRequest) { r.ToolName = "mcp__cua_repl__js_reset" }},
		{"no effective confirm", true, func(r *CodexNativeReviewRequest) { r.PolicyAction = "alert" }},
		{"no turn identity", true, func(r *CodexNativeReviewRequest) { r.TurnID = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := codexReviewTestRequest()
			test.change(&request)
			approved, err := reviewCodexNativeAction(t.Context(), CodexNativeReviewOptions{Enabled: test.enabled}, request,
				func(context.Context) (*exec.Cmd, error) {
					t.Fatal("an ineligible invocation started native action review")
					return nil, nil
				})
			if approved || err == nil {
				t.Fatalf("approved = %t, error = %v; want an ineligible review", approved, err)
			}
		})
	}
}

func TestCodexNativeReviewProtocol(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "test-provider-credential")
	t.Setenv("JEV_API_KEY", "test-visual-provider-credential")
	for _, test := range []struct {
		mode      string
		approved  bool
		wantError bool
		stopped   bool
	}{
		{"approve", true, false, false},
		{"cancel", false, false, false},
		{"cancel_control", false, true, true},
		{"stale", false, true, false},
		{"stale stop", false, true, false},
		{"closed", false, true, false},
		{"legacy", false, true, false},
		{"legacy exclusive", false, true, false},
		{"busy", false, true, false},
		{"unavailable", false, true, false},
		{"unexpected action", false, true, false},
		{"duplicate key", false, true, false},
		{"oversized", false, true, false},
		{"no newline", false, true, false},
	} {
		t.Run(test.mode, func(t *testing.T) {
			approved, err := reviewCodexNativeAction(t.Context(), CodexNativeReviewOptions{Enabled: true},
				codexReviewTestRequest(), codexReviewTestCommand(t, test.mode))
			if approved != test.approved || (err != nil) != test.wantError || errors.Is(err, errCodexReviewStopped) != test.stopped {
				t.Fatalf("approved = %t, error = %v; want approval=%t error=%t stopped=%t", approved, err, test.approved, test.wantError, test.stopped)
			}
		})
	}
}

func TestCodexNativeReviewDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	approved, err := reviewCodexNativeAction(ctx, CodexNativeReviewOptions{Enabled: true},
		codexReviewTestRequest(), codexReviewTestCommand(t, "wait"))
	if approved || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("approved = %t, error = %v; want deadline denial", approved, err)
	}
}

func codexReviewTestRequest() CodexNativeReviewRequest {
	return CodexNativeReviewRequest{
		Event: "PreToolUse", ToolName: "mcp__cua_repl__js", PolicyAction: "confirm",
		SessionID: "test-session", TurnID: "test-turn", ToolUseID: "test-invocation",
	}
}

func codexReviewTestCommand(t *testing.T, mode string) func(context.Context) (*exec.Cmd, error) {
	t.Helper()
	return func(ctx context.Context) (*exec.Cmd, error) {
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return exec.CommandContext(ctx, executable, "-test.run=^TestCodexNativeReviewChild$", "--", mode), nil
	}
}

func TestCodexNativeReviewChild(t *testing.T) {
	if len(os.Args) != 4 || os.Args[2] != "--" {
		return
	}
	if os.Getenv("OPENAI_API_KEY") != "" || os.Getenv("JEV_API_KEY") != "" {
		os.Exit(1)
	}
	mode := os.Args[3]
	switch mode {
	case "busy":
		os.Exit(1)
	case "legacy":
		fmt.Println(`{"protocol":1,"operatorAuthentication":true}`)
		os.Exit(0)
	case "legacy exclusive":
		fmt.Println(`{"protocol":1,"operatorAuthentication":true,"exclusiveOperatorReview":true}`)
		os.Exit(0)
	case "unavailable":
		fmt.Println(`{"protocol":1,"operatorAuthentication":false,"exclusiveOperatorReview":true,"explicitCancelOrigin":true}`)
		os.Exit(0)
	}
	fmt.Println(`{"protocol":1,"operatorAuthentication":true,"exclusiveOperatorReview":true,"explicitCancelOrigin":true}`)
	var update map[string]json.RawMessage
	if json.NewDecoder(os.Stdin).Decode(&update) != nil || len(update) != 5 ||
		string(update["state"]) != `"pending"` || string(update["allowsTakeControl"]) != "false" ||
		string(update["message"]) != `"`+codexReviewMessage+`"` {
		os.Exit(1)
	}
	var deadline int64
	if json.Unmarshal(update["reviewTimeoutMilliseconds"], &deadline) != nil || deadline <= 0 || deadline > 20000 {
		os.Exit(1)
	}
	revision := string(update["revision"])
	if len(revision) < 20 {
		os.Exit(1)
	}
	switch mode {
	case "approve", "cancel", "cancel_control":
		fmt.Printf("{\"action\":%q,\"revision\":%s}\n", mode, revision)
	case "stale":
		fmt.Println(`{"action":"approve","revision":"old-revision"}`)
	case "stale stop":
		fmt.Println(`{"action":"cancel_control","revision":"old-revision"}`)
	case "closed":
		// EOF while the pending decision is unresolved.
	case "unexpected action":
		fmt.Printf("{\"action\":\"take_control\",\"revision\":%s}\n", revision)
	case "duplicate key":
		fmt.Printf("{\"action\":\"cancel\",\"action\":\"approve\",\"revision\":%s}\n", revision)
	case "oversized":
		fmt.Printf("{\"action\":\"%s\",\"revision\":%s}\n", strings.Repeat("a", 5000), revision)
	case "no newline":
		fmt.Printf("{\"action\":\"approve\",\"revision\":%s}", revision)
	case "wait":
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}
