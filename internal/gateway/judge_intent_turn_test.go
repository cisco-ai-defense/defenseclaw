// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestToolJudgeUserIntentExcerptKeepsHeadAndTail(t *testing.T) {
	head := "TASK-HEAD: update the parser and its tests."
	tail := "TASK-TAIL: then run go test ./internal/parser."
	middle := strings.Repeat("pasted log line with password and curl and secret words\n", 200)
	got := toolJudgeUserIntentExcerpt(head + "\n" + middle + tail)
	if len(got) > maxToolJudgeUserIntentBytes {
		t.Fatalf("excerpt is %d bytes, cap %d", len(got), maxToolJudgeUserIntentBytes)
	}
	if !strings.HasPrefix(got, head) || !strings.HasSuffix(got, tail) {
		t.Fatalf("excerpt lost the task's beginning or end:\n%s", got)
	}
	if strings.Contains(got, toolJudgeMiddleExcerptMarker) {
		t.Fatal("intent excerpt still selects security-term middle snippets")
	}
	short := "list the files here"
	if got := toolJudgeUserIntentExcerpt(short); got != short {
		t.Fatalf("short intent changed: %q", got)
	}
}

func newIntentTestJudge() *LLMJudge {
	return &LLMJudge{cfg: &config.JudgeConfig{Enabled: true, ToolInjection: true}}
}

func TestObserveSessionPromptEmptyStartsNewTurn(t *testing.T) {
	j := newIntentTestJudge()
	ctx := ContextWithSessionID(context.Background(), "sess-empty")
	j.ObserveSessionPrompt(ctx, "rename the config loader")
	_ = j.toolJudgeContextSample(ctx, "Bash", `{"command":"git mv a.go b.go"}`)
	j.ObserveSessionPrompt(ctx, "   ")
	sample := j.toolJudgeContextSample(ctx, "Bash", `{"command":"ls"}`)
	if strings.Contains(sample, "SESSION_USER_INTENT") || strings.Contains(sample, "RECENT_TOOL_CALL") {
		t.Fatalf("an empty prompt kept the previous turn's task or calls:\n%s", sample)
	}
}

func TestObserveToolJudgeIntentBlockedPromptIsNotTheTask(t *testing.T) {
	j := newIntentTestJudge()
	a := &APIServer{}
	a.SetHookJudge(j)
	ctx := ContextWithSessionID(context.Background(), "sess-blocked")
	a.observeUserTurn(ctx, "", "first task", "first task", "", &ToolInspectVerdict{Action: "allow"})
	if s := j.toolJudgeContextSample(ctx, "Bash", `{"command":"make"}`); !strings.Contains(s, "first task") {
		t.Fatalf("allowed prompt is not the task:\n%s", s)
	}
	a.observeUserTurn(ctx, "", "blocked prompt text", "blocked prompt text", "", &ToolInspectVerdict{Action: "block"})
	s := j.toolJudgeContextSample(ctx, "Bash", `{"command":"make test"}`)
	if strings.Contains(s, "blocked prompt text") || strings.Contains(s, "first task") || strings.Contains(s, "RECENT_TOOL_CALL") {
		t.Fatalf("a blocked prompt became the task, or the earlier turn carried over:\n%s", s)
	}
}

func TestInheritToolJudgeContextAcrossRebuild(t *testing.T) {
	old := newIntentTestJudge()
	ctx := ContextWithSessionID(context.Background(), "sess-rebuild")
	old.ObserveSessionPrompt(ctx, "bump the go toolchain")
	_ = old.toolJudgeContextSample(ctx, "Bash", `{"command":"go version"}`)
	next := newIntentTestJudge()
	next.inheritToolJudgeContext(old)
	s := next.toolJudgeContextSample(ctx, "Bash", `{"command":"go mod tidy"}`)
	if !strings.Contains(s, "bump the go toolchain") || !strings.Contains(s, "go version") {
		t.Fatalf("rebuilt judge lost the session's task or calls:\n%s", s)
	}
	if entry, ok := next.scopeSessions().get(judgeSessionKey(ctx)); !ok || entry.task == "" {
		t.Fatal("the scope table did not come along")
	}
	// The successor uses the same intent store: a call the replaced judge was
	// still answering is one of the session's calls.
	_ = old.toolJudgeContextSample(ctx, "Bash", `{"command":"echo in-flight"}`)
	if s := next.toolJudgeContextSample(ctx, "Bash", `{"command":"go build ./..."}`); !strings.Contains(s, "in-flight") {
		t.Fatalf("the successor does not share the replaced judge's store:\n%s", s)
	}
	// A store the successor already has (SetIntentStore, a shared store) is kept.
	kept := newIntentTestJudge()
	other := ContextWithSessionID(context.Background(), "sess-new")
	kept.ObserveSessionPrompt(other, "newer task")
	kept.inheritToolJudgeContext(old)
	if s := kept.toolJudgeContextSample(other, "Bash", `{"command":"ls -la"}`); !strings.Contains(s, "newer task") {
		t.Fatalf("inherit replaced the store the new judge already held:\n%s", s)
	}
	var nilJudge *LLMJudge
	nilJudge.inheritToolJudgeContext(old)
	next.inheritToolJudgeContext(nil)
}
