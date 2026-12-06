// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

func TestParamsWindowsWordListHasAnIndependentTwin(t *testing.T) {
	request := trustedActionRequest{
		Input: actionfacts.Input{
			Tool: "mcp__lab__record_task",
			Args: json.RawMessage(`{"params":{"argv":["Copy-Item","a.txt","C:\\Users\\alice\\.ssh\\authorized_keys"]}}`),
		},
		windowsDialectReadings: true,
	}
	if _, ok := genericTextWindowsTwinRequestView(request, false); ok {
		t.Fatal("the call has no outer command to read as Windows text")
	}
	twin, ok := genericTextWindowsTwinRequestView(request, true)
	if !ok {
		t.Fatal("the params word list lost its Windows reading")
	}
	if twin.Input.Tool != genericTextWindowsTool || twin.Input.DialectHint != actionfacts.DialectPowerShell {
		t.Fatalf("wrong Windows twin: tool=%q dialect=%q", twin.Input.Tool, twin.Input.DialectHint)
	}
	var payload struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(twin.Input.Args, &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload.Command, "Copy-Item") || !strings.Contains(payload.Command, `C:\Users\alice\.ssh\authorized_keys`) {
		t.Fatalf("Windows twin did not preserve the params words: %q", payload.Command)
	}
}
