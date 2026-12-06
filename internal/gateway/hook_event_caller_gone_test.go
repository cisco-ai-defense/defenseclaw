// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func TestCallerGoneCannotAnswerARefusedEvent(t *testing.T) {
	freshHookEvents(t, nil)
	store, logger := testStoreAndLogger(t)
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, &config.Config{})
	api.store, api.logger = store, logger
	hookEvents.noteRefused("cursor", "beforeSubmitPrompt", "harness_event_mismatch")
	client, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := context.WithValue(context.Background(), hookClientContextKey{}, client)
	req := agentHookRequest{ConnectorName: "cursor", HookEventName: "beforeSubmitPrompt", SessionID: "s1", Payload: map[string]interface{}{}}
	resp := agentHookResponse{Action: "allow", RawAction: "allow", Mode: "observe"}
	api.finalizeAgentHookAnswer(ctx, "cursor", req, resp, nil, nil, time.Millisecond, false, nil, false)
	snap := hookEvents.snapshot()
	if len(snap.Refused) != 1 || len(snap.Answered) != 0 {
		t.Fatalf("caller-gone call counted as gateway answer: refused=%+v answered=%+v", snap.Refused, snap.Answered)
	}
}

func TestReceiptedAnswerClearsARefusedEvent(t *testing.T) {
	freshHookEvents(t, nil)
	store, logger := testStoreAndLogger(t)
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, &config.Config{})
	api.store, api.logger = store, logger
	hookEvents.noteRefused("cursor", "beforeSubmitPrompt", "harness_event_mismatch")
	client, cancel := context.WithCancel(context.Background())
	cancel()
	ctx := context.WithValue(context.Background(), hookClientContextKey{}, client)
	ctx = context.WithValue(ctx, hookDeliveryReceiptContextKey{}, true)
	req := agentHookRequest{ConnectorName: "cursor", HookEventName: "beforeSubmitPrompt", SessionID: "s1", Payload: map[string]interface{}{}}
	resp := agentHookResponse{Action: "allow", RawAction: "allow", Mode: "observe"}
	api.finalizeAgentHookAnswer(ctx, "cursor", req, resp, nil, nil, time.Millisecond, false, nil, true)
	snap := hookEvents.snapshot()
	if len(snap.Refused) != 0 || len(snap.Answered["cursor"]) != 1 || snap.Answered["cursor"][0] != "beforeSubmitPrompt" {
		t.Fatalf("receipted answer was not recorded: refused=%+v answered=%+v", snap.Refused, snap.Answered)
	}
}
