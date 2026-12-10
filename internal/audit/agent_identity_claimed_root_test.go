// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
)

func TestCompatibilityAuditV8ClassifiesAgentInstallRootsAsPath(t *testing.T) {
	logger := newTestLogger(t)
	runtime := newTestRuntimeV8Emitter(t, logger.store, router.AdmissionOrdinary)
	logger.SetRuntimeV8Emitter(runtime)

	const (
		agentID    = "agt-0123456789abcdef"
		hostHash   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		defaultDir = "/home/alice@corp.example/.codex"
		claimedDir = "/home/alice@corp.example/codex-work"
	)
	if err := logger.LogEventCtx(context.Background(), Event{
		Action:                 string(ActionConnectorHook),
		Target:                 "PreToolUse",
		Actor:                  "defenseclaw",
		Severity:               "INFO",
		Connector:              "codex",
		AgentIdentityID:        agentID,
		AgentIdentityVerified:  true,
		AgentIdentityHasVerify: true,
		AgentInstallRoot:       defaultDir,
		AgentClaimedRoot:       claimedDir,
		AgentHostID:            hostHash,
	}); err != nil {
		t.Fatalf("LogEventCtx: %v", err)
	}
	_, records := runtime.snapshot()
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	body, _ := records[0].Body()
	obj, err := body.Object()
	if err != nil {
		t.Fatal(err)
	}
	if obj["defenseclaw.agent.identity.id"] != agentID ||
		obj["defenseclaw.agent.identity.verified"] != true ||
		obj["defenseclaw.agent.install.root"] != defaultDir ||
		obj["defenseclaw.agent.install.claimed_root"] != claimedDir ||
		obj["host.id"] != hostHash {
		t.Fatalf("unexpected v8 body = %+v", obj)
	}
	classes := records[0].FieldClasses()
	if classes["/defenseclaw.agent.install.root"] != observability.FieldClassPath ||
		classes["/defenseclaw.agent.install.claimed_root"] != observability.FieldClassPath {
		t.Fatalf("expected path field class for install roots: %+v", classes)
	}
	for _, profile := range []observabilityredaction.ProfileName{
		observabilityredaction.ProfileStrict,
		observabilityredaction.ProfileSensitive,
	} {
		projection := projectV8HistoryRecord(t, records[0], profile)
		projected, err := projection.Payload().Object()
		if err != nil {
			t.Fatal(err)
		}
		if text := strings.Join(flattenStrings(projected), "\n"); strings.Contains(text, "alice@corp.example") {
			t.Fatalf("profile %s leaked raw install path: %s", profile, text)
		}
	}
}
