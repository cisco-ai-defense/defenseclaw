// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package managedaid

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
)

const testAvcAgentID = "urn:cisco:avc:v1:cmid:dev-1:agent_class_id:claude-code:install_location:%2Fopt%2Fhomebrew%2Fbin%2Fclaude"

func TestProjectManagedVerdictCarriesAvcAgent(t *testing.T) {
	var event gatewaylog.Event
	var projection managedCompatibilityProjection
	body := verdictBody(map[string]any{
		"defenseclaw.agent.surface_id":     avcagentid.ProductSurfaceID("dev-1", "claudecode"),
		"defenseclaw.agent.avc.agent_id":   testAvcAgentID,
		"defenseclaw.agent.avc.resolution": "resolved",
		"defenseclaw.agent.class.id":       "urn:cisco:avc:agent-class:claude-code",
	})
	if !projectManagedVerdict(&event, body, &projection) {
		t.Fatal("projection rejected the record")
	}
	attrs := projectionAttributes(projection)
	for key, value := range body {
		if strings.HasPrefix(key, "defenseclaw.agent.") && attrs[key] != value {
			t.Errorf("attribute %s = %q, want %q", key, attrs[key], value)
		}
	}
}

func TestProjectManagedVerdictWithoutAvcAgentIsUnchanged(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"none": nil,
		"malformed": {
			"defenseclaw.agent.surface_id":     "urn:cisco:defenseclaw:v1:cmid:dev-1:product:invalid product",
			"defenseclaw.agent.avc.agent_id":   "agt-0123456789abcdef",
			"defenseclaw.agent.avc.resolution": "maybe",
			"defenseclaw.agent.class.id":       "claude-code",
		},
		"invalid URN segments": {
			"defenseclaw.agent.avc.agent_id": "urn:cisco:avc:v1:cmid:dev-1:agent_class_id:claude-code:install_location:%GG",
			"defenseclaw.agent.class.id":     "urn:cisco:avc:agent-class:Foo Bar",
		},
	} {
		var event gatewaylog.Event
		var projection managedCompatibilityProjection
		if !projectManagedVerdict(&event, verdictBody(extra), &projection) {
			t.Fatalf("%s: projection rejected the record", name)
		}
		for key := range projectionAttributes(projection) {
			if strings.HasPrefix(key, "defenseclaw.agent.") {
				t.Fatalf("%s: unexpected attribute %s", name, key)
			}
		}
	}
}
