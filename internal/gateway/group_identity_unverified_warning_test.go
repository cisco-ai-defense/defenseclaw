// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// The same resolve response is printed by profile explain and repeated by
// doctor. A qualified group without a verified own domain cannot select a
// bare assignment; the fallback must name that reason to the operator.
func TestUnverifiedOwnDomainWarnsOnProfileResolve(t *testing.T) {
	managedExplainView(t)
	previousLookup := profileExplainSubjectLookup
	profileExplainSubjectLookup = func(string) (profileSubject, error) {
		return profileSubject{UserID: "1201", UserName: "alice", Groups: []string{`CORP\Team`}}, nil
	}
	t.Cleanup(func() { profileExplainSubjectLookup = previousLookup; liveGuardrailProfiles.Store(nil) })
	liveGuardrailProfiles.Store(nil)
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{
		"default": {Mode: "observe"}, "strict": {Mode: "action"},
	}
	cfg.Guardrail.DefaultProfile = "default"
	cfg.Guardrail.ProfileAssignments = []config.ProfileAssignment{{
		Profile: "strict", Match: config.ProfileMatch{Groups: []string{"Team"}},
	}}
	api := NewAPIServer("127.0.0.1:0", nil, nil, nil, nil, cfg)
	t.Cleanup(func() { api.setGuardrailProfiles(nil) })
	req := httptest.NewRequest(http.MethodGet, "/api/v1/guardrail/profiles/resolve?user=alice", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	rec := httptest.NewRecorder()
	api.handleGuardrailProfileResolve(rec, req)
	var out struct {
		Profile  string   `json:"profile"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("resolve response: %v", err)
	}
	if !strings.Contains(strings.Join(out.Warnings, "\n"), `CORP\Team`) ||
		!strings.Contains(strings.Join(out.Warnings, "\n"), "not confirmed") {
		t.Fatalf("unverified domain group had no explanation: %q", out.Warnings)
	}
	if out.Profile != "default" {
		t.Fatalf("unverified domain matched a bare assignment: profile=%q", out.Profile)
	}
}
