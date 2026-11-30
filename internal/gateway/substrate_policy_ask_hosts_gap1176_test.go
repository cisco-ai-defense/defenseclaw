// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi/ateapifake"
)

// TestGAP1176PolicyTestReportsAskHosts: substrate-1 GAP-1176. policy test
// --host answered allowed: true for a host the egress policy lists but the
// profile's sandbox.ask_hosts holds for an approval, while the real request
// got 403 and an ask. The answer now says the request waits for an ask.
func TestGAP1176PolicyTestReportsAskHosts(t *testing.T) {
	fake := ateapifake.New()
	fake.PutActor(&ateapi.Actor{Metadata: &ateapi.ResourceMetadata{Atespace: "eng-web", Name: "alice-1"}})
	_ = fake.ForeignSetPolicy(ateapi.Ref("eng-web", "alice-1"), []*ateapi.EgressRule{{Https: &ateapi.HttpsRule{
		Hostnames: []string{"github.com", "example.com", "*.corp.example.net"}}}})
	f := newSubstrateFixture(t, func(c *SubstrateConfig) { c.Policies = fake })
	cfg := f.api.liveConfig()
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{"eng": {Sandbox: &config.SandboxAdminConfig{AskHosts: []string{"example.com"}}}}
	cfg.Substrate.Admin.AskHosts = []string{"*.corp.example.net"}
	host := func(h string) map[string]any {
		t.Helper()
		rec := f.do(t, f.admin, http.MethodGet, "/api/v1/substrate/policy/explain?actor=eng-web/alice-1&host="+h, "p-alice", "")
		var body map[string]any
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("explain %s: %d %s", h, rec.Code, rec.Body)
		}
		m, _ := body["host"].(map[string]any)
		return m
	}
	for _, c := range []struct{ host, decision, rule string }{
		{"example.com", "ask", "ask_hosts:example.com"},
		{"git.corp.example.net", "ask", "ask_hosts:*.corp.example.net"},
		{"github.com", "allow", ""},
		{"evil.example.org", "deny", ""},
	} {
		m := host(c.host)
		if m["decision"] != c.decision || (c.rule != "" && (m["ask"] != true || m["ask_rule"] != c.rule || m["note"] == nil)) || (c.rule == "" && m["ask"] != nil) {
			t.Errorf("%s: %v, want decision %s rule %q", c.host, m, c.decision, c.rule)
		}
		if want := c.decision != "deny"; m["allowed"] != want {
			t.Errorf("%s: allowed %v, want %v (the egress policy answer is kept)", c.host, m["allowed"], want)
		}
	}
}
