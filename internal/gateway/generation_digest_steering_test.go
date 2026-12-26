// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// An explicit steering_enabled: false gives the config component, and so the
// effective policy digest, of the unset key while no scope sets it true. A
// true, and a false that turns a wider true off, change both.
func TestEffectiveDigestReadsSteeringOffAsUnset(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	packDir, err := filepath.Abs(filepath.Join("..", "..", "policies", "guardrail", "default"))
	if err != nil {
		t.Fatal(err)
	}
	digests := func(doc string) [2]string {
		t.Helper()
		cfg, err := config.LoadRuntimeV8FromBytes("config.yaml", []byte(doc))
		if err != nil {
			t.Fatalf("%v\n%s", err, doc)
		}
		cfg.Guardrail.RulePackDir = packDir
		component, err := configDigest(cfg, newDigestScope(cfg, "", ""))
		if err != nil {
			t.Fatal(err)
		}
		policy, err := ComputeEffectivePolicyFor(t.Context(), cfg, EffectivePolicyOptions{Raw: []byte(doc)})
		if err != nil {
			t.Fatal(err)
		}
		if policy.Components["config"] != component {
			t.Fatalf("config component %s, want %s", policy.Components["config"], component)
		}
		return [2]string{component, policy.Digest}
	}
	scopes := []string{"<global>", "<connector>", "<profile>", "<profile connector>", "<automatic>", "<automatic connector>"}
	// doc sets steering_enabled at the scopes named and at no other.
	doc := func(enabled map[string]string) string {
		out := `config_version: 9
guardrail:
  mode: action
  rules: {<global>}
  connectors: {codex: {mode: action, rules: {<connector>}}}
  profiles: {p: {mode: action, rules: {<profile>}, connectors: {codex: {mode: action, rules: {<profile connector>}}}}}
application_protection:
  guardrail: {mode: action, rules: {<automatic>}}
  connectors: {cursor: {guardrail: {mode: action, rules: {<automatic connector>}}}}
`
		for _, scope := range scopes {
			field := ""
			if value := enabled[scope]; value != "" {
				field = "steering_enabled: " + value
			}
			// A rules block the key was alone in is gone without the key.
			if field == "" {
				out = strings.Replace(out, ", rules: {"+scope+"}", "", 1)
			}
			out = strings.Replace(out, scope, field, 1)
		}
		return out
	}
	unset := digests(doc(nil))
	all := map[string]string{}
	for _, scope := range scopes {
		all[scope] = "false"
		if got := digests(doc(map[string]string{scope: "false"})); got != unset {
			t.Errorf("%s false digests %v, unset %v", scope, got, unset)
		}
		got := digests(doc(map[string]string{scope: "true"}))
		if got[0] == unset[0] || got[1] == unset[1] {
			t.Errorf("%s true digests %v, unset %v", scope, got, unset)
		}
	}
	if got := digests(doc(all)); got != unset {
		t.Errorf("false at every scope digests %v, unset %v", got, unset)
	}
	on := digests(doc(map[string]string{"<global>": "true"}))
	for _, scope := range scopes[1:] {
		got := digests(doc(map[string]string{"<global>": "true", scope: "false"}))
		if got[0] == on[0] || got[1] == on[1] {
			t.Errorf("%s false under a true digests %v, no false %v", scope, got, on)
		}
	}
}
