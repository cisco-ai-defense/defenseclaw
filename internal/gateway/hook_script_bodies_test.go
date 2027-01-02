// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"maps"
	"net/http"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

func hookScriptBodiesConfig(profile string) *config.Config {
	cfg := &config.Config{DeploymentMode: "managed_enterprise"}
	cfg.Enterprise.Profile = profile
	return cfg
}

// The header is read only by a standalone managed gateway whose code_ast lane
// runs; everywhere else the context is the one passed in.
func TestHookScriptBodiesOnlyOnStandaloneWithTheLaneOn(t *testing.T) {
	previous := ManagedEnterpriseActive()
	t.Cleanup(func() { SetManagedEnterpriseActive(previous) })
	SetManagedEnterpriseActive(false)

	bodies := map[string]string{"/home/u/a.py": "x = 1\n"}
	encoded, ok := hookpaths.EncodeScriptBodies(bodies)
	if !ok {
		t.Fatal("encode")
	}
	lane := func(mode string) *config.Config {
		cfg := hookScriptBodiesConfig("standalone")
		cfg.Guardrail.Cascade.Lanes = config.CascadeLaneValues{config.CascadeLaneCodeAST: mode}
		return cfg
	}
	inspectionOff := lane(config.CascadeLaneBlock)
	inspectionOff.Enterprise.Inspection.CodeAST = config.EnterpriseInspectionCodeASTOff
	for name, tc := range map[string]struct {
		cfg    *config.Config
		header string
		active bool
		want   bool
	}{
		"default lane":              {cfg: hookScriptBodiesConfig("standalone"), header: encoded, want: true},
		"shadow":                    {cfg: lane(config.CascadeLaneShadow), header: encoded, want: true},
		"block":                     {cfg: lane(config.CascadeLaneBlock), header: encoded, want: true},
		"lane off":                  {cfg: lane(config.CascadeLaneOff), header: encoded},
		"enterprise inspection off": {cfg: inspectionOff, header: encoded},
		"secure client":             {cfg: hookScriptBodiesConfig("secure_client"), header: encoded},
		"secure client process":     {cfg: hookScriptBodiesConfig("standalone"), header: encoded, active: true},
		"per user":                  {cfg: &config.Config{}, header: encoded},
		"no config":                 {header: encoded},
		"no header":                 {cfg: hookScriptBodiesConfig("standalone")},
		"malformed":                 {cfg: hookScriptBodiesConfig("standalone"), header: "!!!"},
	} {
		t.Run(name, func(t *testing.T) {
			SetManagedEnterpriseActive(tc.active)
			header := http.Header{}
			if tc.header != "" {
				header.Set(hookpaths.ScriptBodiesHeader, tc.header)
			}
			ctx := context.Background()
			next := withHookScriptBodies(ctx, tc.cfg, header)
			got := hookScriptBodiesFromContext(next)
			if tc.want && !maps.Equal(got, bodies) || !tc.want && (got != nil || next != ctx) {
				t.Fatalf("got %d bodies, want them: %v", len(got), tc.want)
			}
		})
	}
}
