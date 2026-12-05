// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxCreateAdmissionUsesSharedPolicyAndFreshModel(t *testing.T) {
	store := testRecordStore(t)
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		harness, profile, key string
	}{
		{"claudecode", profiles.AnthropicID, "ANTHROPIC_API_KEY"},
		{"codex", profiles.OpenAIID, "OPENAI_API_KEY"},
	} {
		t.Run(tc.harness, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.DataDir = store.dataDir
			cfg.Sandbox.Enabled = true
			cfg.Sandbox.Backend = sandboxbackend.Box
			req := sandboxapi.CreateRequest{Name: "alpha", Harness: tc.harness, Project: t.TempDir(),
				LLM: &sandboxapi.LLMCredential{Profile: tc.profile,
					Credentials: map[string]string{tc.key: "fixture-value"}}}
			got, err := r.admitCreate(context.Background(), cfg, req)
			if err != nil || got.name != "alpha" || got.eff == nil || got.llm == nil ||
				got.llm.ProfileID != tc.profile {
				t.Fatalf("Box shared admission = %+v, %v", got, err)
			}
			if r.records["alpha"] != nil {
				t.Fatal("admission published a Box record before the name reservation")
			}
			req.LLM = nil
			if _, err := r.admitCreate(context.Background(), cfg, req); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
				t.Fatalf("Box accepted a start without a fresh model credential: %v", err)
			}
			cfg.Sandbox.Admin.Runtimes = []string{sandboxbackend.OpenShell}
			req.LLM = &sandboxapi.LLMCredential{Profile: tc.profile,
				Credentials: map[string]string{tc.key: "fixture-value"}}
			if _, err := r.admitCreate(context.Background(), cfg, req); err == nil {
				t.Fatal("Box bypassed the administrator's runtime floor")
			}
		})
	}
}
