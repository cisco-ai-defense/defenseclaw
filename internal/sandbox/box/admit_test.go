// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	profiles "github.com/defenseclaw/defenseclaw/internal/sandbox/profileid"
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
			if _, err := r.admitCreate(context.Background(), cfg, req); !sandboxapi.IsCode(err, sandboxapi.CodeBackendUnsupported) ||
				!strings.Contains(err.Error(), "sandbox.backend_not_set_up") {
				t.Fatalf("Box bypassed the administrator's runtime floor: %v", err)
			}
			cfg.Sandbox.Admin.Runtimes = []string{sandboxbackend.Box}
			cfg.Sandbox.Admin.AllowedCredentials = []string{config.OpenShellCredentialsNone}
			if _, err := r.admitCreate(context.Background(), cfg, req); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
				t.Fatalf("Box bypassed the administrator's credential floor: %v", err)
			}
			cfg.Sandbox.Admin.AllowedCredentials = nil
			for _, mutate := range []struct {
				name  string
				apply func(*sandboxapi.CreateRequest)
			}{
				{"copy-workspace", func(q *sandboxapi.CreateRequest) { q.Copy = true }},
				{"context", func(q *sandboxapi.CreateRequest) { q.Context = []string{t.TempDir()} }},
				{"environment", func(q *sandboxapi.CreateRequest) { q.Env = map[string]string{"USER_CHOICE": "yes"} }},
				{"time-zone", func(q *sandboxapi.CreateRequest) { q.TimeZone = "UTC" }},
				{"snapshot", func(q *sandboxapi.CreateRequest) { q.NoSnapshot = true }},
				{"image-build", func(q *sandboxapi.CreateRequest) { q.NoBuild = true }},
				{"region", func(q *sandboxapi.CreateRequest) { q.LLM.BedrockRegion = "us-east-1" }},
			} {
				t.Run(mutate.name, func(t *testing.T) {
					changed := req
					if req.LLM != nil {
						copyLLM := *req.LLM
						changed.LLM = &copyLLM
					}
					mutate.apply(&changed)
					if _, err := r.admitCreate(context.Background(), cfg, changed); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
						t.Fatalf("Box silently accepted unsupported %s: %v", mutate.name, err)
					}
				})
			}
			changed := req
			changed.Credentials = []sandboxapi.CredentialBinding{{Name: "CUSTOM_TOKEN", Value: "fixture-value"}}
			if _, err := r.admitCreate(context.Background(), cfg, changed); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("Box accepted a custom credential binding: %v", err)
			}
		})
	}
}

func TestBoxAdmissionRefusesPolicyForcedCopyBeforeRecord(t *testing.T) {
	for _, tc := range []struct {
		name, origin string
		set          func(*testing.T, *config.Config, string)
	}{
		{"managed", packs.ConstraintManagedCopyOnly, func(_ *testing.T, cfg *config.Config, _ string) {
			cfg.DeploymentMode = "managed_enterprise"
		}},
		{"administrator", "openshell.admin.allow_mount", func(_ *testing.T, cfg *config.Config, _ string) {
			no := false
			cfg.Sandbox.Admin.AllowMount = &no
		}},
		{"require-copy-for", "openshell.admin.require_copy_for", func(_ *testing.T, cfg *config.Config, project string) {
			cfg.Sandbox.Admin.RequireCopyFor = []string{project}
		}},
		{"configuration", "sandbox.workdir.mode", func(_ *testing.T, cfg *config.Config, _ string) {
			cfg.Sandbox.Workdir.Mode = config.OpenShellWorkdirCopy
		}},
		{"repository", packs.RepoPolicyConstraint, func(t *testing.T, _ *config.Config, project string) {
			path := filepath.Join(project, packs.RepoPolicyPath)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path,
				[]byte("version: 1\nworkspace: {mode: copy}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := testRecordStore(t)
			cfg := config.DefaultConfig()
			cfg.DataDir = store.dataDir
			cfg.Sandbox.Enabled = true
			cfg.Sandbox.Backend = sandboxbackend.Box
			cfg.Sandbox.Admin.Runtimes = []string{sandboxbackend.Box}
			project := t.TempDir()
			tc.set(t, cfg, project)
			r, err := New(Options{DataDir: store.dataDir})
			if err != nil {
				t.Fatal(err)
			}
			req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: project,
				LLM: &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
					Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}}
			if _, err := r.admitCreate(context.Background(), cfg, req); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) ||
				!strings.Contains(err.Error(), "workdir.mode") || !strings.Contains(err.Error(), tc.origin) {
				t.Fatalf("policy-forced copy was not refused before a live mount: %v", err)
			}
			if r.Holds(req.Name) != backend.NotHeld {
				t.Fatal("refused policy-forced copy reserved a Box name")
			}
		})
	}
}

func TestBoxAdmissionReportsHarnessRefusalBeforeCopyTransport(t *testing.T) {
	store := testRecordStore(t)
	cfg := config.DefaultConfig()
	cfg.DataDir = store.dataDir
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	cfg.Sandbox.Admin.Runtimes = []string{sandboxbackend.Box}
	cfg.Sandbox.Admin.AllowedHarnesses = []string{"codex"}
	cfg.Sandbox.Workdir.Mode = config.OpenShellWorkdirCopy
	r, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: t.TempDir(),
		LLM: &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
			Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}}
	_, err = r.admitCreate(context.Background(), cfg, req)
	if !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) || !strings.Contains(err.Error(), "harness") ||
		strings.Contains(err.Error(), "workdir.mode") || r.Holds(req.Name) != backend.NotHeld {
		t.Fatalf("forbidden harness was hidden by the copy transport refusal or reserved a name: %v", err)
	}
}
