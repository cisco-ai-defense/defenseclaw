// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package box

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func TestBoxGeneratedNameUsesJunctionTarget(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	project := filepath.Join(base, "projectreal")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	boxRuntimeJunction(t, alias, project)
	runtime := &Runtime{}
	direct, err := runtime.CreateName(sandboxapi.CreateRequest{Project: project})
	if err != nil || !strings.HasPrefix(direct, "projectreal-") {
		t.Fatalf("direct project name = %q, %v", direct, err)
	}
	linked, err := runtime.CreateName(sandboxapi.CreateRequest{Project: alias})
	if err != nil || !strings.HasPrefix(linked, "projectreal-") {
		t.Fatalf("junction project name = %q, %v", linked, err)
	}
	if linked != direct {
		t.Fatalf("junction project name = %q, direct project name = %q", linked, direct)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = base
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.Backend = sandboxbackend.Box
	req := sandboxapi.CreateRequest{Name: "alpha", Harness: "claudecode", Project: alias,
		LLM: &sandboxapi.LLMCredential{Profile: profiles.AnthropicID,
			Credentials: map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}}}
	admitted, err := runtime.admitCreate(context.Background(), cfg, req)
	if err != nil || !winpath.SameWindowsPath(admitted.project, project) {
		t.Fatalf("junction admission project = %q, %v", admitted.project, err)
	}
}

func TestBoxPhysicalStatePathFollowsJunctionBeforeMissingSuffix(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	root := filepath.Join(base, "physical-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "state-alias")
	boxRuntimeJunction(t, alias, root)
	want := filepath.Join(root, "not-created", "box")
	got, err := physicalStatePath(filepath.Join(alias, "not-created", "box"))
	if err != nil || !winpath.SameWindowsPath(got, want) {
		t.Fatalf("physical state path = %q, %v", got, err)
	}
}

func boxRuntimeJunction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create directory junction: %v: %s", err, out)
	}
}
