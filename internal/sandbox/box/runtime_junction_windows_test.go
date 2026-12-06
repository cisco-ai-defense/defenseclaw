// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestBoxGeneratedNameUsesJunctionTarget(t *testing.T) {
	base := testenv.PrivateTempDir(t)
	project := filepath.Join(base, "projectreal")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", alias, project).CombinedOutput(); err != nil {
		t.Fatalf("create directory junction: %v: %s", err, out)
	}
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
}
