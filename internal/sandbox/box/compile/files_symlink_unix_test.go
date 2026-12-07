//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestCompileFilesRejectsSymlinkedMaskAncestor(t *testing.T) {
	plan := fileFixture(t)
	if err := os.Symlink(plan.PrivateDir, filepath.Join(plan.Workspace, "linked")); err != nil {
		t.Fatal(err)
	}
	plan.Masked[0].Rel = "linked/secret.env"
	eff := resolvedNetwork(t, "balanced", "codex")
	if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("masked link ancestor = %v", err)
	}
}

func TestCompileFilesRejectsSymlinkedReadAndExecGrants(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, kind := range []string{"read", "exec"} {
		t.Run(kind, func(t *testing.T) {
			plan := fileFixture(t)
			link := filepath.Join(plan.OperatorHome, "linked-private")
			if err := os.Symlink(plan.PrivateDir, link); err != nil {
				t.Fatal(err)
			}
			if kind == "read" {
				plan.ReadOnly = []string{link}
			} else {
				plan.Executables = []string{link}
			}
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
				t.Fatalf("symlinked private grant = %v", err)
			}
		})
	}
}

// A grant inside the agent directory is otherwise allowed. The final file is
// regular, so only checking every path component prevents an alias into Box's
// private directory from becoming a read or executable grant.
func TestCompileFilesRejectsGrantThroughPrivateDirectoryLink(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	for _, kind := range []string{"read", "exec"} {
		t.Run(kind, func(t *testing.T) {
			plan := fileFixture(t)
			agentDir := filepath.Join(filepath.Dir(plan.BoxDir), "agent")
			link := filepath.Join(agentDir, "linked-private")
			if err := os.Symlink(plan.PrivateDir, link); err != nil {
				t.Fatal(err)
			}
			name := "credential"
			mode := os.FileMode(0o600)
			if kind == "exec" {
				name, mode = "box", 0o700
			}
			if err := os.WriteFile(filepath.Join(plan.PrivateDir, name), []byte("fixture"), mode); err != nil {
				t.Fatal(err)
			}
			grant := filepath.Join(link, name)
			if kind == "read" {
				plan.ReadOnly = []string{grant}
			} else {
				plan.Executables = []string{grant}
			}
			if _, err := CompileFiles(eff, plan); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) ||
				!strings.Contains(err.Error(), "workspace.grants") {
				t.Fatalf("%s through linked private directory was granted: %v", kind, err)
			}
		})
	}
}
