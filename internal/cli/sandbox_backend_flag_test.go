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

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxcli"
)

// --backend is on the verbs that choose a backend; a verb that names a
// sandbox takes none (the sandbox's record says it).
func TestSandboxBackendFlagIsOnTheVerbsThatChooseOne(t *testing.T) {
	for _, path := range []string{"setup", "doctor", "run", "teardown", "policy show", "policy explain", "policy test", "pack validate"} {
		cmd, _, err := sandboxCmd.Find(strings.Fields(path))
		if err != nil || cmd.Flags().Lookup("backend") == nil {
			t.Errorf("sandbox %s has no --backend", path)
		}
	}
	for _, path := range []string{"doctor", "teardown"} {
		cmd, _, _ := sandboxCmd.Find(strings.Fields(path))
		if cmd.Flags().Lookup("all") == nil {
			t.Errorf("sandbox %s has no --all", path)
		}
	}
	for _, path := range []string{"connect", "exec", "stop", "start", "delete", "logs", "pull", "undo", "review", "status", "list", "backends"} {
		cmd, _, err := sandboxCmd.Find(strings.Fields(path))
		if err != nil || cmd.Flags().Lookup("backend") != nil {
			t.Errorf("sandbox %s has --backend (err %v)", path, err)
		}
	}
	setup, _, _ := sandboxCmd.Find([]string{"setup"})
	for _, name := range []string{"install", "install-openshell"} {
		if setup.Flags().Lookup(name) == nil {
			t.Errorf("sandbox setup has no --%s", name)
		}
	}
	backends, _, _ := sandboxCmd.Find([]string{"backends"})
	if backends.Annotations[sandboxConfigOptional] != "true" || backends.Annotations[sandboxAnyPlatform] != "true" {
		t.Errorf("sandbox backends annotations = %v", backends.Annotations)
	}
}

// Windows reaches `sandbox backends`, which says by name why it is refused;
// every other sandbox command still refuses the platform up front.
func TestSandboxBackendsRunsOnEveryPlatform(t *testing.T) {
	if err := sandboxHostRefusal("windows", "amd64", true); err == nil {
		t.Fatal("windows is no longer refused")
	}
	backends, _, _ := sandboxCmd.Find([]string{"backends"})
	doctor, _, _ := sandboxCmd.Find([]string{"doctor"})
	if backends.Annotations[sandboxAnyPlatform] != "true" || doctor.Annotations[sandboxAnyPlatform] == "true" {
		t.Fatal("only sandbox backends runs on every platform")
	}
}

func TestSandboxBackendFlagResolvesBeforeTheCommand(t *testing.T) {
	ran := false
	cmd := &cobra.Command{Use: "probe", RunE: sandboxRunE(func(context.Context, *sandboxcli.App, *cobra.Command, []string) error {
		ran = true
		return nil
	})}
	backendFlag(cmd)
	cmd.SetContext(t.Context())
	if err := cmd.Flags().Set("backend", "future"); err != nil {
		t.Fatal(err)
	}
	err := cmd.RunE(cmd, nil)
	var coded interface{ ExitCode() int }
	if ran || !errors.As(err, &coded) || coded.ExitCode() != 2 || !strings.Contains(err.Error(), `unknown sandbox backend "future"; this build has: openshell, box`) {
		t.Fatalf("ran=%t err=%v", ran, err)
	}
	if err := cmd.Flags().Set("backend", "box"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.RunE(cmd, nil); err != nil || !ran {
		t.Fatalf("box table row: ran=%t err=%v", ran, err)
	}
	ran = false
	if err := cmd.Flags().Set("backend", "openshell"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.RunE(cmd, nil); err != nil || !ran {
		t.Fatalf("openshell: ran=%t err=%v", ran, err)
	}
}

func TestSandboxAllExcludesBackend(t *testing.T) {
	cmd := newSandboxDoctorCmd()
	cmd.SetArgs([]string{"--all", "--backend", "openshell"})
	cmd.RunE = func(*cobra.Command, []string) error { t.Fatal("ran"); return nil }
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "none of the others can be") {
		t.Fatalf("--all --backend = %v", err)
	}
}
