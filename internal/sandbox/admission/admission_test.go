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

package admission

import (
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func nolog(string, ...any) {}

// A project without a repository policy matches the "none" pin and an
// unpinned run; any other pin is a conflict, since the client staged the
// run with a policy that is not there now.
func TestRepoPolicyPin(t *testing.T) {
	project := t.TempDir()
	for _, want := range []string{"", sandboxapi.NoRepoPolicy} {
		if rp, err := RepoPolicy(project, want, nolog); rp != nil || err != nil {
			t.Fatalf("RepoPolicy(%q) = %+v, %v", want, rp, err)
		}
	}
	_, err := RepoPolicy(project, "sha256:00", nolog)
	var apiErr *sandboxapi.Error
	if !errors.As(err, &apiErr) || apiErr.Code != sandboxapi.CodeConflict {
		t.Fatalf("a changed repository policy = %v, want conflict", err)
	}
}

// The closed floor hands over nothing: no approvals, no credentials, no
// unblocks, no host ports, and foreign sandboxes stop.
func TestClosedFloor(t *testing.T) {
	f := ClosedFloor()
	if f.UserApprovals != config.OpenShellUserApprovalsNone || len(f.AllowedCredentials) != 1 ||
		f.AllowedCredentials[0] != config.OpenShellCredentialsNone || f.AllowUnblock == nil || *f.AllowUnblock ||
		f.AllowHostPorts == nil || *f.AllowHostPorts || f.ForeignSandboxes != config.OpenShellForeignSandboxesStop {
		t.Fatalf("closed floor = %+v", f)
	}
	if _, ok := EffectiveFloor(nil); ok {
		t.Fatal("no policy has a floor")
	}
}

// A copy-mode run, and a mount with no project, never refuse on their
// policy sources.
func TestCheckPolicySourcesOnlyJudgesMounts(t *testing.T) {
	cfg := &config.Config{}
	eff, _, err := Resolve(cfg, packs.Flags{}, nolog)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPolicySources(config.OpenShellWorkdirCopy, "/work", eff, nolog); err != nil {
		t.Fatal(err)
	}
	if err := CheckPolicySources(config.OpenShellWorkdirMount, "", eff, nolog); err != nil {
		t.Fatal(err)
	}
}

func TestBoxRuntimeAdmissionUsesResolvedFloor(t *testing.T) {
	for _, tc := range []struct {
		name             string
		runtimes         []string
		boxRefused       bool
		openShellRefused bool
	}{
		{"unset", nil, false, false},
		{"box only", []string{"box"}, false, true},
		{"openshell and box", []string{config.SandboxRuntimeOpenShell, "box"}, false, false},
		{"openshell only", []string{config.SandboxRuntimeOpenShell}, true, false},
		{"substrate only", []string{config.SandboxRuntimeSubstrate}, true, true},
		{"invalid near miss", []string{"boox"}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Sandbox.Admin.Runtimes = tc.runtimes
			eff, _, err := Resolve(cfg, packs.Flags{}, nolog)
			if err != nil {
				t.Fatal(err)
			}
			refusal := CheckBoxRuntime(eff)
			if (refusal != nil) != tc.boxRefused {
				t.Fatalf("Box refusal = %v, want refused %v", refusal, tc.boxRefused)
			}
			if refusal != nil && (refusal.Code != sandboxapi.ReasonBackendNotSetUp || refusal.Backend != sandboxbackend.Box) {
				t.Fatalf("wrong Box refusal: %+v", refusal)
			}
			if refused := CheckRuntime(eff, sandboxbackend.OpenShell) != nil; refused != tc.openShellRefused {
				t.Fatalf("OpenShell refusal = %v, want refused %v", refused, tc.openShellRefused)
			}
		})
	}
	if r := CheckBoxRuntime(nil); r == nil || r.Code != sandboxapi.ReasonBackendNotSetUp {
		t.Fatalf("missing policy must fail closed, got %v", r)
	}
}
