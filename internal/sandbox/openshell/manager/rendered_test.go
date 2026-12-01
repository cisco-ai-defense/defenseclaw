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

//go:build !windows

package manager

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/policy"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The rendered policy is the one OpenShell enforces now: after create it
// is the sandbox's own; a change on the gateway after create (here a
// gateway-global policy, which OpenShell then enforces instead) shows at
// once, which a re-render from the record would miss.
func TestRenderedPolicyIsTheLivePolicy(t *testing.T) {
	e := newEnv(t, nil)
	e.create(sandboxapi.CreateRequest{Name: "rendbox", Profile: "balanced"})
	got, err := e.m.RenderedPolicy(t.Context(), "rendbox")
	must(t, err)
	pol, _ := e.fake.SandboxPolicy(openshell.DefaultWorkspace, "rendbox")
	want, err := policy.MarshalYAML(pol)
	must(t, err)
	if got.Backend != "openshell" || got.Sandbox != "rendbox" || got.Source != sandboxapi.RenderedSourceLive || len(got.Files) != 1 ||
		got.Files[0].Name != "policy.yaml" || got.Files[0].Format != sandboxapi.FormatOpenShellPolicyYAML || got.Files[0].Content != string(want) {
		t.Fatalf("rendered = %+v\nwant content:\n%s", got, want)
	}

	// The policy of the sandbox with one more rule, enforced gateway-wide.
	global, _ := e.fake.SandboxPolicy(openshell.DefaultWorkspace, "rendbox")
	added := false
	for name, rule := range global.NetworkPolicies {
		rule.Name = "live_" + name
		global.NetworkPolicies[rule.Name] = rule
		added = true
		break
	}
	if !added {
		t.Fatal("the balanced sandbox has no network policy to copy")
	}
	e.fake.SetGlobalPolicy(global)
	after, err := e.m.RenderedPolicy(t.Context(), "rendbox")
	must(t, err)
	wantGlobal, err := policy.MarshalYAML(global)
	must(t, err)
	if after.Files[0].Content != string(wantGlobal) || after.Files[0].Content == got.Files[0].Content {
		t.Fatalf("after a gateway change the rendered policy is still\n%s", after.Files[0].Content)
	}
}

// A name that is not one of this daemon's sandboxes is not found, without
// a gateway call: another sandbox on the gateway cannot be read through it.
func TestRenderedPolicyOnlyForOwnSandboxes(t *testing.T) {
	e := newEnv(t, nil)
	_, err := e.m.RenderedPolicy(t.Context(), "someone-elses")
	if !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("rendered policy of an unknown sandbox = %v", err)
	}
}
