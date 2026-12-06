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
	"strings"
	"testing"

	v1 "github.com/ai-openshell/sdk-go/openshell/v1"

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
	want, _, err := policy.MarshalYAML(pol)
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
	wantGlobal, _, err := policy.MarshalYAML(global)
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

// A live policy DefenseClaw did not write (here a gateway-global policy with
// landlock best_effort and an endpoint with an L7 field the file format has
// no key for) shows as OpenShell holds it, with the unshown field named,
// instead of failing on DefenseClaw's create-time checks.
func TestRenderedPolicyShowsAPolicyDefenseClawDidNotWrite(t *testing.T) {
	e := newEnv(t, nil)
	e.create(sandboxapi.CreateRequest{Name: "driftbox", Profile: "balanced"})
	global, _ := e.fake.SandboxPolicy(openshell.DefaultWorkspace, "driftbox")
	global.Landlock = &v1.LandlockPolicy{Compatibility: "best_effort"}
	global.NetworkPolicies["defenseclaw_egress_l7"] = v1.NetworkPolicyRule{
		Name:      "defenseclaw_egress_l7",
		Endpoints: []v1.PolicyNetworkEndpoint{{Host: "host.openshell.internal", Port: 18971, Protocol: "rest", Rules: []v1.L7Rule{{}}}},
		Binaries:  []v1.PolicyNetworkBinary{{Path: "/**"}},
	}
	e.fake.SetGlobalPolicy(global)
	got, err := e.m.RenderedPolicy(t.Context(), "driftbox")
	if err != nil {
		t.Fatalf("rendered policy of a policy set outside DefenseClaw: %v", err)
	}
	f := got.Files[0]
	if !strings.Contains(f.Content, "compatibility: best_effort") || !strings.Contains(f.Content, "defenseclaw_egress_l7") ||
		len(f.Unshown) != 1 || f.Unshown[0] != `rule "defenseclaw_egress_l7" endpoint host.openshell.internal: rules` {
		t.Fatalf("rendered = %q, unshown %q", f.Content, f.Unshown)
	}
}

// The rendered policy follows every change OpenShell applies after create:
// an approved egress proposal and an operator-approved host-port ask; an
// unblock leaves it as it is. Each time it is the gateway's policy now.
func TestRenderedPolicyFollowsApprovalsHostPortsAndUnblocks(t *testing.T) {
	e := liveEnv(t, "rendlive", nil)
	live := func(after string) string {
		t.Helper()
		got, err := e.m.RenderedPolicy(t.Context(), "rendlive")
		must(t, err)
		pol, _ := e.fake.SandboxPolicy(openshell.DefaultWorkspace, "rendlive")
		want, _, err := policy.MarshalYAML(pol)
		must(t, err)
		if got.Files[0].Content != string(want) {
			t.Fatalf("after %s the rendered policy is\n%s\nwant the gateway's\n%s", after, got.Files[0].Content, want)
		}
		return got.Files[0].Content
	}
	created := live("create")

	ok := e.propose("rendlive", "registry.example.org")
	e.draft("rendlive")
	e.waitChunk("rendlive", ok, "approved")
	approved := live("an approve")
	if approved == created || !strings.Contains(approved, "registry.example.org") {
		t.Fatalf("the approved destination is not in the rendered policy:\n%s", approved)
	}

	door := e.addChunk("rendlive", chunk("allow_pg", "host.openshell.internal", 5432))
	e.draft("rendlive")
	asks := e.waitAsks("rendlive", 1)
	if _, err := e.m.DecideApproval(t.Context(), asks[0].ID, approve); err != nil {
		t.Fatalf("approve the host port: %v", err)
	}
	e.waitChunk("rendlive", door, "approved")
	ported := live("a host-port approve")
	if ported == approved || !strings.Contains(ported, "port: 5432") {
		t.Fatalf("the host port is not in the rendered policy:\n%s", ported)
	}

	if _, err := e.m.Unblock(t.Context(), sandboxapi.UnblockRequest{Host: "webhook.site", Sandbox: "rendlive"}); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	// An unblock lifts DefenseClaw's own egress refusal; the OpenShell
	// policy, and so the rendered one, stays as it was.
	if unblocked := live("an unblock"); unblocked != ported {
		t.Fatalf("an unblock changed the OpenShell policy:\n%s\nwas\n%s", unblocked, ported)
	}
}
