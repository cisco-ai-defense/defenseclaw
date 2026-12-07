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

// Package compile translates a resolved sandbox policy into the Strands Box
// policy language. It refuses a deny or limit that Box cannot express.
package compile

import (
	"fmt"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/admission"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

type disposition string

const (
	compiled      disposition = "compiled"
	hookEnforced  disposition = "hook-enforced only"
	unenforceable disposition = "unenforceable: refuse"
)

// effectiveCoverage names every field of packs.Effective, including its
// private resolution state. A reflection test fails when that type grows:
// a new source of policy cannot be silently lost by Box.
var effectiveCoverage = map[string]disposition{
	"Pack": compiled, "Profile": compiled, "NetworkMode": compiled,
	"Approvals": compiled, "Yolo": compiled, "Harness": compiled,
	"AnyHarness": compiled, "ProcessTree": unenforceable,
	"AllowedHarnesses": compiled, "Workspace": compiled,
	"Egress": compiled, "MCP": hookEnforced, "Resources": unenforceable,
	"Learn": compiled, "HookFailMode": hookEnforced,
	"HookOnTamper": hookEnforced, "HookOnSilence": hookEnforced,
	"HookSilenceAfter": hookEnforced, "Admin": compiled,
	"RepoPolicy": compiled, "RepoTightened": compiled,
	"admin": compiled, "requiredPack": compiled, "requiredLoaded": compiled,
	"project": compiled, "projectReal": compiled, "digest": compiled,
	"view": compiled, "reservedPorts": compiled, "floorProfile": compiled,
	"policySources": compiled, "home": compiled, "hostNames": compiled,
	"settings": compiled, "firewallBlock": compiled, "curatedAllow": compiled,
	"decider": compiled,
}

// Check refuses a resolved rule Box cannot enforce. It is called before
// rendering or launching, so a tighter administrator floor cannot turn into
// a silent Box allow. More granular render checks cover masks, feeds and
// grants after their concrete paths have been resolved.
func Check(eff *packs.Effective) error {
	if eff == nil || eff.Pack == nil {
		return &sandboxapi.Error{Code: sandboxapi.CodePackInvalid, Message: "the resolved sandbox pack is unavailable"}
	}
	if r := admission.CheckBoxRuntime(eff); r != nil {
		return r.APIError()
	}
	for _, rule := range []struct {
		set bool
		key string
	}{
		{eff.ProcessTree, "observe.process_tree"},
		{eff.Resources.CPU != "", "resources.cpu"},
		{eff.Resources.Memory != "", "resources.memory"},
		{eff.Egress.BlockLargeUploads, "egress.block_large_uploads"},
		// HostPortAccess alone is an allow and can be dropped. Actual
		// consented ports are a required capability and must refuse.
		{len(eff.MCP.HostPorts) > 0, "mcp.host_ports"},
	} {
		if rule.set {
			return ruleUnenforceable(eff, rule.key)
		}
	}
	return nil
}

func ruleUnenforceable(eff *packs.Effective, key string) error {
	layer := "the resolved policy"
	if setting, ok := eff.Setting(key); ok && setting.Origin != "" {
		layer = setting.Origin
	}
	return &sandboxapi.Error{
		Code:    sandboxapi.CodeRuleUnenforceable,
		Message: fmt.Sprintf("Strands Box cannot enforce %s from %s", key, layer),
		Detail:  "choose a backend that enforces this rule or remove the rule from its source",
	}
}
