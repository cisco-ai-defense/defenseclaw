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

// Package admission is the policy admission every sandbox backend runs
// before it makes a sandbox: the pack, profile and floor resolution
// (packs.Resolve), the repository policy digest pin, the check that a
// mounted project cannot rewrite its own policy, and the floor a sandbox's
// decisions are bounded by. The OpenShell manager and the Strands Box
// backend call the same functions, so one request gets the same policy and
// the same refusal on both.
package admission

import (
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Logf is where admission writes its operator log lines.
type Logf func(format string, args ...any)

// Resolve resolves the effective sandbox policy for flags against cfg. A
// pack that does not load is the pack_invalid refusal, logged with
// OPENSHELL_PACK_INVALID.
func Resolve(cfg *config.Config, flags packs.Flags, logf Logf) (*packs.Effective, []packs.Violation, error) {
	eff, violations, err := packs.Resolve(cfg, flags)
	if err != nil {
		logf("%s: %v", gatewaylog.ErrCodeOpenShellPackInvalid, err)
		return nil, nil, &sandboxapi.Error{Code: sandboxapi.CodePackInvalid, Message: "the sandbox policy pack is invalid", Detail: err.Error()}
	}
	return eff, violations, nil
}

// RepoPolicy reads a project's repository policy (packs.LoadRepoPolicy)
// for a new sandbox. want is the digest the client resolved the run with
// (sandboxapi.NoRepoPolicy when the project had none, "" when the client
// does not say): a policy that changed since refuses the create, since the
// client staged a copy with the one it read.
func RepoPolicy(project, want string, logf Logf) (*packs.RepoPolicy, error) {
	rp, err := packs.LoadRepoPolicy(project)
	if err != nil {
		logf("%s: %v", gatewaylog.ErrCodeOpenShellPackInvalid, err)
		return nil, &sandboxapi.Error{Code: sandboxapi.CodePackInvalid,
			Message: "the repository policy " + packs.RepoPolicyPath + " of this project cannot be used", Detail: err.Error()}
	}
	got := sandboxapi.NoRepoPolicy
	if rp != nil {
		got = rp.Digest
	}
	if want != "" && want != got {
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict,
			"the repository policy %s of this project changed while the run started; run it again", packs.RepoPolicyPath)
	}
	return rp, nil
}

// CheckPolicySources refuses a policy the sandbox could rewrite. In mount
// mode the agent writes the project as the host user, and a custom pack is
// trusted because that user owns it (packs.Validate), so a pack file or
// pack directory inside the project (or holding it) would let the agent
// change its own policy on the next resolution: add allow entries that
// lift the blocklist feed or open private networks, drop block entries,
// relax the network mode. Create refuses such a mount (PlanMount with the
// policy sources protected); every later resolution checks again, because
// the configuration (sandbox.pack_dir, sandbox.pack) can move the
// policy under a running sandbox, which then fails closed.
func CheckPolicySources(mode, project string, eff *packs.Effective, logf Logf) error {
	if mode != config.OpenShellWorkdirMount || project == "" {
		return nil
	}
	for _, src := range eff.PolicySources() {
		if workspace.Overlaps(project, src) {
			logf("%s: the sandbox policy source %s overlaps the mounted project %s", gatewaylog.ErrCodeOpenShellPackInvalid, src, project)
			return &sandboxapi.Error{Code: sandboxapi.CodePackInvalid,
				Message: "the sandbox policy pack is inside the project folder the sandbox writes, so the agent could change its own policy",
				Detail:  src + " overlaps " + project + "; keep custom packs outside the project (for example in sandbox.pack_dir), or run with --copy"}
		}
	}
	return nil
}

// EffectiveFloor reads the floor F a resolved policy was resolved under
// (packs.Effective.Floor: the Flags.Floor of the resolution, or
// sandbox.admin without one); ok is false for no policy.
func EffectiveFloor(eff *packs.Effective) (config.SandboxAdminConfig, bool) {
	if eff == nil {
		return config.SandboxAdminConfig{}, false
	}
	return eff.Floor(), true
}

// CheckRuntime applies the resolved administrator floor before a backend
// starts a sandbox. An unset runtimes list allows the registered runtimes;
// an explicit list must name the requested runtime. Keep this check in the
// shared admission path so a Box request cannot bypass the same floor that
// OpenShell uses.
func CheckRuntime(eff *packs.Effective, runtime string) *sandboxapi.BackendRefusal {
	floor, ok := EffectiveFloor(eff)
	if ok && floor.AllowsRuntime(runtime) {
		return nil
	}
	why := "the sandbox administrator does not allow the " + runtime + " runtime"
	if !ok {
		why = "the sandbox administrator runtime policy is unavailable"
	}
	return &sandboxapi.BackendRefusal{
		Code: sandboxapi.ReasonBackendNotSetUp,
		What: "this command", Backend: runtime,
		Why: why,
		Fix: "Use a runtime your administrator allows.",
	}
}

// CheckBoxRuntime is the Box admission call. Box cannot use the OpenShell
// admission result when the administrator has selected OpenShell only.
func CheckBoxRuntime(eff *packs.Effective) *sandboxapi.BackendRefusal {
	return CheckRuntime(eff, sandboxbackend.Box)
}

// ClosedFloor is the floor of a managed sandbox whose floor is unknown: no
// approvals, no credentials, no unblocks, no host ports, and foreign
// sandboxes stop.
func ClosedFloor() config.SandboxAdminConfig {
	off := false
	return config.SandboxAdminConfig{
		UserApprovals: config.OpenShellUserApprovalsNone, AllowedCredentials: []string{config.OpenShellCredentialsNone},
		AllowUnblock: &off, AllowHostPorts: &off, ForeignSandboxes: config.OpenShellForeignSandboxesStop,
	}
}
