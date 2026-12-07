// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/admission"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

type createAdmission struct {
	name       string
	project    string
	harness    *harness.Spec
	eff        *packs.Effective
	llm        *credplan.LLM
	repoDigest string
	masked     []workspace.MaskedPath
}

// admitCreate runs the shared policy and credential floor before a Box name,
// layout, binding or helper capability is made. Concrete workspace scanning
// and compilation run after the durable name reservation.
func (r *Runtime) admitCreate(ctx context.Context, cfg *config.Config, req sandboxapi.CreateRequest) (createAdmission, error) {
	if err := ctx.Err(); err != nil {
		return createAdmission{}, err
	}
	if cfg == nil || !cfg.Sandbox.Enabled {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeDisabled, sandboxapi.DisabledMessage)
	}
	if req.Backend != "" && req.Backend != sandboxbackend.Box ||
		req.Backend == "" && cfg.Sandbox.Backend != sandboxbackend.Box {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeBackendUnsupported, "this request does not select the Box backend")
	}
	if len(req.Credentials) != 0 {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot deliver custom --credential bindings")
	}
	if req.Copy {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot apply copy-mode workspaces")
	}
	for _, option := range []struct {
		set  bool
		name string
	}{
		{len(req.Context) != 0, "context mounts"},
		{len(req.Env) != 0, "custom environment variables"},
		{req.TimeZone != "", "time zone override"},
		{req.NoSnapshot, "snapshot override"},
		{req.NoBuild, "image build override"},
	} {
		if option.set {
			return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
				"Box Preview cannot apply %s", option.name)
		}
	}
	if req.LLM != nil && req.LLM.BedrockRegion != "" {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot apply a Bedrock region to this model profile")
	}
	harnessName := config.NormalizeConnectorName(req.Harness)
	if harnessName != "claudecode" && harnessName != "codex" {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeBackendUnsupported,
			"Box Preview supports Claude Code and Codex")
	}
	spec, ok := harness.Get(harnessName)
	if !ok {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "the requested harness is unavailable")
	}
	if !filepath.IsAbs(req.Project) || filepath.Clean(req.Project) != req.Project {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "a clean absolute project path is required")
	}
	project, err := winpath.EvalLinks(req.Project)
	if err != nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "the project path cannot be resolved")
	}
	info, err := os.Lstat(project)
	if err != nil || !info.IsDir() {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "the project path is not a directory")
	}
	name, err := r.CreateName(req)
	if err != nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "Box could not generate a sandbox name")
	}
	if !openshell.ValidSandboxName(name) {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid Box sandbox name")
	}
	repo, err := admission.RepoPolicy(project, req.RepoPolicyDigest, r.logf)
	if err != nil {
		return createAdmission{}, err
	}
	repoDigest := sandboxapi.NoRepoPolicy
	if repo != nil {
		repoDigest = repo.Digest
	}
	flags := packs.Flags{Pack: req.Pack, Harness: harnessName, Project: project,
		Profile: req.Profile, Copy: req.Copy, Safe: req.Safe, Yolo: req.Yolo,
		Unmask: req.Unmask, HostPorts: req.HostPorts, NoMCP: req.NoMCP,
		Learn: req.Learn, ProcessTree: req.ProcessTree, CPU: req.CPU, Memory: req.Memory,
		RepoPolicy: repo}
	eff, violations, err := admission.Resolve(cfg, flags, r.logf)
	if err != nil {
		return createAdmission{}, err
	}
	if fatal := packs.FirstFatal(violations); fatal != nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%s", fatal.Error())
	}
	if err := eff.Allow(packs.Action{Kind: packs.ActionHarness, Harness: harnessName}); err != nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%s", err)
	}
	if eff.Workspace.Mode != config.OpenShellWorkdirMount {
		origin := "the resolved policy"
		if setting, ok := eff.Setting("workdir.mode"); ok && setting.Origin != "" {
			origin = setting.Origin
		}
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot apply workdir.mode=%s from %s without a copy transport", eff.Workspace.Mode, origin)
	}
	if err := eff.Allow(packs.Action{Kind: packs.ActionMount, Path: project}); err != nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%s", err)
	}
	if err := admission.CheckPolicySources(eff.Workspace.Mode, project, eff, r.logf); err != nil {
		return createAdmission{}, err
	}
	if err := compile.Check(eff); err != nil {
		return createAdmission{}, err
	}
	llm, err := credplan.PlanLLM(spec, req.LLM, boxCredentialVars)
	if err != nil {
		return createAdmission{}, err
	}
	if llm == nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid,
			"Box Preview requires a fresh model credential for every start")
	}
	if refused := credplan.Refusal(eff.Floor(), llm.ProfileID, false); refused != nil {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeInvalid, "%s", refused.Error())
	}
	modelHost, supported := compile.ModelDestination(llm.ProfileID)
	if !supported || len(llm.Harness.Hosts) != 1 || llm.Harness.Hosts[0] != modelHost {
		return createAdmission{}, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot route this model profile's endpoint set")
	}
	if err := credplan.ModelEndpointRefusal(eff, modelHost); err != nil {
		return createAdmission{}, err
	}
	return createAdmission{name: name, project: project, harness: spec, eff: eff, llm: llm,
		repoDigest: repoDigest}, nil
}

func boxCredentialVars(id string) ([]credplan.Var, error) {
	switch id {
	case profiles.AnthropicID:
		return []credplan.Var{{Env: "ANTHROPIC_API_KEY", Required: true}}, nil
	case profiles.OpenAIID:
		return []credplan.Var{{Env: "OPENAI_API_KEY", Required: true}}, nil
	default:
		return nil, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable,
			"Box Preview cannot deliver this model credential profile")
	}
}
