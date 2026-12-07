// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"fmt"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// TetragonActionShieldPolicy writes this host's Shirudo agent-shield policy
// (Preview): dc_policy.bin for the shield's Beefile and the rule table the
// sensor helper names records with.
const TetragonActionShieldPolicy = "shield-policy"

// shieldTrust checks the guardian manifest and the eligible-accounts record
// as the sensor helper does; tests replace it.
var shieldTrust = func(path string) error { return managed.ValidateTrustedFilePath(path, "guardian manifest") }

// shieldLookup resolves an enrolled user's uid and home; tests replace it.
var shieldLookup kernelpolicy.UserLookup = func(name string) (int, string, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, "", err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return 0, "", err
	}
	return uid, account.HomeDir, nil
}

// shieldInstalls resolves the enrolled accounts' native agent installs and
// shieldWrite publishes the two files; tests replace both (the real writer
// needs root).
var (
	shieldInstalls = kernelpolicy.ResolveInstalls
	shieldWrite    = shirudo.WritePlan
)

// shieldFiles reads the agent files' identities and the mount roots, and
// shieldRulesTrusted checks the installed rule table and the map export
// file; tests replace both.
var (
	shieldFiles        = shirudo.HostFiles
	shieldRulesTrusted = kernelpolicy.RootTrusted
)

// shieldPlanInput is the policy builder's input for this host: the
// controls enterprise.kernel.controls turns on, the enrolled accounts of the
// guardian manifest (plus machine-policy accounts, as the helper enrolls
// them), and their native agent installs.
func (e *Env) shieldPlanInput(observe bool) (shirudo.PlanInput, error) {
	raw, err := readBounded(e.P(e.Layout.ConfigPath), maxInputBytes)
	if err != nil {
		return shirudo.PlanInput{}, fmt.Errorf("read %s: %w", e.Layout.ConfigPath, err)
	}
	validated, err := e.validateConfig(raw)
	if err != nil {
		return shirudo.PlanInput{}, err
	}
	intent := validated.Tetragon
	manifest := e.P(e.Layout.ManifestPath)
	enrollment, err := kernelpolicy.LoadEnrollment(manifest, shieldTrust, shieldLookup)
	if err != nil {
		return shirudo.PlanInput{}, fmt.Errorf("read the guardian manifest: %w", err)
	}
	if len(intent.MachinePolicy) > 0 {
		accounts, err := kernelpolicy.LoadEligibleAccounts(kernelpolicy.EligibleAccountsPath(manifest), shieldTrust)
		if err != nil {
			return shirudo.PlanInput{}, fmt.Errorf("read the eligible accounts record: %w", err)
		}
		enrollment = enrollment.WithMachinePolicy(accounts, intent.MachinePolicy)
	}
	fsys := kernelpolicy.OSFS()
	homes := map[int]string{}
	for _, row := range enrollment.Rows {
		homes[row.UID] = row.Home
	}
	return shirudo.PlanInput{
		Catalog:  kernel.MustLoad(),
		Installs: shieldInstalls(fsys, enrollment, kernelpolicy.ResolveOptions{ExtraPrefixes: validated.AgentPrefixes}),
		Homes:    homes, FS: fsys, Controls: intent.Controls,
		Enforce: intent.Mode == config.TetragonModeEnforce && !observe,
		Files:   shieldFiles(),
	}, nil
}

// shirudoPlanStale compares the installed rule table, which the loaded
// shield's build wrote, to this host: its agent files, the native installs
// the resolver finds now, and its homes.
func (e *Env) shirudoPlanStale() []string {
	table, err := shirudo.ReadRuleTable(e.P(shirudo.RulesPath), shieldRulesTrusted)
	if err != nil {
		return []string{"read the installed rule table: " + err.Error()}
	}
	in, err := e.shieldPlanInput(false)
	if err != nil {
		return append(shirudo.PlanStale(table, shieldFiles(), nil), "resolve this host's agents: "+err.Error())
	}
	return shirudo.PlanStale(table, in.Files, in.Installs)
}

// writeShieldPolicy builds the policy and writes both files into out.
func (e *Env) writeShieldPolicy(rep *TetragonReport, out string, observe bool) int {
	if out == "" || !filepath.IsAbs(out) {
		rep.addError(codeInvalidArguments, "--out must name an absolute folder owned by root that only root can write")
		return enterprisestatus.UnixExitInvalidArgs
	}
	in, err := e.shieldPlanInput(observe)
	if err != nil {
		rep.addError(codeChange, "read this host's kernel controls and agents: "+err.Error())
		return enterprisestatus.UnixExitFailure
	}
	if len(in.Controls) == 0 {
		rep.addError(codeInvalidArguments, "enterprise.kernel.controls turns on no kernel control, so the shield would protect nothing;"+
			" list kernel.agent_hook_config_write or kernel.credential_file_read there first")
		return enterprisestatus.UnixExitInvalidArgs
	}
	policy, err := shirudo.BuildPlan(in)
	if err != nil {
		rep.addError(codeChange, "build the shield policy: "+err.Error())
		return enterprisestatus.UnixExitFailure
	}
	if err := shieldWrite(out, policy); err != nil {
		rep.addError(codeChange, "write the shield policy: "+err.Error())
		return enterprisestatus.UnixExitFailure
	}
	mode := "enforce"
	if !in.Enforce {
		mode = "observe (records would-deny only)"
	}
	rep.Changes = append(rep.Changes, fmt.Sprintf("wrote %s and %s in %s: %d agent patterns, %d targets, %s;"+
		" copy dc_policy.bin into shields/defenseclaw-agent-shield, build and sign the package with your Shirudo key,"+
		" and install %s as %s", shirudo.PolicyFilename, shirudo.RulesFilename, out, len(policy.Agents), len(policy.Targets), mode,
		shirudo.RulesFilename, shirudo.RulesPath))
	return 0
}
