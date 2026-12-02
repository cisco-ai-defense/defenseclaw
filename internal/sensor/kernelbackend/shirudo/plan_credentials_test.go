//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

const (
	awsConfigID = kernel.FamilyCredentialFileRead + ".aws_config"
	awsCredID   = kernel.FamilyCredentialFileRead + ".aws_credentials"
	kubeID      = kernel.FamilyCredentialFileRead + ".kube"
	gcloudID    = kernel.FamilyCredentialFileRead + ".gcloud"
)

func catalogPlanInput(t *testing.T) PlanInput {
	t.Helper()
	set, err := kernel.Load()
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "dev")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	home, err = filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	return PlanInput{
		Catalog:  set,
		Homes:    map[int]string{1001: home},
		Installs: []kernelpolicy.Install{{UID: 1001, Connector: "codex", Native: []string{"/usr/bin/codex"}}},
		FS:       planTestFS{kernelpolicy.OSFS()},
		Enforce:  true,
	}
}

func TestBuildPlanCredentialSelection(t *testing.T) {
	in := catalogPlanInput(t)
	p, err := BuildPlan(in)
	if err != nil || len(p.Agents)+len(p.Targets)+len(p.rules) != 0 {
		t.Fatalf("omitted controls: got %+v, %v", p, err)
	}

	in.Controls = []string{" " + strings.ToUpper(kubeID), awsCredID, awsCredID}
	p, err = BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []RuleEntry{{Index: 2, Control: awsCredID}, {Index: 6, Control: kubeID}}
	if !reflect.DeepEqual(p.rules, want) {
		t.Fatalf("rules: got %+v, want %+v", p.rules, want)
	}
	for _, tc := range []struct {
		name string
		rule uint16
		ops  Op
	}{
		{".aws/credentials", 2, OpOpenRead | OpOpenWrite | OpRename | OpLink | OpSymlink},
		{".kube/config", 6, OpOpenRead | OpOpenWrite | OpRename | OpLink | OpSymlink},
		{".aws", 2, OpRename | OpSymlink},
		{".kube", 6, OpRename | OpSymlink},
	} {
		file := filepath.Join(in.Homes[1001], tc.name)
		if !slices.ContainsFunc(p.Targets, func(target Target) bool {
			return target.File.Match(file) && target.Rule == tc.rule && target.Ops == tc.ops &&
				target.Enforce && target.Connectors == 1
		}) {
			t.Errorf("missing target for %s, rule %d, ops %#x", tc.name, tc.rule, tc.ops)
		}
	}
	for _, name := range []string{".aws/config", ".netrc", ".npmrc", ".git-credentials", ".codex/hooks.json"} {
		if slices.ContainsFunc(p.Targets, func(target Target) bool {
			return target.Ops&(OpOpenRead|OpOpenWrite) != 0 && target.File.Match(filepath.Join(in.Homes[1001], name))
		}) {
			t.Errorf("unselected file %s has an open target", name)
		}
	}

	// Selecting another control preserves the indexes of existing controls.
	in.Controls = append(in.Controls, awsConfigID, kernel.ControlAgentHookConfigWrite)
	mixed, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(mixed.rules) != 4 || mixed.rules[0].Index != HookConfigWriteRule || !slices.Equal(mixed.rules[2:], want) {
		t.Fatalf("mixed rules: %+v", mixed.rules)
	}
	in.Controls = []string{"unknown.kernel.control"}
	if p, err := BuildPlan(in); err == nil || len(p.Agents)+len(p.Targets)+len(p.rules) != 0 {
		t.Fatalf("unknown control: got %+v, %v", p, err)
	}
}

func TestBuildPlanCredentialTetragonParity(t *testing.T) {
	in := catalogPlanInput(t)
	home := in.Homes[1001]
	if err := os.MkdirAll(filepath.Join(home, ".kube", "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kube", "profiles", "config"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("profiles/config", filepath.Join(home, ".kube", "config")); err != nil {
		t.Fatal(err)
	}
	for _, control := range in.Catalog.OptIn {
		in.Controls = append(in.Controls, control.ID)
	}
	tetra, err := kernelpolicy.Compile(kernelpolicy.Input{
		Enrollment: kernelpolicy.Enrollment{Rows: []kernelpolicy.Enrolled{{UID: 1001, Home: home, Connector: "codex"}}},
		Installs:   in.Installs, FS: in.FS, OptIn: in.Controls,
		Descendants: &kernelpolicy.Scope{Mode: kernelpolicy.PolicyEnforce, UIDs: []int{1001}},
	})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(tetra.Policies, func(p kernelpolicy.Policy) bool { return p.Family == kernelpolicy.FamilyDescendants })
	if i < 0 {
		t.Fatalf("no Tetragon descendants policy: %v", tetra.Notes)
	}
	shield, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(shield.rules) != 7 {
		t.Fatalf("got %d rules, want the hook rule and six credential rules", len(shield.rules))
	}
	paths := tetra.Policies[i].Paths
	controlByIndex := make(map[uint16]string, len(shield.rules))
	for _, rule := range shield.rules {
		controlByIndex[rule.Index] = rule.Control
	}
	for file, control := range paths.Exact {
		if !slices.ContainsFunc(shield.Targets, func(target Target) bool {
			return target.File.Match(file) && controlByIndex[target.Rule] == control
		}) {
			t.Errorf("Tetragon path %s for %s has no corresponding rule target", file, control)
		}
	}
	for _, target := range shield.Targets {
		control := controlByIndex[target.Rule]
		if !strings.HasPrefix(control, kernel.FamilyCredentialFileRead+".") {
			continue
		}
		// A shared folder can be attributed to the first rule by Tetragon.
		found := false
		for file, tetraControl := range paths.Exact {
			if target.File.Match(file) && (target.Ops&OpOpenRead == 0 || tetraControl == control) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Shirudo %s target %s has no Tetragon path", control, target.File)
		}
	}
}

// The gcloud application default credentials file (36 bytes) is an exact
// long name: it is planned and matches exactly, never as a wildcard.
func TestBuildPlanGcloudExactLongName(t *testing.T) {
	in := catalogPlanInput(t)
	in.Controls = []string{gcloudID}
	p, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	home := in.Homes[1001]
	want := filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
	matched := false
	for _, target := range p.Targets {
		if target.File.Match(want) {
			matched = true
		}
		for _, near := range []string{want + ".bak", filepath.Join(home, ".config", "gcloud", "application_default_credentials.jsonx"),
			filepath.Join(home, ".config", "gcloud", "application_default_credentials_json")} {
			if target.File.Match(near) {
				t.Errorf("target %s also matches %s", target.File, near)
			}
		}
		for _, part := range target.File.Part {
			if part.Used && part.Wildcard {
				t.Errorf("target %s has a wildcard part", target.File)
			}
		}
	}
	if !matched {
		t.Fatalf("no target matches %s: %+v", want, p.Targets)
	}
}

func TestBuildPlanCredentialLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		file string
		want string
	}{
		{"depth", strings.Repeat("a/", Depth) + "synthetic", "components"},
		{"component length", ".test/" + strings.Repeat("a", 2*GlobMax+1), "bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := catalogPlanInput(t)
			in.Catalog.OptIn = slices.Clone(in.Catalog.OptIn)
			i := slices.IndexFunc(in.Catalog.OptIn, func(c kernel.Control) bool { return c.ID == gcloudID })
			in.Catalog.OptIn[i].Files = []string{tc.file}
			in.Controls = []string{gcloudID, kernel.ControlAgentHookConfigWrite}
			p, err := BuildPlan(in)
			if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), tc.want) ||
				!strings.Contains(err.Error(), gcloudID) || len(p.Agents)+len(p.Targets)+len(p.rules) != 0 {
				t.Fatalf("got %+v, %v, want a named limit error and no policy", p, err)
			}
		})
	}
}

func TestBuildPlanCredentialCombinedTargetLimit(t *testing.T) {
	in := catalogPlanInput(t)
	in.Catalog.OptIn = slices.Clone(in.Catalog.OptIn)
	for i, control := range in.Catalog.OptIn {
		if control.ID != awsCredID && control.ID != kubeID {
			continue
		}
		var files []string
		for j := range TargetMax / 2 {
			files = append(files, fmt.Sprintf(".fixture-%d/name-%02d", i, j))
		}
		in.Catalog.OptIn[i].Files = files
		in.Controls = []string{control.ID}
		if p, err := BuildPlan(in); err != nil || len(p.Targets) != TargetMax/2+1 {
			t.Fatalf("control %s alone has %d targets, %v", control.ID, len(p.Targets), err)
		}
	}
	in.Controls = []string{awsCredID, kubeID}
	p, err := BuildPlan(in)
	if !errors.Is(err, ErrLimit) || !strings.Contains(err.Error(), "target patterns") ||
		len(p.Agents)+len(p.Targets)+len(p.rules) != 0 {
		t.Fatalf("combined controls returned %+v, %v, want a target limit error and no policy", p, err)
	}
}

func TestPlanRuleTableGolden(t *testing.T) {
	in := catalogPlanInput(t)
	in.Controls = []string{kubeID, kernel.ControlAgentHookConfigWrite, awsCredID}
	p, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	policy, rules, err := planArtifacts(p)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile("testdata/plan-rules.json")
	if err != nil {
		t.Fatal(err)
	}
	// The home is a temporary folder; the golden file names it $HOME.
	if !bytes.Equal(bytes.ReplaceAll(rules, []byte(in.Homes[1001]), []byte("$HOME")), golden) {
		t.Errorf("rule table: got %s, want %s", rules, golden)
	}
	slices.Reverse(in.Controls)
	reordered, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	policy2, rules2, err := planArtifacts(reordered)
	if err != nil || !bytes.Equal(policy, policy2) || !bytes.Equal(rules, rules2) {
		t.Fatalf("artifact output changed with control order: %v", err)
	}
}
