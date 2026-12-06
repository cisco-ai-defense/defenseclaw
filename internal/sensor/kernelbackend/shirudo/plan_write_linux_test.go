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
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWritePlanPublishesMatchingPair(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	in := catalogPlanInput(t)
	in.Controls = []string{kubeID}
	first, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Controls = []string{awsCredID}
	second, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for _, p := range []Policy{first, second} {
		wg.Go(func() {
			if err := writePlanIn(root, p); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	policy, err := root.ReadFile(PolicyFilename)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := root.ReadFile(RulesFilename)
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, p := range []Policy{first, second} {
		wantPolicy, wantRules, err := planArtifacts(p)
		if err != nil {
			t.Fatal(err)
		}
		matched = matched || (bytes.Equal(policy, wantPolicy) && bytes.Equal(rules, wantRules))
	}
	if !matched {
		t.Fatalf("concurrent writers left a mismatched artifact pair: %s", rules)
	}
	info, err := root.Stat(RulesFilename)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("rule table mode: got %#o, want 0644", info.Mode().Perm())
	}
	if _, err := LoadRules(filepath.Join(dir, RulesFilename), func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
}

func TestWritePlanRefusesSymlinkAndMismatch(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	in := catalogPlanInput(t)
	in.Controls = []string{kubeID}
	p, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	p.Targets[0].Rule = 0
	if err := writePlanIn(root, p); err == nil {
		t.Fatal("published a plan with a missing rule")
	}
	if _, err := root.Lstat(PolicyFilename); !os.IsNotExist(err) {
		t.Fatalf("rejected plan left a policy: %v", err)
	}
	p, err = BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("unrelated", RulesFilename); err != nil {
		t.Fatal(err)
	}
	if err := writePlanIn(root, p); err == nil {
		t.Fatal("published a rule table over a symlink")
	}
	if _, err := root.Lstat(PolicyFilename); !os.IsNotExist(err) {
		t.Fatalf("rejected output path left a policy: %v", err)
	}
}

func TestWritePlanRejectsUntrustedDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WritePlan(dir, Policy{}); err == nil {
		t.Fatal("accepted a plan directory writable by every user")
	}
	contents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents) != 0 {
		t.Fatalf("refused plan left files in the output directory: %v", contents)
	}
}
