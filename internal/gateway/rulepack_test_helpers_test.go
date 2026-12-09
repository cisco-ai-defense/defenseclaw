// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

type cachedCompiledRulePackEntry struct {
	once     sync.Once
	compiled *compiledRulePackCategories
	err      error
}

var shippedCompiledRulePackCache sync.Map // clean abs dir -> *cachedCompiledRulePackEntry

// isShippedGuardrailPackDirForTest reports whether dir is one of the
// immutable checked-in rule packs (default, strict, permissive) under the
// repository policies tree.
func isShippedGuardrailPackDirForTest(t testing.TB, dir string) (string, bool) {
	t.Helper()
	if strings.TrimSpace(dir) == "" {
		return "", false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	absDir = filepath.Clean(absDir)
	root, err := filepath.Abs(filepath.Join("..", "..", "policies", "guardrail"))
	if err != nil {
		return "", false
	}
	for _, tier := range []string{"default", "strict", "permissive"} {
		if absDir == filepath.Clean(filepath.Join(root, tier)) {
			return absDir, true
		}
	}
	return "", false
}

// mustCompileRulePackForTest compiles dir into an immutable rule-pack
// generation, reusing a sync.Once-cached generation for the checked-in
// default/strict/permissive packs so repeated tests avoid recompiling CEL
// and regex engines from disk.
func mustCompileRulePackForTest(t testing.TB, dir string) *compiledRulePackCategories {
	t.Helper()
	if key, ok := isShippedGuardrailPackDirForTest(t, dir); ok {
		val, _ := shippedCompiledRulePackCache.LoadOrStore(key, &cachedCompiledRulePackEntry{})
		entry := val.(*cachedCompiledRulePackEntry)
		entry.once.Do(func() {
			rp, err := guardrail.LoadRulePack(key)
			if err != nil {
				entry.err = err
				return
			}
			entry.compiled, entry.err = compileRulePackCategories(rp)
		})
		if entry.err != nil {
			t.Fatalf("compileRulePackCategories(%q): %v", dir, entry.err)
		}
		return entry.compiled
	}
	pack := mustLoadRulePack(t, dir)
	compiled, err := compileRulePackCategories(pack)
	if err != nil {
		t.Fatalf("compileRulePackCategories(%q): %v", dir, err)
	}
	return compiled
}

func mustLoadRulePack(t testing.TB, dir string) *guardrail.RulePack {
	t.Helper()
	rp, err := guardrail.LoadRulePack(dir)
	if err != nil {
		t.Fatalf("LoadRulePack(%q): %v", dir, err)
	}
	return rp
}

func invalidRulePackDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	writeRulePackFixtureFile(t, dir, "suppressions.yaml", "version: [\n")
	return dir
}

func writeRulePackFixtureFile(t testing.TB, root, relative, contents string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create rule-pack fixture directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write rule-pack fixture %q: %v", relative, err)
	}
}

// installDefaultRulePackForDataDir writes the embedded default rule pack to
// <dataDir>/policies/guardrail/default and returns that folder. It reads the
// pack from the policies package's embedded files, not from the source tree:
// a test executable built on another machine (the native Windows harness
// builds on Linux) has no source tree at the path the build recorded.
func installDefaultRulePackForDataDir(t testing.TB, dataDir string) string {
	t.Helper()
	files, err := policyassets.Files()
	if err != nil {
		t.Fatalf("list the embedded default rule pack: %v", err)
	}
	destination := filepath.Join(dataDir, "policies", "guardrail", "default")
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatalf("create test rule-pack parent: %v", err)
	}
	copied := 0
	for _, file := range files {
		relative, ok := strings.CutPrefix(file.Path, "guardrail/default/")
		if !ok {
			continue
		}
		writeRulePackFixtureFile(t, destination, relative, string(file.Data))
		copied++
	}
	if copied == 0 {
		t.Fatal("the embedded default rule pack lists no files")
	}
	return destination
}

func routerWithDefaultRulePack(t testing.TB) *EventRouter {
	t.Helper()
	router := NewEventRouter(nil, nil, nil, false)
	router.generationSource = staticRulePackGeneration(mustLoadRulePack(t, ""))
	return router
}

// staticRulePackGeneration gives a test router a fixed, unpublished
// generation whose active rule pack is pack.
func staticRulePackGeneration(pack *guardrail.RulePack) func() *Generation {
	g := &Generation{active: pack}
	return func() *Generation { return g }
}
