//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func TestRootOwnedAgentConfigCandidatePathsMatchesRegistry(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	opts := SetupOpts{DataDir: filepath.Join(home, ".defenseclaw")}

	var want []string
	registry := NewDefaultRegistry()
	for _, name := range registry.Names() {
		conn, ok := registry.Get(name)
		if !ok {
			continue
		}
		want = append(want, HookConfigPathsForConnector(conn, opts)...)
		if provider, ok := conn.(AgentPathProvider); ok {
			want = append(want, provider.AgentPaths(opts).PatchedFiles...)
		}
	}
	want = uniqueNonEmptyStrings(want)
	sort.Strings(want)

	got := uniqueNonEmptyStrings(builtinAgentConfigCandidatePaths(opts))
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("builtinAgentConfigCandidatePaths mismatch:\n got: %v\nwant: %v", got, want)
	}
}
