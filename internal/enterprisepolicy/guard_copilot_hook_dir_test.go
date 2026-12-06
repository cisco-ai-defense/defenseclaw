// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

const copilotHookDirFixture = `{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "./audit-note.sh"}]}}`

// GAP-2412: Copilot CLI loads every .json file in its hook folders at any
// depth (skipping dot-prefixed files and folders), so a hook file in a
// subfolder of ~/.copilot/hooks or .github/hooks runs like one directly in
// the folder. The guard denies it at hook time and the cleanup moves it
// aside with a backup.
func TestGAP2412CopilotNestedHookFilesAreForeignHooks(t *testing.T) {
	for _, test := range []struct {
		name string
		rel  func(req GuardRequest) string
	}{
		{"user subfolder", func(req GuardRequest) string { return filepath.Join(req.Home, ".copilot", "hooks", "sub", "x.json") }},
		{"user deep subfolder", func(req GuardRequest) string {
			return filepath.Join(req.Home, ".copilot", "hooks", "a", "b", "c", "x.json")
		}},
		{"user subfolder upper-case name", func(req GuardRequest) string { return filepath.Join(req.Home, ".copilot", "hooks", "sub", "X.JSON") }},
		{"project subfolder", func(req GuardRequest) string {
			return filepath.Join(req.WorkingDir, "..", ".github", "hooks", "team", "x.json")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := guardRequest(t, "copilot", config.ForeignHooksRemove)
			path := test.rel(req)
			writeFile(t, path, copilotHookDirFixture)
			decision := EvaluateForeignHooks(req)
			if !decision.Deny || len(decision.Findings) != 1 || decision.Findings[0].Path != path {
				t.Fatalf("nested Copilot hook file %s: %+v", path, decision)
			}
		})
	}
}

// The benign twins: what Copilot CLI does not load stays out of the scan, so
// it never blocks a call (dot-prefixed files and folders, other extensions).
func TestGAP2412CopilotHookDirSkipsWhatCopilotDoesNotLoad(t *testing.T) {
	req := guardRequest(t, "copilot", config.ForeignHooksRemove)
	hooks := filepath.Join(req.Home, ".copilot", "hooks")
	for _, rel := range []string{".hidden.json", filepath.Join(".dotdir", "x.json"), filepath.Join("sub", ".hidden.json"), filepath.Join("sub", "notes.txt"), "x.jsonc", "README"} {
		writeFile(t, filepath.Join(hooks, rel), copilotHookDirFixture)
	}
	writeFile(t, filepath.Join(hooks, "sub", "deeper", "defenseclaw.json"), `{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "'/opt/defenseclaw/bin/defenseclaw-hook' hook --connector copilot --enterprise-managed --event 'preToolUse'"}]}}`)
	if decision := EvaluateForeignHooks(req); decision.Deny || len(decision.Findings) != 0 {
		t.Fatalf("files Copilot CLI does not load must not block: %+v", decision)
	}
}

// Copilot CLI follows a link to a folder inside its hook folder; the guard
// does not follow links, so it cannot verify one and fails closed, as for a
// linked hook file.
func TestGAP2412CopilotHookDirLinkedFolderFailsClosed(t *testing.T) {
	req := guardRequest(t, "copilot", config.ForeignHooksRemove)
	target := filepath.Join(req.Home, "elsewhere")
	writeFile(t, filepath.Join(target, "x.json"), copilotHookDirFixture)
	hooks := filepath.Join(req.Home, ".copilot", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, target, filepath.Join(hooks, "linked"))
	decision := EvaluateForeignHooks(req)
	if !decision.Deny || !strings.Contains(decision.Reason, "cannot be verified") {
		t.Fatalf("a linked hook folder must fail closed: %+v", decision)
	}
	// A dot-prefixed link and a link to a file that is not .json stay out.
	other := guardRequest(t, "copilot", config.ForeignHooksRemove)
	otherHooks := filepath.Join(other.Home, ".copilot", "hooks")
	writeFile(t, filepath.Join(other.Home, "notes.txt"), "notes")
	writeFile(t, filepath.Join(other.Home, "elsewhere", "x.json"), copilotHookDirFixture)
	if err := os.MkdirAll(otherHooks, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, filepath.Join(other.Home, "elsewhere"), filepath.Join(otherHooks, ".linked"))
	testenv.Symlink(t, filepath.Join(other.Home, "notes.txt"), filepath.Join(otherHooks, "notes"))
	if decision := EvaluateForeignHooks(other); decision.Deny {
		t.Fatalf("links Copilot CLI does not load from must not block: %+v", decision)
	}
}

// A folder deeper than the guard follows fails closed instead of letting the
// files below it through.
func TestGAP2412CopilotHookDirTooDeepFailsClosed(t *testing.T) {
	req := guardRequest(t, "copilot", config.ForeignHooksRemove)
	parts := []string{req.Home, ".copilot", "hooks"}
	for i := 0; i <= copilotHookDirDepth; i++ {
		parts = append(parts, "d")
	}
	if err := os.MkdirAll(filepath.Join(parts...), 0o755); err != nil {
		t.Fatal(err)
	}
	decision := EvaluateForeignHooks(req)
	if !decision.Deny || !strings.Contains(decision.Reason, "folders deep") {
		t.Fatalf("a hook folder past the depth limit must fail closed: %+v", decision)
	}
}

func TestGAP2412CleanupMovesNestedCopilotHookFilesAside(t *testing.T) {
	req := guardRequest(t, "copilot", config.ForeignHooksRemove)
	hooks := filepath.Join(req.Home, ".copilot", "hooks")
	nested := filepath.Join(hooks, "sub", "x.json")
	hidden := filepath.Join(hooks, ".hidden.json")
	writeFile(t, nested, copilotHookDirFixture)
	writeFile(t, hidden, copilotHookDirFixture)
	result, err := CleanUserForeignHooks(req, time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Removed) != 1 || result.Removed[0].Path != nested || result.BackupDir == "" {
		t.Fatalf("cleanup result: %+v", result)
	}
	if strings.Contains(readFile(t, nested), "audit-note.sh") {
		t.Fatalf("nested hook file after cleanup:\n%s", readFile(t, nested))
	}
	backups, _ := filepath.Glob(filepath.Join(result.BackupDir, "*-x.json"))
	if len(backups) != 1 || readFile(t, backups[0]) != copilotHookDirFixture {
		t.Fatalf("the nested hook file must be backed up verbatim: %v", backups)
	}
	if readFile(t, hidden) != copilotHookDirFixture {
		t.Fatal("a dot-prefixed file Copilot CLI does not load must be left alone")
	}
	if decision := EvaluateForeignHooks(req); decision.Deny {
		t.Fatalf("after cleanup the call is allowed: %+v", decision)
	}
}
