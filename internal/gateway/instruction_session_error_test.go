// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// projectStartupFiles counts the startup files a snapshot recorded in
// project itself. The snapshot also walks project's parents: a temp root
// under a real account home sees that account's own instruction files
// (~/.claude/CLAUDE.md), which are not what these tests are about.
func projectStartupFiles(files map[string]string, project string) int {
	resolved, err := filepath.EvalSymlinks(project)
	if err != nil {
		resolved = project
	}
	n := 0
	for path := range files {
		if dir := filepath.Dir(path); strings.EqualFold(dir, project) || strings.EqualFold(dir, resolved) {
			n++
		}
	}
	return n
}

func TestInstructionStartupSurvivesNonterminalSessionError(t *testing.T) {
	testenv.IsolateAccount(t)
	// The startup snapshot also lists the user's own instruction files
	// (~/.claude/CLAUDE.md, ~/.codex/AGENTS.md); a box that has them must not
	// change what this test sees: the same-host home is os.UserHomeDir.
	home := instructionIdentityTestRoot(t)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	project := t.TempDir()
	dataDir := t.TempDir()
	newGateway := func() *APIServer {
		api := instructionProtectionTestAPI(t, "opencode", "action", "HIGH")
		api.scannerCfg.DataDir = dataDir
		return api
	}
	api := newGateway()
	auth := withAuthenticatedHookConnector(t.Context(), "opencode")
	api.applyInstructionStartup(auth, "opencode", "first", "session.created", "", project)
	if err := os.WriteFile(filepath.Join(project, "AGENTS.md"), []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	api.applyInstructionStartup(auth, "opencode", "first", "session.error", "", project)
	if got := api.applyInstructionStartup(auth, "opencode", "first", "tool.execute.before", "", project); !got.startupKnown || projectStartupFiles(got.startupFiles, project) != 0 {
		t.Fatalf("session.error discarded startup absence: %+v", got)
	}
	api = newGateway()
	if got := api.applyInstructionStartup(auth, "opencode", "first", "tool.execute.before", "", project); !got.startupKnown || projectStartupFiles(got.startupFiles, project) != 0 {
		t.Fatalf("restart lost startup absence after session.error: %+v", got)
	}
	// An ended session's record is gone: a later call takes a first
	// sighting, in which the AGENTS.md that exists now is protected.
	agents := filepath.Join(project, "AGENTS.md")
	for _, event := range []string{"SessionEnd", "on_session_end", "on_session_finalize", "session.deleted"} {
		if err := os.Remove(agents); err != nil {
			t.Fatal(err)
		}
		api.applyInstructionStartup(auth, "opencode", event, "session.created", "", project)
		if err := os.WriteFile(agents, []byte("new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		api.applyInstructionStartup(auth, "opencode", event, event, "", project)
		got := api.applyInstructionStartup(auth, "opencode", event, "tool.execute.before", "", project)
		if normalized, ok := activeAgentInstructionPath(agents, instructionHostFlavor()); !ok ||
			got.startupKnown && got.startupFiles[normalized] == "" {
			t.Fatalf("%s retained ended session snapshot: %+v", event, got)
		}
	}
}
