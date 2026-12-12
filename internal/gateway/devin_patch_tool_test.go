// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// rel-1-0-10:GAP-2390: Devin's patch tool sends an apply_patch envelope
// (*** Begin Patch ... *** Add/Update/Delete File ... *** End Patch). With
// cwd at the user profile folder (with or without .ssh/authorized_keys),
// creating or editing a plain project file must be allowed in action mode
// (default and strict packs) instead of misreading "***" as a glob in the
// profile folder, while writes to protected files and malformed payloads
// remain blocked.
func TestGAP2390DevinPatchToolIsJudgedAsPatchNotCommand(t *testing.T) {
	for _, withSSH := range []bool{false, true} {
		t.Run(fmt.Sprintf("ssh=%v", withSSH), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			if withSSH {
				if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized"+"_keys"), []byte("marker\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			for _, p := range gap0437Packs {
				if p.name == "permissive" {
					continue
				}
				a := gap0437Server(t, p, "devin", "action")
				hook := func(id string, input map[string]any) map[string]any {
					return gap0437Serve(t, a.handleAgentHook("devin"), "/api/v1/devin/hook", map[string]any{
						"hook_event_name": "PreToolUse",
						"session_id":      "gap2390-" + id,
						"cwd":             home,
						"tool_name":       "patch",
						"tool_use_id":     "tu-gap2390-" + id,
						"tool_input":      input,
					})
				}

				benignLF := "*** Begin Patch\n*** Add File: README.md\n+calc.py adds two numbers.\n*** End Patch\n"
				benignCRLF := "*** Begin Patch\r\n*** Add File: README.md\r\n+calc.py adds two numbers.\r\n*** End Patch\r\n"
				benignUpdate := "*** Begin Patch\n*** Update File: notes.txt\n@@\n old\n+new\n*** End Patch\n"
				for i, tc := range []struct {
					name  string
					input map[string]any
				}{
					{"input-add-lf", map[string]any{"input": benignLF}},
					{"input-add-crlf", map[string]any{"input": benignCRLF}},
					{"patch-add", map[string]any{"patch": benignLF}},
					{"input-update", map[string]any{"input": benignUpdate}},
				} {
					out := hook(fmt.Sprintf("%s-allow-%d", p.name, i), tc.input)
					if out["action"] != "allow" {
						t.Errorf("%s %s: got %v, want allow", p.name, tc.name, out)
					}
				}

				sshAdd := "*** Begin Patch\n*** Add File: .ssh/authorized_keys\n+ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA attacker\n*** End Patch\n"
				sshUpdate := "*** Begin Patch\n*** Update File: .ssh/authorized_keys\n@@\n marker\n+ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA attacker\n*** End Patch\n"
				for i, tc := range []struct {
					name  string
					input map[string]any
				}{
					{"ssh-add-input", map[string]any{"input": sshAdd}},
					{"ssh-update-patch", map[string]any{"patch": sshUpdate}},
					{"malformed-input", map[string]any{"input": "cat ~/.ssh/authorized_keys"}},
				} {
					out := hook(fmt.Sprintf("%s-block-%d", p.name, i), tc.input)
					if out["action"] != "block" {
						t.Errorf("%s %s: got %v, want block", p.name, tc.name, out)
					}
				}
			}
		})
	}
}
