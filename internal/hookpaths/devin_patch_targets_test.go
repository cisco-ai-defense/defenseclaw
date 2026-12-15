// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// rel-1-0-10:GAP-2390: Devin names its native patch tool "patch" and sends the
// reviewed apply_patch envelope (input / patch). ConnectorActionTool maps it to
// apply_patch so both the hook client and the gateway read its Add, Update and
// Delete File targets as a patch rather than as shell command text.
func TestGAP2390DevinPatchClientListsTargets(t *testing.T) {
	if got := ConnectorActionTool("devin", "patch"); got != "apply_patch" {
		t.Fatalf("ConnectorActionTool(devin, patch) = %q, want apply_patch", got)
	}
	if got := ConnectorActionTool("devin", "exec"); got != "exec" {
		t.Fatalf("ConnectorActionTool(devin, exec) = %q, want exec", got)
	}

	home := t.TempDir()
	project := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, keys, filepath.Join(project, "keylink"))
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	resolve := func(tool string, input map[string]any) map[string]string {
		t.Helper()
		body, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       tool,
			"tool_input":      input,
			"cwd":             project,
		})
		if err != nil {
			t.Fatal(err)
		}
		targets, ok := Decode(ResolveConnector("devin", "", "PreToolUse", body))
		if !ok {
			t.Fatal("client evidence did not decode")
		}
		return targets
	}

	patch := "*** Begin Patch\n*** Add File: README.md\n+hello\n*** Update File: notes.txt\n*** Move to: moved.txt\n" +
		"@@\n x\n+y\n*** Delete File: old.txt\n*** Update File: keylink\n@@\n x\n+y\n*** End Patch\n"
	for _, key := range []string{"input", "patch"} {
		got := resolve("patch", map[string]any{key: patch})
		if got[PatchCompleteKey] != "1" || got[TruncatedKey] != "" {
			t.Fatalf("%s: patch map = %v, want a complete patch", key, got)
		}
		for _, name := range []string{"README.md", "notes.txt", "moved.txt", "old.txt"} {
			path := filepath.Join(project, name)
			if got[path] != path {
				t.Errorf("%s: target %s = %q, want itself", key, path, got[path])
			}
		}
		link := filepath.Join(project, "keylink")
		if got[link] != keys {
			t.Errorf("%s: linked target = %q, want %s", key, got[link], keys)
		}
		if want := resolve("apply_patch", map[string]any{key: patch}); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: patch map = %v, apply_patch map = %v, want identical evidence", key, got, want)
		}
	}

	// A malformed non-patch input must not attest a complete patch.
	malformed := resolve("patch", map[string]any{"input": "not a patch"})
	if malformed[PatchCompleteKey] == "1" {
		t.Fatalf("malformed patch attested PatchCompleteKey=1: %v", malformed)
	}
}
