// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// Only a standalone managed hook whose runtime state keeps the code_ast lane
// on reads the scripts of a call and sends them.
func TestScriptBodiesHeaderOnlyOnStandaloneHooks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// effects places a Windows path with a lower-case drive.
	volume := filepath.VolumeName(dir)
	path := filepath.Join(strings.ToLower(volume)+dir[len(volume):], "a.py")
	if err := os.WriteFile(path, []byte("x = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": dir,
		"tool_input": map[string]string{"command": "python3 a.py"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		opts Options
		want bool
	}{
		"unix standalone":    {Options{ManagedEnterprise: true, ManagedStandalone: true}, true},
		"windows standalone": {Options{ManagedEnterprise: true, ExplainUnenrolledAccount: true}, true},
		"lane off":           {Options{ManagedEnterprise: true, ManagedStandalone: true, CodeASTScriptBodiesDisabled: true}, false},
		"secure client":      {Options{ManagedEnterprise: true, SecureClient: true}, false},
		"secure client flag on a standalone hook": {Options{ManagedEnterprise: true, ManagedStandalone: true, SecureClient: true}, false},
		"managed of no named profile":             {Options{ManagedEnterprise: true}, false},
		"per user":                                {Options{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tc.opts.Connector, tc.opts.Event = "claudecode", "PreToolUse"
			header := http.Header{}
			setHookRequestFacts(header, tc.opts, payload)
			values, present := header[http.CanonicalHeaderKey(hookpaths.ScriptBodiesHeader)]
			if present != tc.want {
				t.Fatalf("header present = %v, want %v", present, tc.want)
			}
			if tc.want && hookpaths.DecodeScriptBodies(values[0])[path] != "x = 1\n" {
				t.Fatal("the header does not carry the script")
			}
		})
	}
}
