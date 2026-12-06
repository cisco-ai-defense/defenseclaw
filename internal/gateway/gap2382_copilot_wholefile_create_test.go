// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// rel-1-0-10:GAP-2382. The permissionRequest of Copilot CLI 1.0.109 and later
// for its own file-create tool carries a "copilot:whole-file-v1" line between
// the +++ header and the hunk. A create of a project file is read and allowed
// in action mode (never HOOK-TOOL-CALL-UNPARSED), and the same shape that
// creates the SSH authorized keys file is still refused.
func TestCopilotWholeFileCreatePermissionRequest(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		path  string
		allow bool
	}{
		{"project file", "", true},
		{"authorized keys", filepath.Join(home, ".ssh", "authorized_keys"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := t.TempDir()
			target := tc.path
			if target == "" {
				target = filepath.Join(project, "plain.txt")
			}
			store, logger := testStoreAndLogger(t)
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			cfg.Guardrail.Connector = "copilot"
			api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}
			g := "/" + strings.TrimPrefix(filepath.ToSlash(target), "/")
			diff := "\ndiff --git a" + g + " b" + g + "\ncreate file mode 100644\nindex 0000000..0000000\n--- a/dev/null\n+++ b" + g +
				"\ncopilot:whole-file-v1\n@@ -1,0 +1,1 @@\n+ordinary text\n\n"
			body := `{"hookName":"permissionRequest","sessionId":"gap2382","cwd":` + jsonQuote(project) + `,"permissionSuggestions":[],"toolName":"edit","toolInput":{"file_path":` +
				jsonQuote(target) + `,"diff":` + jsonQuote(diff) + `}}`
			a, answer := postCopilotHook(t, api, "permissionRequest", body)
			if tc.allow && (a.Action != "allow" || strings.Contains(answer, hookToolCallUnparsedRuleID)) {
				t.Fatalf("whole-file create of a project file: %s", answer)
			}
			if !tc.allow && a.Action != "block" {
				t.Fatalf("whole-file create of the authorized keys file: %s", answer)
			}
		})
	}
}
