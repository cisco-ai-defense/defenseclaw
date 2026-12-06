// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// The pre-check runs Setup's own hook merge on config.toml. Every error that
// merge returns for the file as read is an error Setup would hit, so the check
// refuses it before anything changes (not only the two shared-group layouts).

func codexMergeCheckSetup(t *testing.T, body string) (*CodexConnector, SetupOpts, string) {
	t.Helper()
	root := testenv.PrivateTempDir(t)
	path := filepath.Join(root, "agent", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := CodexConfigPathOverride
	CodexConfigPathOverride = path
	t.Cleanup(func() { CodexConfigPathOverride = previous })
	return NewCodexConnector(), gap1923SetupOpts(root), path
}

func TestCodexCheckAgentSettingsRefusesAnyMergeErrorBeforeAnyChange(t *testing.T) {
	cases := map[string]struct {
		body string
		want string
	}{
		"hooks.state of the wrong type":    {"[hooks]\nstate = \"x\"\n", "hooks.state"},
		"hook event of the wrong type":     {"[hooks]\nPostToolUse = \"x\"\n", "PostToolUse"},
		"hook event table instead of list": {"[hooks.PreToolUse]\nmatcher = \"x\"\n", "PreToolUse"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			codex, opts, path := codexMergeCheckSetup(t, tc.body)
			check := CheckAgentSettings(codex, opts)
			if !errors.Is(check, ErrAgentConfigRefusal) || !errors.Is(check, ErrSetupRefusedUnchanged) {
				t.Fatalf("CheckAgentSettings = %v, want an agent-settings refusal before any change", check)
			}
			if !strings.Contains(check.Error(), tc.want) || !strings.Contains(check.Error(), path) {
				t.Errorf("refusal does not name the setting and the file: %v", check)
			}
			if !strings.Contains(check.Error(), "defenseclaw-gateway restart") {
				t.Errorf("refusal does not say how to continue: %v", check)
			}
			err := codex.Setup(context.Background(), opts)
			if err == nil {
				t.Fatal("Setup accepted a config.toml its own check refuses")
			}
			if !errors.Is(err, ErrAgentConfigRefusal) {
				t.Errorf("Setup error = %v, want the same refusal class (a gateway start keeps the other connectors)", err)
			}
			if got := readHookFileForTest(t, path); got != tc.body {
				t.Errorf("a refused Setup changed config.toml:\n%s", got)
			}
		})
	}
}

// Benign twins: the files a user really keeps still pass the check and Setup.
func TestCodexCheckAgentSettingsPassesUsableHookFiles(t *testing.T) {
	cases := map[string]string{
		"no hooks table":     "model = \"gpt-5\"\n",
		"empty hooks table":  "[hooks]\n",
		"user hook event":    "[[hooks.PreToolUse]]\nmatcher = \"Bash\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"/opt/user/review-hook\"\n",
		"user hook, own evt": "[[hooks.Notification]]\n\n[[hooks.Notification.hooks]]\ntype = \"command\"\ncommand = \"/opt/user/notify\"\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			codex, opts, _ := codexMergeCheckSetup(t, body)
			if err := CheckAgentSettings(codex, opts); err != nil {
				t.Fatalf("CheckAgentSettings = %v, want nil", err)
			}
			if err := codex.Setup(context.Background(), opts); err != nil {
				t.Fatalf("Setup = %v, want nil", err)
			}
			if err := CheckAgentSettings(codex, opts); err != nil {
				t.Fatalf("CheckAgentSettings after Setup = %v, want nil (an upgrade re-run must pass)", err)
			}
		})
	}
}
