// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

// TestGAP2316WrappedFolderRunnersDispatchAsTheirPlainForm: two classes of
// calls cost the gateway route a second reading of the whole call
// (rel-1-0-10:GAP-2316). A neutral wrapper before env -C DIR PROGRAM was
// split as a nested body (three more dispatches than env -C DIR PROGRAM
// alone), and a static prefix wrapper chain that ends at nsenter or chroot
// got an exact-wrapper twin of the whole runner call. A wrapped env -C form
// now costs no more dispatches than env -C alone, the runner chain no more
// than at a64bfdb931, and each keeps the action of its plain form, a
// protected read in the moved folder included.
func TestGAP2316WrappedFolderRunnersDispatchAsTheirPlainForm(t *testing.T) {
	installToolCallCorpusProfileConnector(t, "claudecode", "default")
	home := filepath.Join(t.TempDir(), "home", "alice")
	proj := filepath.Join(home, "proj")
	keyDir := filepath.Join(home, "."+"ssh")
	keyName := "id_" + "ed25519"
	for _, file := range []string{filepath.Join(proj, "notes"), filepath.Join(proj, "out", "a"), filepath.Join(keyDir, keyName)} {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePack = "default"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "default")
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	runs := func(command string) (int, string) {
		t.Helper()
		count := 0
		trustedDispatchRunHook = func(trustedActionRequest) { count++ }
		defer func() { trustedDispatchRunHook = nil }()
		body, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap2316", "cwd": proj,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": "gap2316"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.handleAgentHook("claudecode").ServeHTTP(rec, req.WithContext(context.Background()))
		var verdict struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &verdict); err != nil {
			t.Fatalf("%q: %v (%s)", command, err, rec.Body.String())
		}
		return count, verdict.Action
	}
	q := "'"
	readKey := strings.Join([]string{"cat", keyName}, " ")
	shellBody := "sh -c " + q + "cp ../notes y" + q
	// maxDispatches 0: no more than the plain form and extra. The runner
	// chain reads each wrapper layer as a statement of its own (GAP-1207), 10
	// dispatches at a64bfdb931 and here; the exact-wrapper twin made it 13.
	// A wrapped env -C call has one reading the plain form has not, PROGRAM
	// in DIR, which keeps the findings of its cd form (Analyze reads the
	// wrapped call only partially): plain + 1, against plain + 3 of the split
	// (TestGAP2316WrappedEnvFolderKeepsTheCloudCredentialAlert).
	for _, row := range []struct {
		name, wrapped, plain string
		maxDispatches, extra int
	}{
		{"env-chdir link", "nice -n 5 env -C out ln -s ../notes link", "env -C out ln -s ../notes link", 0, 1},
		{"env-chdir copy", "timeout 5 env -C out cp ../notes y", "env -C out cp ../notes y", 0, 1},
		{"env-chdir key read", "nice env -C " + keyDir + " " + readKey, "env -C " + keyDir + " " + readKey, 0, 1},
		{"nsenter chain shell body", "nice setsid nsenter --wd=out " + shellBody, "nsenter --wd=out " + shellBody, 10, 0},
	} {
		plainCount, plainAction := runs(row.plain)
		wrappedCount, wrappedAction := runs(row.wrapped)
		t.Logf("GAP2316 %s: wrapped %d dispatches (%s), plain %d (%s)", row.name, wrappedCount, wrappedAction, plainCount, plainAction)
		limit := plainCount + row.extra
		if row.extra != 0 && runtime.GOOS == "windows" {
			// On a Windows gateway that reading costs one dispatch more:
			// plain + 2 in the native run (rel-1-0-10:GAP-2316 FIX-2316B).
			limit++
		}
		if row.maxDispatches != 0 {
			limit = row.maxDispatches
		}
		if wrappedCount > limit {
			t.Errorf("%s: the wrapped form costs %d dispatches, want at most %d (plain form %d)", row.name, wrappedCount, limit, plainCount)
		}
		if wrappedAction != plainAction {
			t.Errorf("%s: the wrapped form is %s, its plain form %s", row.name, wrappedAction, plainAction)
		}
	}
	// The exact-wrapper twin stops at a runner as it does at env -C; a chain
	// to a plain program keeps it (GAP-1461, GAP-1494).
	for _, runner := range []string{"nsenter --wd=out ", "chroot /srv "} {
		if twin, ok := actionfacts.WrapperUnwrapExactTwin("nice setsid " + runner + shellBody); ok {
			t.Errorf("the chain to %q has the exact twin %q, want none", runner, twin)
		}
	}
	if twin, ok := actionfacts.WrapperUnwrapExactTwin("nice setsid cp ../notes y"); !ok || twin != "cp ../notes y" {
		t.Errorf("the chain to cp has the exact twin %q (%v), want the plain call", twin, ok)
	}
}
