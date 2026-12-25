// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const steeringCommandConfig = `config_version: 9
observability: {}
guardrail:
  mode: action
  rules:
    steering_enabled: true
    steering:
      - {id: STEER-ENV-FILE}
      - {id: OPS-TYPO, finding_pattern: CMD-SUDOO, instead: "Ask in the infra channel for the change."}
      - {id: OPS-SHORT, finding_pattern: CMD-SUDO, instead: "too short"}
  connectors:
    claudecode: {rules: {steering_enabled: false}}
    codex: {rules: {steering: [{id: STEER-SUDO, instead: "Ask in the infra channel for the change."}]}}
  profiles:
    contractors: {block_at: HIGH, rules: {steering: [{id: STEER-ENV-FILE, instead: "Read the example env file of the contractor project."}]}}
`

// steeringCommand runs `rulepack steering` on doc through the root command
// and returns its output, the exit code and stderr. It fails the test when the
// run changed or added a file beside the configuration.
func steeringCommand(t *testing.T, doc string, args ...string) (string, int, string) {
	t.Helper()
	home := t.TempDir()
	isolateHookEnvForTest(t, home)
	shipped := filepath.Join(cliTestRepoRoot(t), "policies", "guardrail", "default")
	if err := os.CopyFS(filepath.Join(home, "policies", "guardrail", "default"), os.DirFS(shipped)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "config.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rulePackSteeringConfigPath, rulePackSteeringConnector, rulePackSteeringProfile, rulePackSteeringProposed = "", "", "", ""
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	rulePackSteeringConnector, rulePackSteeringProfile, rulePackSteeringProposed = "", "", ""
	var out, stderr bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&stderr)
	rootCmd.SetArgs(append([]string{"rulepack", "steering", "--json", "--config", path}, args...))
	code := executeResult(rootCmd, rootCmd.Execute())
	if after, err := os.ReadFile(path); err != nil || string(after) != doc {
		t.Errorf("the command changed config.yaml: %v %q", err, after)
	}
	files, err := os.ReadDir(home)
	if err != nil || len(files) != 2 {
		t.Errorf("the command left files beside config.yaml and policies: %v %v", files, err)
	}
	return out.String(), code, stderr.String()
}

// wireShape is the keys and JSON types of value. The elements of a list share
// one shape, and null is allowed where another element has a value.
func wireShape(t *testing.T, value any) any {
	t.Helper()
	switch v := value.(type) {
	case map[string]any:
		shape := map[string]any{}
		for key, inner := range v {
			shape[key] = wireShape(t, inner)
		}
		return shape
	case []any:
		var kinds []string
		for _, inner := range v {
			kind, _ := json.Marshal(wireShape(t, inner))
			if !slices.Contains(kinds, string(kind)) {
				kinds = append(kinds, string(kind))
			}
		}
		slices.Sort(kinds)
		return kinds
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T", v)
	}
}

// The command prints the keys and types of the example that the Python
// commands are tested on (cli/tests/testdata/steering_wire.json).
func TestRulePackSteeringPrintsTheSharedWireFormat(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(cliTestRepoRoot(t), "cli", "tests", "testdata", "steering_wire.json"))
	if err != nil {
		t.Fatal(err)
	}
	out, code, stderr := steeringCommand(t, steeringCommandConfig, "--connector", "codex")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var want, got map[string]any
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	wantShape, _ := json.MarshalIndent(wireShape(t, want), "", " ")
	gotShape, _ := json.MarshalIndent(wireShape(t, got), "", " ")
	if !bytes.Equal(wantShape, gotShape) {
		t.Errorf("the command prints\n%s\nwant the shape of the shared example\n%s", gotShape, wantShape)
	}
	if fmt.Sprint(got["scopes"]) != fmt.Sprint(want["scopes"]) {
		t.Errorf("scopes %v, want those of the example %v", got["scopes"], want["scopes"])
	}
}

func TestRulePackSteeringChecksAProposedEntryWithoutSavingIt(t *testing.T) {
	type entry struct {
		ID, From, Instead string
		FindingPattern    string `json:"finding_pattern"`
	}
	type answer struct {
		Entries []entry
		Invalid []struct{ ID, Reason string }
	}
	const text = "Open a change request and wait for it."
	propose := func(proposal string, scope ...string) answer {
		t.Helper()
		out, code, stderr := steeringCommand(t, steeringCommandConfig, append(scope, "--proposed", proposal)...)
		var got answer
		if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 {
			t.Fatalf("exit %d: %v: %s%s", code, err, out, stderr)
		}
		return got
	}
	for _, scope := range [][]string{nil, {"--connector", "codex"}, {"--connector", "claudecode"}, {"--profile", "contractors"},
		{"--connector", "codex", "--profile", "contractors"}} {
		got := propose(`{"id":"STEER-SUDO","instead":"`+text+`"}`, scope...).Entries
		at := slices.IndexFunc(got, func(e entry) bool { return e.ID == "STEER-SUDO" })
		if at < 0 || got[at].Instead != text || !strings.Contains(got[at].FindingPattern, "SUDO") {
			t.Errorf("%v: entries %+v, want the proposed text with the built-in pattern", scope, got)
		}
	}
	for id, proposal := range map[string]string{
		"OPS-NEW":  `{"id":"OPS-NEW","instead":"` + text + `"}`,
		"bad name": `{"id":"bad name","finding_pattern":"CMD-SUDO","instead":"` + text + `"}`,
	} {
		if got := propose(proposal); !slices.ContainsFunc(got.Invalid, func(i struct{ ID, Reason string }) bool { return i.ID == id && i.Reason != "" }) {
			t.Errorf("%s: invalid is %v, want the proposed entry in it", proposal, got.Invalid)
		}
	}
}

func TestRulePackSteeringRefusesAnUnknownScopeWithExit2(t *testing.T) {
	for name, args := range map[string][]string{
		"nosuchagent":                    {"--connector", "nosuchagent"},
		"nosuchprofile":                  {"--profile", "nosuchprofile"},
		"the JSON of one steering entry": {"--proposed", `{"id":"X","text":"unknown key"}`},
	} {
		out, code, stderr := steeringCommand(t, steeringCommandConfig, args...)
		if code != 2 || out != "" || !strings.Contains(stderr, name) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 2 naming %s", args, code, out, stderr, name)
		}
	}
}
