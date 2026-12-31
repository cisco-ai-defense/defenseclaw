// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestCodexNativeReviewMatcherPartitionsToolNames(t *testing.T) {
	exact := regexp.MustCompile(CodexNativeReviewMatcher)
	ordinary := regexp.MustCompile(codexNativeReviewOtherToolsMatcher())
	inputs := []string{CodexNativeReviewTool, "Bash", "exec_command", "mcp__other__js", "", "α", CodexNativeReviewTool + "\n"}
	for i := range CodexNativeReviewTool {
		tool := CodexNativeReviewTool
		inputs = append(inputs, tool[:i]+tool[i+1:], tool[:i]+"X"+tool[i+1:], tool[:i]+"α"+tool[i+1:], tool[:i]+"X"+tool[i:])
	}
	for _, input := range inputs {
		if exact.MatchString(input) != (input == CodexNativeReviewTool) ||
			ordinary.MatchString(input) != (input != CodexNativeReviewTool) {
			t.Fatalf("matcher partition incorrect for %q", input)
		}
	}
}

func TestCodexNativeReviewCommandPins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("tests POSIX paths and command quoting")
	}
	const (
		launcher = "/Applications/Defense Claw's App/defenseclaw-hook"
		teamID   = "TEAM123456"
		dataDir  = "/Users/Example's Home/.defenseclaw"
		address  = "[::1]:18970"
	)
	command, err := BuildCodexNativeReviewHookCommand(launcher, teamID, dataDir, address)
	if err != nil {
		t.Fatal(err)
	}
	team, dir, addr, ok := codexNativeReviewCommandPins(command)
	if !ok || team != teamID || dir != dataDir || addr != address {
		t.Fatalf("pinned command does not round-trip: %q, %q, %q, %t", team, dir, addr, ok)
	}
	for _, changed := range []string{command + " extra", strings.Replace(command, "--connector codex", "--connector other", 1),
		strings.ReplaceAll(command, "::1", "::2")} {
		if _, _, _, ok := codexNativeReviewCommandPins(changed); ok {
			t.Fatalf("unexpected ownership for edited command %q", changed)
		}
	}
}

func nativeCodexReviewTestSetup(t *testing.T) (SetupOpts, SetupOpts, string, string, map[string]interface{}) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("per-user macOS native review registration")
	}
	root := t.TempDir()
	configPath := filepath.Join(root, "codex", "config.toml")
	ordinary := SetupOpts{DataDir: filepath.Join(root, "Defense Claw"), APIAddr: "127.0.0.1:18970", HookContractID: codexNativeReviewContract}
	owned := ordinary
	const team = "TEAM123456"
	command, err := BuildCodexNativeReviewHookCommand(filepath.Join(root, "Apps", "defenseclaw-hook"), team, ordinary.DataDir, ordinary.APIAddr)
	if err != nil {
		t.Fatal(err)
	}
	owned.CodexNativeReview = &CodexNativeReviewSetup{TeamID: team, HookCommand: command}
	hooksDir := filepath.Join(ordinary.DataDir, "hooks")
	hooks := map[string]interface{}{}
	if err := mergeOwnedCodexHooks(hooks, configPath, filepath.Join(hooksDir, "codex-hook.sh"), hooksDir, ordinary, true); err != nil {
		t.Fatal(err)
	}
	return ordinary, owned, configPath, hooksDir, hooks
}

func TestCodexNativeReviewMigrationPreservesForeignPositions(t *testing.T) {
	ordinary, native, configPath, hooksDir, hooks := nativeCodexReviewTestSetup(t)
	script := filepath.Join(hooksDir, "codex-hook.sh")
	eventKey := codexHookEventKeyLabel(codexNativeReviewEvent)
	keySource := codexHookStateKeySource(configPath)
	foreign := map[string]interface{}{
		"matcher": "^Bash$",
		"hooks":   []interface{}{map[string]interface{}{"type": "command", "command": "/usr/bin/true", "timeout": 9}},
	}
	// This unrelated hook holds an explicit disabled state. Neither it nor
	// the one added after the native hook may acquire a new positional key.
	foreignState := map[string]interface{}{"trusted_hash": "operator-owned", "enabled": false}
	state := hooks["state"].(map[string]interface{})
	state[codexHookStateKey(keySource, eventKey, 1, 0)] = foreignState
	hooks[codexNativeReviewEvent] = append(hooks[codexNativeReviewEvent].([]interface{}), foreign)
	merge := func(opts SetupOpts) {
		t.Helper()
		if err := mergeOwnedCodexHooks(hooks, configPath, script, hooksDir, opts, true); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(opts SetupOpts) {
		t.Helper()
		if err := verifyTrustedCodexHookMatrix(hooks, configPath, hooksDir, opts); err != nil {
			t.Fatal(err)
		}
	}
	merge(native)
	verify(native)
	groups := hooks[codexNativeReviewEvent].([]interface{})
	if groups[0].(map[string]interface{})["matcher"] != codexNativeReviewOtherToolsMatcher() ||
		groups[2].(map[string]interface{})["matcher"] != CodexNativeReviewMatcher {
		t.Fatal("split did not replace wildcard in place and append a separate exact group")
	}
	nativeStateKey := codexHookStateKey(keySource, eventKey, 2, 0)
	exact := groups[2].(map[string]interface{})["hooks"].([]interface{})[0].(map[string]interface{})
	delete(exact, "onFailure")
	if err := verifyTrustedCodexHookMatrix(hooks, configPath, hooksDir, native); err == nil {
		t.Fatal("trusted native hook accepted without fail-closed declaration")
	}
	exact["onFailure"] = "block"
	state[codexHookStateKey(keySource, eventKey, 3, 0)] = foreignState
	hooks[codexNativeReviewEvent] = append(groups, foreign)
	merge(ordinary)
	verify(ordinary)
	groups = hooks[codexNativeReviewEvent].([]interface{})
	if groups[0].(map[string]interface{})["matcher"] != "*" || !isCodexNativeReviewVacantGroup(groups[2]) || state[nativeStateKey] != nil {
		t.Fatal("disabling native review did not restore the wildcard and clear the native trust slot")
	}
	merge(native)
	verify(native)
	if len(hooks[codexNativeReviewEvent].([]interface{})) != 4 {
		t.Fatal("re-enabling native review did not reuse the previous slot")
	}
	for _, index := range []int{1, 3} {
		entry, _ := state[codexHookStateKey(keySource, eventKey, index, 0)].(map[string]interface{})
		if !reflect.DeepEqual(hooks[codexNativeReviewEvent].([]interface{})[index], foreign) ||
			entry["trusted_hash"] != "operator-owned" || entry["enabled"] != false {
			t.Fatalf("unrelated group %d or its trust state changed", index)
		}
	}
	raw, err := toml.Marshal(map[string]interface{}{"hooks": hooks})
	if err != nil {
		t.Fatal(err)
	}
	cleaned, changed, err := removeOwnedCodexHooksFromTOML(raw, configPath, hooksDir)
	if err != nil || !changed {
		t.Fatalf("teardown: changed=%t, err=%v", changed, err)
	}
	var cfg map[string]interface{}
	if err := parseCodexTOML(cleaned, &cfg); err != nil {
		t.Fatal(err)
	}
	hooks = cfg["hooks"].(map[string]interface{})
	groups = hooks[codexNativeReviewEvent].([]interface{})
	state = hooks["state"].(map[string]interface{})
	if len(groups) != 4 || len(state) != 2 || hasCodexNativeReviewRegistration(groups) {
		t.Fatal("teardown did not retain only the foreign handlers and their positional trust records")
	}
	for _, index := range []int{1, 3} {
		if !codexValueMatches(groups[index], foreign) || !reflect.DeepEqual(state[codexHookStateKey(keySource, eventKey, index, 0)], foreignState) {
			t.Fatalf("teardown reindexed unrelated group %d", index)
		}
	}
}

func TestCodexNativeReviewRefusesSharedMatcherAndDisabledState(t *testing.T) {
	for _, name := range []string{"shared", "disabled"} {
		t.Run(name, func(t *testing.T) {
			_, native, configPath, hooksDir, hooks := nativeCodexReviewTestSetup(t)
			group := hooks[codexNativeReviewEvent].([]interface{})[0].(map[string]interface{})
			var want string
			if name == "shared" {
				group["hooks"] = append(group["hooks"].([]interface{}), map[string]interface{}{"type": "command", "command": "/usr/bin/true"})
				want = "next to other handlers"
			} else {
				key := codexHookStateKey(codexHookStateKeySource(configPath), codexHookEventKeyLabel(codexNativeReviewEvent), 0, 0)
				hooks["state"].(map[string]interface{})[key].(map[string]interface{})["enabled"] = false
				want = "disabled"
			}
			err := mergeOwnedCodexHooks(hooks, configPath, filepath.Join(hooksDir, "codex-hook.sh"), hooksDir, native, true)
			if err == nil || !strings.Contains(err.Error(), want) || group["matcher"] != "*" {
				t.Fatalf("split did not refuse %s without changing matcher: %v", name, err)
			}
		})
	}
}

func TestCodexNativeReviewPatchPersistsAndRestoresOrdinaryRegistration(t *testing.T) {
	ordinary, native, configPath, hooksDir, _ := nativeCodexReviewTestSetup(t)
	previous := CodexConfigPathOverride
	CodexConfigPathOverride = configPath
	t.Cleanup(func() { CodexConfigPathOverride = previous })
	if err := os.MkdirAll(ordinary.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	connector := NewCodexConnector()
	patch := func(opts SetupOpts) {
		t.Helper()
		if err := connector.patchCodexConfig(opts, filepath.Join(hooksDir, "codex-hook.sh")); err != nil {
			t.Fatal(err)
		}
		present, reason, err := connector.checkOwnedHookContract(opts)
		if err != nil || !present {
			t.Fatalf("persisted contract check present=%t, reason=%q, err=%v", present, reason, err)
		}
	}
	patch(ordinary)
	patch(native)
	if err := VerifyCodexNativeReviewRegistration(native); err != nil {
		t.Fatalf("read-only status did not verify the installed registration: %v", err)
	}
	patch(ordinary)
	if err := VerifyCodexNativeReviewRegistration(native); err == nil {
		t.Fatal("read-only status still verified the dedicated registration after opt-out")
	}
	if err := connector.restoreCodexConfig(ordinary); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("teardown left a product-created config: %v", err)
	}
}
