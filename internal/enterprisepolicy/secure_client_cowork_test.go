// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterprisepolicy

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

func TestDarwinSecureClientCoworkPolicyLifecycle(t *testing.T) {
	root := t.TempDir()
	opts := Options{GOOS: "darwin", Root: root, StateDir: filepath.Join(root, "state"), SkipTrustChecks: true}
	machineDir, err := ClaudeManagedDir(opts)
	if err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(machineDir, "managed-settings.d")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		filepath.Join(machineDir, "managed-settings.json"),
		filepath.Join(dropInDir, DefenseClawDropInName),
	}
	const admin = `{"permissions":{"deny":["Read(./private/**)"]}}`
	for _, path := range paths {
		if err := os.WriteFile(path, []byte(admin), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(enabled, changed bool) {
		t.Helper()
		state, err := PublishDarwinSecureClientCowork(opts, enabled)
		if err != nil || state.Changed != changed {
			t.Fatalf("publish(%v) changed = %v, error = %v; want changed = %v", enabled, state.Changed, err, changed)
		}
	}
	coworkFile := filepath.Join(dropInDir, secureClientCoworkDropInName)
	publish(false, false)
	rendered, err := renderSecureClientCoworkDropIn()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coworkFile, rendered, 0o644); err != nil {
		t.Fatal(err)
	}
	publish(false, true)
	if _, err := os.Stat(coworkFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("drop-in from interrupted publication still present: %v", err)
	}

	outside := filepath.Join(root, "outside.json")
	if err := os.WriteFile(outside, rendered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, coworkFile); err != nil {
		t.Fatal(err)
	}
	publish(false, false)
	if resolved, err := os.Readlink(coworkFile); err != nil || resolved != outside {
		t.Fatalf("unrecorded symlink changed: %q, %v", resolved, err)
	}
	if err := os.Remove(coworkFile); err != nil {
		t.Fatal(err)
	}

	publish(true, true)
	publish(true, false)
	if err := os.Chmod(dropInDir, 0o711); err != nil {
		t.Fatal(err)
	}
	publish(true, true)
	info, err := os.Stat(dropInDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("Claude must be able to list the recovered drop-in directory, mode: %04o", info.Mode().Perm())
	}

	data, err := os.ReadFile(coworkFile)
	if err != nil {
		t.Fatal(err)
	}
	var dropIn struct {
		Hooks map[string][]struct {
			Hooks []struct {
				Command string
				Args    []string
				Timeout int
			}
		}
	}
	if err := json.Unmarshal(data, &dropIn); err != nil {
		t.Fatal(err)
	}
	if len(dropIn.Hooks) != len(connector.CoworkPluginHookEvents) {
		t.Fatalf("configured %d Cowork events, want %d", len(dropIn.Hooks), len(connector.CoworkPluginHookEvents))
	}
	for _, event := range connector.CoworkPluginHookEvents {
		groups := dropIn.Hooks[event]
		if len(groups) != 1 || len(groups[0].Hooks) != 1 {
			t.Fatalf("%s does not have exactly one hook: %+v", event, groups)
		}
		hook := groups[0].Hooks[0]
		if hook.Command != secureClientCoworkHook || hook.Args != nil ||
			hook.Timeout != hookexec.ClaudeCodeHookTimeoutSeconds(event) {
			t.Errorf("%s has incorrect hook invocation: %+v", event, hook)
		}
	}
	if err := os.WriteFile(coworkFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	publish(true, true)
	publish(false, true)
	publish(false, false)
	if _, err := os.Stat(coworkFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired Cowork drop-in still present: %v", err)
	}
	for _, path := range paths {
		if data, err := os.ReadFile(path); err != nil || string(data) != admin {
			t.Errorf("unrelated setting changed: %s: %q, %v", path, data, err)
		}
	}

	if err := os.WriteFile(coworkFile, []byte(admin), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishDarwinSecureClientCowork(opts, true); err == nil {
		t.Error("published over an unowned Cowork drop-in")
	}
	publish(false, false)
	if data, err := os.ReadFile(coworkFile); err != nil || string(data) != admin {
		t.Errorf("unowned drop-in changed: %q, %v", data, err)
	}
}

func TestDarwinSecureClientCoworkCarrier(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("Claude Desktop hooks run under an interactive account")
	}
	home := filepath.Join(t.TempDir(), "Cowork user's home")
	hook := filepath.Join(home, ".defenseclaw", "hooks", "claude-code-hook.sh")
	if err := os.MkdirAll(filepath.Dir(hook), 0o700); err != nil {
		t.Fatal(err)
	}
	const payload = `{"hook_event_name":"UserPromptSubmit","prompt":"Return $HOME as text."}`
	run := func(cowork string) (string, error) {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", secureClientCoworkHook)
		cmd.Env = append(os.Environ(), "HOME="+home, hookexec.CoworkEnvFlag+"="+cowork)
		cmd.Stdin = strings.NewReader(payload)
		body, err := cmd.Output()
		return string(body), err
	}
	if body, err := run("1"); body != "" || err != nil {
		t.Fatalf("missing script should allow: %q, %v", body, err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n/bin/cat\nexit 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if body, err := run(""); body != "" || err != nil {
		t.Fatalf("ordinary Claude Code should skip the machine hook: %q, %v", body, err)
	}
	var exit *exec.ExitError
	if body, err := run("1"); body != payload || !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("Cowork should forward input and preserve reply: %q, %v", body, err)
	}
	if err := os.Rename(hook, hook+".backup"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hook+".backup", hook); err != nil {
		t.Fatal(err)
	}
	if body, err := run("1"); body != "" || err != nil {
		t.Fatalf("Cowork should skip a symlink hook: %q, %v", body, err)
	}
}
