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
	"github.com/defenseclaw/defenseclaw/internal/managed"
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
	state, err := PublishDarwinSecureClientCowork(opts, false)
	if err == nil || state.Changed {
		t.Fatalf("unrecorded symlink cleanup = %v, %v; want unchanged and a validation error", state.Changed, err)
	}
	if resolved, err := os.Readlink(coworkFile); err != nil || resolved != outside {
		t.Fatalf("unrecorded symlink changed: %q, %v", resolved, err)
	}
	if err := os.Remove(coworkFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coworkFile, rendered, 0o644); err != nil {
		t.Fatal(err)
	}
	publish(false, true)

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

func TestDarwinSecureClientCoworkFirstPublishKeepsConcurrentFile(t *testing.T) {
	root := t.TempDir()
	opts := Options{GOOS: "darwin", Root: root, StateDir: filepath.Join(root, "state"), SkipTrustChecks: true}
	machineDir, err := ClaudeManagedDir(opts)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(machineDir, "managed-settings.d", secureClientCoworkDropInName)
	originalHook := policyFileSwapHook
	t.Cleanup(func() { policyFileSwapHook = originalHook })
	admin := []byte(`{"hooks":{}}`)
	policyFileSwapHook = func(path string) {
		if path == policyPath {
			if err := os.WriteFile(path, admin, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	state, err := PublishDarwinSecureClientCowork(opts, true)
	if !errors.Is(err, errPolicyFileChanged) || state.Changed {
		t.Fatalf("raced publication = %v, %v; want unchanged and conflict", state.Changed, err)
	}
	if got, err := os.ReadFile(policyPath); err != nil || string(got) != string(admin) {
		t.Fatalf("administrator's file = %q, %v", got, err)
	}
	if record, err := loadRecord(opts, secureClientCoworkRecord); record != nil || err != nil {
		t.Fatalf("raced publication claimed ownership = %+v, %v", record, err)
	}
}

func TestDarwinSecureClientCoworkCleanupRetriesAfterACLRepair(t *testing.T) {
	root := t.TempDir()
	sharedParent := filepath.Join(root, "opt", "cisco")
	opts := Options{GOOS: "darwin", Root: root, StateDir: filepath.Join(sharedParent, "state")}
	originalOwner, originalACL := trustedOwner, publishedDirACLEntries
	t.Cleanup(func() { trustedOwner, publishedDirACLEntries = originalOwner, originalACL })
	trustedOwner = func(uid uint32) bool { return uid == uint32(os.Geteuid()) }
	state, err := PublishDarwinSecureClientCowork(opts, true)
	if err != nil || !state.Changed {
		t.Fatalf("publish policy: changed = %v, error = %v", state.Changed, err)
	}
	policyPath := state.Paths[0]
	recordFile, err := recordPath(opts, secureClientCoworkRecord)
	if err != nil {
		t.Fatal(err)
	}

	recordWriteACL, sharedWriteACL := true, false
	publishedDirACLEntries = func(path string) ([]managed.DarwinACLEntry, error) {
		if (path == sharedParent && sharedWriteACL) || (path == recordFile && recordWriteACL) {
			return []managed.DarwinACLEntry{{Allow: true, Rights: []string{"add_file", "delete_child"}}}, nil
		}
		return nil, nil
	}
	state, err = PublishDarwinSecureClientCowork(opts, false)
	if err == nil || state.Changed {
		t.Fatalf("cleanup with untrusted record = %v, %v; want unchanged and a validation error", state.Changed, err)
	}
	for _, path := range []string{recordFile, policyPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("retry lost %s: %v", path, err)
		}
	}
	recordWriteACL = false
	sharedWriteACL = true
	state, err = PublishDarwinSecureClientCowork(opts, false)
	if err == nil || state.Changed {
		t.Fatalf("recorded cleanup through a shared ACL = %v, %v; want unchanged and a validation error", state.Changed, err)
	}

	// A trusted bundle may recover the exact published bytes without
	// consulting the ownership record on the shared install path.
	rendered, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	const foreign = `{"hooks":{}}`
	if err := os.WriteFile(policyPath, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	bundleOpts := Options{GOOS: "darwin", Root: root}
	state, err = RemoveDarwinSecureClientCoworkExact(bundleOpts)
	if err == nil || state.Changed {
		t.Fatalf("exact cleanup of foreign policy = %v, %v; want unchanged and conflict", state.Changed, err)
	}
	if data, err := os.ReadFile(policyPath); err != nil || string(data) != foreign {
		t.Fatalf("foreign policy changed: %q, %v", data, err)
	}
	if err := os.WriteFile(policyPath, rendered, 0o644); err != nil {
		t.Fatal(err)
	}
	state, err = RemoveDarwinSecureClientCoworkExact(bundleOpts)
	if err != nil || !state.Changed {
		t.Fatalf("exact cleanup of trusted policy = %v, %v; want changed", state.Changed, err)
	}
	if _, err := os.Stat(recordFile); err != nil {
		t.Fatalf("exact cleanup touched the ownership record: %v", err)
	}

	sharedWriteACL = false
	state, err = PublishDarwinSecureClientCowork(opts, false)
	if err != nil || state.Changed {
		t.Fatalf("cleanup after state path repair = %v, %v; want no policy changes", state.Changed, err)
	}
	for _, path := range []string{recordFile, policyPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("successful cleanup left %s: %v", path, err)
		}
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
