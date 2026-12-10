// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookguard"
)

func antigravityGuardArgs(event string) []string {
	return []string{hookguard.AntigravitySubcommand, event, "hook", "--connector", "antigravity", "--event", event}
}

func TestAntigravityGuardRunsSiblingLauncherAndPassesItsAnswer(t *testing.T) {
	launcher := fakeLauncher(t)
	guardBeside(t, filepath.Dir(launcher))
	for name, tc := range map[string]struct {
		stdin string
		code  int
	}{
		"allow": {`{"hook_event_name":"PreToolUse","allow":true}`, 0},
		"block": {`{"hook_event_name":"PreToolUse","deny":true}`, 2},
		"other": {`{"hook_event_name":"PreToolUse"}`, 7},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runGuard(antigravityGuardArgs("PreToolUse"), tc.stdin)
			var report struct {
				Args  []string `json:"args"`
				Stdin string   `json:"stdin"`
			}
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatalf("launcher answer %q (exit %d, stderr %q): %v", out, code, errOut, err)
			}
			want := []string{"hook", "--connector", "antigravity", "--event", "PreToolUse"}
			if code != tc.code || !reflect.DeepEqual(report.Args, want) || report.Stdin != tc.stdin || errOut != "fake launcher stderr" {
				t.Fatalf("exit %d, launcher saw %+v, stderr %q; want exit %d, argv %v", code, report, errOut, tc.code, want)
			}
		})
	}
}

func TestAntigravityGuardDeniesPreToolUseWhenLauncherCannotStart(t *testing.T) {
	missingDir := t.TempDir()
	folderDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(folderDir, "defenseclaw-hook.exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, place := range []struct {
		name, dir, sentence string
	}{
		{"missing", missingDir, hookguard.LauncherMessage("Antigravity", true)},
		{"a directory", folderDir, hookguard.LauncherMessage("Antigravity", false)},
	} {
		t.Run(place.name+"/PreToolUse", func(t *testing.T) {
			guardBeside(t, place.dir)
			code, stdout, stderr := runGuard(antigravityGuardArgs("PreToolUse"), `{}`)
			if code != 0 || strings.TrimSpace(stderr) != place.sentence {
				t.Fatalf("exit %d, stderr %q; want exit 0 with %q", code, stderr, place.sentence)
			}
			var body map[string]string
			if err := json.Unmarshal([]byte(stdout), &body); err != nil {
				t.Fatalf("stdout %q: %v", stdout, err)
			}
			if body["decision"] != "deny" || body["reason"] != place.sentence {
				t.Fatalf("body = %v; want deny with %q", body, place.sentence)
			}
		})
		t.Run(place.name+"/Stop", func(t *testing.T) {
			guardBeside(t, place.dir)
			code, stdout, stderr := runGuard(antigravityGuardArgs("Stop"), `{}`)
			if code != 0 || stdout != "" || strings.TrimSpace(stderr) != place.sentence {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit 0, empty stdout, stderr %q", code, stdout, stderr, place.sentence)
			}
		})
	}
}

func TestAntigravityGuardRefusesAnyOtherArgv(t *testing.T) {
	guardBeside(t, filepath.Dir(fakeLauncher(t)))
	for name, args := range map[string][]string{
		"mismatched event": {hookguard.AntigravitySubcommand, "PreToolUse", "hook", "--connector", "antigravity", "--event", "Stop"},
		"other connector":  {hookguard.AntigravitySubcommand, "PreToolUse", "hook", "--connector", "devin", "--event", "PreToolUse"},
		"extra argument":   append(antigravityGuardArgs("PreToolUse"), "--enterprise-managed"),
		"missing --event":  {hookguard.AntigravitySubcommand, "PreToolUse", "hook", "--connector", "antigravity"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runGuard(args, `{"allow":true}`)
			if code != 2 || stdout != "" || !strings.Contains(stderr, `only "launcher-guard"`) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit-2 refusal", code, stdout, stderr)
			}
		})
	}
}
