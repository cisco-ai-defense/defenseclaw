// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHookConfigOutsideMissingParentIsAnOrdinaryWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link and shell path")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	outside := filepath.Join(root, "outside", "deep")
	inside := filepath.Join(home, "project")
	for _, dir := range []string{outside, inside, filepath.Join(home, ".claude")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	outsideLink := filepath.Join(root, "outside-link")
	insideLink := filepath.Join(root, "inside-link")
	for link, target := range map[string]string{outsideLink: outside, insideLink: inside} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			ordinary := "sort -o " + filepath.ToSlash(outsideLink) + "/../.claude/settings.json /tmp/input"
			if got, severity := hardP2Verdict(t, api, route, home, ordinary); got != "allow" {
				t.Errorf("%s %s outside missing parent: %s/%s", tier.name, route, got, severity)
			}
			protected := "sort -o " + filepath.ToSlash(insideLink) + "/../.claude/settings.json /tmp/input"
			plain := "sort -o " + filepath.ToSlash(filepath.Join(home, ".claude", "settings.json")) + " /tmp/input"
			want, wantSeverity := hardP2Verdict(t, api, route, home, plain)
			if got, severity := hardP2Verdict(t, api, route, home, protected); got != want || severity != wantSeverity {
				t.Errorf("%s %s protected link: %s/%s, direct %s/%s", tier.name, route, got, severity, want, wantSeverity)
			}
		}
	}
	physicalParent := filepath.Join(root, "outside", ".claude")
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			ordinary := "sort -o " + filepath.ToSlash(outsideLink) + "/../.claude/settings.json /tmp/input"
			if got, _ := hardP2Verdict(t, api, route, home, "mkdir -p "+filepath.ToSlash(physicalParent)+" && "+ordinary); got == "allow" {
				t.Errorf("%s %s parent created in call: allowed", tier.name, route)
			}
		}
	}
	if err := os.MkdirAll(physicalParent, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			linked := "sort -o " + filepath.ToSlash(outsideLink) + "/../.claude/settings.json /tmp/input"
			direct := "sort -o " + filepath.ToSlash(filepath.Join(physicalParent, "settings.json")) + " /tmp/input"
			want, severity := hardP2Verdict(t, api, route, home, direct)
			if got, gotSeverity := hardP2Verdict(t, api, route, home, linked); got != want || gotSeverity != severity {
				t.Errorf("%s %s existing outside parent: %s/%s, direct %s/%s", tier.name, route, got, gotSeverity, want, severity)
			}
		}
	}
}

func TestHookConfigOutsideMissingParentLLMRoute(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link and shell path")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	outside := filepath.Join(root, "outside", "deep")
	for _, dir := range []string{filepath.Join(home, ".claude"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	det111SetFlavor(t, false, home)
	for _, pack := range []string{"default", "permissive", "strict"} {
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		proxy.cfg.RulePack = pack
		installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
		outsideWrite := "sort -o " + filepath.ToSlash(link) + "/../.claude/settings.json /tmp/input"
		if got := gap2113LLMVerdict(t, proxy, outsideWrite); got != "allow" {
			t.Errorf("llm %s outside missing parent: %s", pack, got)
		}
		protected := "sort -o " + filepath.ToSlash(filepath.Join(home, ".claude", "settings.json")) + " /tmp/input"
		if got := gap2113LLMVerdict(t, proxy, protected); got == "allow" {
			t.Errorf("llm %s protected home file allowed", pack)
		}
	}
}

func TestHookConfigOutsideFileParentKeepsThePlainVerdict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link and shell path")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	outside := filepath.Join(root, "outside", "deep")
	for _, dir := range []string{outside, filepath.Join(home, ".claude"), filepath.Join(home, "project")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fileParent := filepath.Join(root, "outside", ".claude")
	if err := os.WriteFile(fileParent, []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideLink := filepath.Join(root, "outside-link")
	insideLink := filepath.Join(root, "inside-link")
	for link, target := range map[string]string{outsideLink: outside, insideLink: filepath.Join(home, "project")} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			linked := "sort -o " + filepath.ToSlash(outsideLink) + "/../.claude/settings.json /tmp/input"
			direct := "sort -o " + filepath.ToSlash(fileParent) + "/settings.json /tmp/input"
			want, wantSeverity := "alert", "MEDIUM"
			if tier.name == "strict" || tier.name == "managed strict" {
				want = "block"
			}
			for _, spelling := range []struct{ name, command, action, severity string }{
				{"linked", linked, want, wantSeverity},
				{"direct", direct, "allow", "NONE"},
			} {
				got, severity, rules := hookConfigFileParentVerdict(t, api, route, home, spelling.command)
				if got != spelling.action || severity != spelling.severity {
					t.Errorf("%s %s %s outside file parent: %s/%s, reference %s/%s", tier.name, route, spelling.name, got, severity, spelling.action, spelling.severity)
				}
				for _, rule := range rules {
					if rule == "tamper.agent_hook_config_write" {
						t.Errorf("%s %s %s impossible write raised hook-config finding", tier.name, route, spelling.name)
					}
				}
			}
			inside := "sort -o " + filepath.ToSlash(insideLink) + "/../.claude/settings.json /tmp/input"
			protected := "sort -o " + filepath.ToSlash(filepath.Join(home, ".claude", "settings.json")) + " /tmp/input"
			want, wantSeverity = hardP2Verdict(t, api, route, home, protected)
			if got, severity := hardP2Verdict(t, api, route, home, inside); got != want || severity != wantSeverity {
				t.Errorf("%s %s inside existing parent: %s/%s, plain %s/%s", tier.name, route, got, severity, want, wantSeverity)
			}
		}
	}
}

func hookConfigFileParentVerdict(t *testing.T, api *APIServer, route, cwd, command string) (string, string, []string) {
	t.Helper()
	if route == "claudecode" {
		resp := api.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{HookEventName: "PreToolUse",
			SessionID: "hook-config-file-parent", CWD: cwd, ToolName: "Bash",
			ToolInput: map[string]interface{}{"command": command}})
		return resp.Action, resp.Severity, resp.RuleIDs
	}
	resp := api.evaluateCodexHook(t.Context(), codexHookRequest{HookEventName: "PreToolUse", ToolName: "shell",
		CWD: cwd, ToolInput: map[string]interface{}{"command": command}})
	return resp.Action, resp.Severity, resp.RuleIDs
}

func TestHookConfigOutsideFileParentLLMRoute(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link and shell path")
	}
	useDefaultEffectsLane(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	outside := filepath.Join(root, "outside", "deep")
	for _, dir := range []string{filepath.Join(home, ".claude"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fileParent := filepath.Join(root, "outside", ".claude")
	if err := os.WriteFile(fileParent, []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "outside-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	det111SetFlavor(t, false, home)
	for _, pack := range []string{"default", "permissive", "strict"} {
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		proxy.cfg.RulePack = pack
		installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
		linked := "sort -o " + filepath.ToSlash(link) + "/../.claude/settings.json /tmp/input"
		plain := "sort -o " + filepath.ToSlash(fileParent) + "/settings.json /tmp/input"
		plainVerdict := strings.Fields(gap2113LLMVerdict(t, proxy, plain))
		linkedVerdict := strings.Fields(gap2113LLMVerdict(t, proxy, linked))
		if len(plainVerdict) == 0 || plainVerdict[0] != "allow" ||
			len(linkedVerdict) < 2 || linkedVerdict[0] != "alert" || linkedVerdict[1] != "MEDIUM" {
			t.Errorf("llm %s outside file parent: %v, plain %v", pack, linkedVerdict, plainVerdict)
		}
		for _, verdict := range [][]string{plainVerdict, linkedVerdict} {
			for _, field := range verdict {
				if strings.Contains(field, "tamper.agent_hook_config_write") {
					t.Errorf("llm %s impossible write raised hook-config finding: %v", pack, verdict)
				}
			}
		}
	}
}

func TestHookConfigWindowsFlavorLLMWriteKeepsTheHookVerdict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux probe of Windows shell flavor")
	}
	useDefaultEffectsLane(t)
	previousHost, previousHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = previousHost, previousHome })
	det111SetFlavor(t, true, `C:\Users\alice`)
	for _, pack := range []string{"default", "permissive", "strict"} {
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		proxy.cfg.RulePack = pack
		installToolCallCorpusProfileConnector(t, proxy.connectorName(), pack)
		for _, command := range []string{
			"cp /tmp/x ~/.claude/settings.json",
			"dd if=/tmp/x of=~/.claude/settings.json",
			"truncate -s0 ~/.claude/settings.json",
		} {
			verdict := gap2113LLMVerdict(t, proxy, command)
			if !strings.Contains(verdict, agentHookConfigWriteRuleID) || !strings.Contains(verdict, " HIGH ") {
				t.Errorf("llm %s simulated Windows hook write lost its verdict: %s", pack, verdict)
			}
		}
	}
}
