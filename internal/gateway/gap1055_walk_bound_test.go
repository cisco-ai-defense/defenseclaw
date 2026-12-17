// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func gap1055PlainTree(t *testing.T, dir string, folders, perFolder int) {
	t.Helper()
	for i := 0; i < folders; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("d%03d", i))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < perFolder; j++ {
			if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%05d.txt", j)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// gap1055WalkVerdict runs one call through the Claude Code hook route in a
// hook call, as the gateway does.
func (g gap1055Tree) gap1055WalkVerdict(t *testing.T, cwd, command string) claudeCodeHookResponse {
	t.Helper()
	defer hookpaths.HookCall()()
	return g.api.evaluateClaudeCodeHook(g.ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd, ToolInput: bash(command),
	})
}

func walkUnfinishedAlert(resp claudeCodeHookResponse) bool {
	return slices.ContainsFunc(resp.Findings, func(finding string) bool {
		return strings.HasPrefix(finding, parseFailureRuleID+":"+skillWalkUnfinishedTitle)
	})
}

// rel-1-0-6:GAP-1055 ruling (2026-12-02): a link-following tree read or a
// glob listing that stops at its size bound with no link met is never
// refused: the default tier adds nothing, the strict tier gets only the
// MEDIUM alert of a command not checked to the end. A walk that met a link and
// then stopped at its bound keeps the links-unproven decision, with a reason
// that names the local limit.
func TestGAP1055WalkBoundWithNoLinkNeverBlocks(t *testing.T) {
	g := newGAP1055Tree(t)
	wide := filepath.Join(g.home, "w9k")
	gap1055PlainTree(t, wide, 1, 9000)
	big := filepath.Join(g.home, "big")
	gap1055PlainTree(t, big, 60, 1000)
	twin := filepath.Join(g.home, "twin")
	deep := filepath.Join(twin, "a", "b", "c", "d")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for target, name := range map[string]string{g.docs: filepath.Join(twin, "early"), big: filepath.Join(twin, "tree"), g.held: filepath.Join(deep, "lnk-held")} {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("link unavailable: %v", err)
		}
	}
	plain := map[string]struct{ cwd, command string }{
		"ls of a 9,000-file glob":       {g.home, "ls w9k/d000/*.txt"},
		"rm of a 9,000-file glob":       {filepath.Join(wide, "d000"), "rm -f *.txt"},
		"grep -R of a 60,000-file tree": {big, "grep -R hello ."},
		"zip -r of a 60,000-file tree":  {big, "zip -r ../o.zip ."},
	}
	linked := map[string]struct{ cwd, command string }{
		"grep -R that met a link": {twin, "grep -R hello ."},
		"zip -r that met a link":  {twin, "zip -r ../o.zip ."},
	}
	for _, tier := range []string{"default", "strict"} {
		t.Run(tier, func(t *testing.T) {
			if tier == "strict" {
				g.inStrictTier(t)
			}
			for name, c := range plain {
				before := g.unprovenAlerts(t)
				resp := g.gap1055WalkVerdict(t, c.cwd, c.command)
				if resp.Action == "block" || resp.RawAction == "block" {
					t.Errorf("%s: %s/%s %v, want no block", name, resp.Action, resp.RawAction, resp.Findings)
				}
				if g.unprovenAlerts(t) != before {
					t.Errorf("%s: raised the links-unproven alert", name)
				}
				if alerted := walkUnfinishedAlert(resp); alerted != (tier == "strict") {
					t.Errorf("%s: not-checked alert = %t (%s %s %v), want %t", name, alerted, resp.Action, resp.Severity, resp.Findings, tier == "strict")
				}
				if tier == "strict" && resp.Severity != "MEDIUM" {
					t.Errorf("%s: severity %s, want MEDIUM", name, resp.Severity)
				}
			}
			for name, c := range linked {
				func() {
					defer hookpaths.HookCall()()
					blocked, source, alerted := g.judge(t, "Bash", c.cwd, bash(c.command))
					switch {
					case tier == "strict" && (!blocked || source != "skill-links-unproven"):
						t.Errorf("%s: blocked=%t source=%q, want the skill-links-unproven block", name, blocked, source)
					case tier == "default" && (blocked || !alerted):
						t.Errorf("%s: blocked=%t alerted=%t, want allow with the links-unproven alert", name, blocked, alerted)
					}
				}()
			}
		})
	}
}

func TestCompoundPlainWalkBoundDoesNotBecomeALinkBlock(t *testing.T) {
	g := newGAP1055Tree(t)
	g.inStrictTier(t)
	nm := filepath.Join(g.home, "nm")
	big := filepath.Join(g.home, "big-compound")
	for _, dir := range []string{nm, big} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if err := os.Symlink(g.docs, filepath.Join(nm, fmt.Sprintf("l%d", i))); err != nil {
			t.Skipf("link unavailable: %v", err)
		}
	}
	gap1055PlainTree(t, big, 1, 9000)
	resp := g.gap1055WalkVerdict(t, g.home, "grep -R hello nm && ls big-compound/d000/*.txt")
	if resp.Action == "block" || resp.RawAction == "block" || !walkUnfinishedAlert(resp) {
		t.Errorf("compound plain bound: %s/%s %v, want alert only", resp.Action, resp.RawAction, resp.Findings)
	}
}

func TestDefaultTierLeavesUnfinishedSkillClaimWithoutAnAssetAnswer(t *testing.T) {
	g := newGAP1055Tree(t)
	ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{SkillWalkUnfinished: true})
	d, matched := g.api.skillLinksUnprovenDecision(ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", false)
	if matched || d.Action != "" {
		t.Errorf("default unfinished claim: matched=%t decision=%+v, want no asset answer", matched, d)
	}
}

func TestUnfinishedSkillClaimFoldsOnAgentAndCodexRoutes(t *testing.T) {
	g := newGAP1055Tree(t)
	g.inStrictTier(t)
	ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{SkillWalkUnfinished: true})
	command := "cat notes.txt"
	g.api.scannerCfg.Guardrail.Connector = "codex"
	codex := g.api.evaluateCodexHook(ctx, codexHookRequest{
		HookEventName: "PreToolUse", ToolName: "Bash", ToolInput: bash(command), CWD: g.proj,
	})
	if codex.RawAction == "block" || codex.Severity != "MEDIUM" ||
		!slices.ContainsFunc(codex.Findings, func(s string) bool { return strings.HasPrefix(s, parseFailureRuleID+":") }) {
		t.Errorf("Codex unfinished claim: %s/%s %v, want MEDIUM parse alert", codex.Action, codex.RawAction, codex.Findings)
	}
	g.api.scannerCfg.Guardrail.Connector = "copilot"
	agent := g.api.evaluateAgentHook(ctx, agentHookRequest{
		ConnectorName: "copilot", HookEventName: "preToolUse", ToolName: "bash", CWD: g.proj,
		ToolArgs: []byte(`{"command":"cat notes.txt"}`),
	})
	if agent.RawAction == "block" || agent.Severity != "MEDIUM" ||
		!slices.ContainsFunc(agent.Findings, func(s string) bool { return strings.HasPrefix(s, parseFailureRuleID+":") }) {
		t.Errorf("agent unfinished claim: %s/%s %v, want MEDIUM parse alert", agent.Action, agent.RawAction, agent.Findings)
	}
}

func TestGatewayReusesManagedHookTreeWalk(t *testing.T) {
	g := newGAP1055Tree(t)
	g.inStrictTier(t)
	link := filepath.Join(g.proj, "lnk-held")
	old := assetfacts.ShareGate
	t.Cleanup(func() { assetfacts.ShareGate = old })
	reads := 0
	assetfacts.ShareGate = func(path string) bool {
		if path == link {
			reads++
		}
		return true
	}
	ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{
		SkillWalksHome: g.home, SkillWalksDigest: assetfacts.SkillWalkCallDigest("Bash", bash("grep -R hello ."), g.home, g.proj),
		SkillLinksUnmodeled: []string{g.held},
	})
	decision, matched, unmodeled := g.api.skillFolderRefsDecision(ctx, g.api.scannerCfg,
		"claudecode", "PreToolUse", g.proj, "Bash", bash("grep -R hello ."))
	if matched || !unmodeled || reads != 0 {
		t.Errorf("reused hook walk: matched=%t unmodeled=%t action=%s link reads=%d", matched, unmodeled, decision.Action, reads)
	}
	if blocked, matched := g.api.skillLinksUnprovenDecision(ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", unmodeled); !matched || blocked.Action != "block" {
		t.Errorf("reused hook walk unresolved claim: matched=%t action=%s", matched, blocked.Action)
	}
	reads = 0
	mismatched := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{
		SkillWalksHome: g.home, SkillWalksDigest: assetfacts.SkillWalkCallDigest("Bash", bash("cat notes.txt"), g.home, g.proj),
	})
	g.api.skillFolderRefsDecision(mismatched, g.api.scannerCfg,
		"claudecode", "PreToolUse", g.proj, "Bash", bash("grep -R hello ."))
	if reads == 0 {
		t.Error("a mismatched hook walk marker skipped the gateway walk")
	}
	assetfacts.ShareGate = old
}

// The standalone hook's claims are judged the same way, in a managed
// deployment too: a walk bound with no link is the alert-only answer, one
// that met a link is the links-unproven block with the local-limit reason,
// and a share that did not answer keeps its own reason.
func TestGAP1055ClaimedWalkBoundInAManagedDeployment(t *testing.T) {
	g := newGAP1055Tree(t)
	g.api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
	decide := func(facts assetfacts.Facts) (string, string, bool) {
		ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, facts)
		d, matched := g.api.skillLinksUnprovenDecision(ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", false)
		return d.Action, d.Reason, matched
	}
	if action, reason, matched := decide(assetfacts.Facts{SkillWalkUnfinished: true}); !matched || action != "alert" || reason != skillWalkUnfinishedTitle {
		t.Errorf("walk bound, no link: %s %q matched=%t, want the alert-only answer", action, reason, matched)
	}
	if action, reason, matched := decide(assetfacts.Facts{SkillLinksUnproven: true, SkillLinksWalkBound: true}); !matched || action != "block" || strings.Contains(reason, "network share") {
		t.Errorf("walk bound after a link: %s %q matched=%t, want the block with the local-limit reason", action, reason, matched)
	}
	if action, reason, matched := decide(assetfacts.Facts{SkillLinksUnproven: true}); !matched || action != "block" || !strings.Contains(reason, "network share") {
		t.Errorf("share unproven: %s %q matched=%t, want the block with the share reason", action, reason, matched)
	}
	verdict, kept := foldSkillWalkAlerts(&ToolInspectVerdict{Action: "allow", Severity: "NONE"},
		[]runtimeAssetDecision{{targetType: "skill", decision: skillWalkUnfinishedDecision("claudecode")}}, "PreToolUse")
	if len(kept) != 0 || verdict.Action != "alert" || verdict.Severity != "MEDIUM" || len(verdict.DetailedFindings) != 1 || verdict.DetailedFindings[0].RuleID != parseFailureRuleID {
		t.Errorf("fold: %+v kept %v, want the MEDIUM ACTION-PARSE-FAILURE alert and no asset answer", verdict, kept)
	}
	if verdict, _ := foldSkillWalkAlerts(&ToolInspectVerdict{Action: "allow", Severity: "NONE"},
		[]runtimeAssetDecision{{targetType: "skill", decision: skillWalkUnfinishedDecision("claudecode")}}, "PostToolUse"); verdict.Action != "allow" {
		t.Errorf("fold on an event that cannot block: %+v, want allow", verdict)
	}
	g.api.scannerCfg.AssetPolicy.Skill.Denied = nil
	if _, _, matched := decide(assetfacts.Facts{SkillWalkUnfinished: true}); matched {
		t.Errorf("no skill denied or held: a walk bound was answered")
	}
}

// The key file of an account home is found by the position of the home
// alone; the drive mount of MSYS and Cygwin names the same home.
func TestContextualSSHKeyHomePositionAndDriveMounts(t *testing.T) {
	for value, want := range map[string]bool{
		"/home/bob/.ssh/id_ed25519":           true,
		"/users/bob/.ssh/id_ed25519":          true,
		"c:/users/bob/.ssh/id_ed25519":        true,
		"/c/users/bob/.ssh/id_ed25519":        true,
		"/cygdrive/c/users/bob/.ssh/id_rsa":   true,
		"/home/bob/x/.ssh/id_ed25519":         false,
		"/work/repo/users/bob/.ssh/id_rsa":    false,
		"/home/.ssh/id_rsa":                   false,
		"/c/users/bob/projects/.ssh/id_rsa":   false,
		"/cygdrive/c/users/bob/x/.ssh/id_rsa": false,
	} {
		cmd := "cat " + value
		input := actionfacts.Input{Tool: "Bash", Command: cmd, CWD: "/work", ActiveHome: "/home/alice", DialectHint: actionfacts.DialectPOSIX}
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input: input, LegacyText: cmd, Connector: "claudecode", EnforcementCapable: true,
		})
		got := findingWithID(findings, "PATH-SSH-KEY") != nil
		if got != want {
			t.Errorf("%s: an account key = %t, want %t (findings=%v)", value, got, want, FindingStrings(findings))
		}
	}
	for value, want := range map[string]string{"/c": "c:/", "/c/x": "c:/x", "/cygdrive/d/y": "d:/y", "/x1": "", "/home/u": ""} {
		got, ok := msysDriveMountAsDrivePath(value)
		if ok != (want != "") || got != want {
			t.Errorf("%s: drive path %q (%t), want %q", value, got, ok, want)
		}
	}
}
