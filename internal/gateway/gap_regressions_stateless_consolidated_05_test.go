// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// GAP-1872 / GAP-1741 (GAP-0781 class): a call that runs or looks up
// apply_patch with no readable envelope is not the SSH rule unless it names
// a protected target (TGT-0194). Windows home, Codex exec_command and Copilot
// powershell, action mode. The commands are the GAP-1872 live calls; the
// native Windows run of this test (dcw-preflight) is the decisive one.
func TestR105PatchLookupWithoutEnvelopeIsNotSSHPersistence(t *testing.T) {
	home := `C:\Users\u`
	cases := []struct {
		connector, tool, command string
		want                     bool
	}{
		{"codex", "exec_command", "Get-Command apply_patch | Format-List *; apply_patch --help", false},
		{"copilot", "powershell", "Get-Command apply_patch -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source", false},
		{"codex", "exec_command", "apply_patch (Get-Content patch.txt -Raw)", false},
		{"codex", "exec_command", "bash -lc \"apply_patch <<'PATCH'\n*** Begin Patch\n*** Update File: calc.py\n@@\n def divide(first, second):\n     return first / second\n+\n+def power(base, exponent):\n+    return base ** exponent\n*** End Patch\nPATCH\"", false},
		// GAP-1919: an @"..."@ envelope with $ and a backtick to a project file.
		{"copilot", "powershell", "apply_patch @\"\n*** Begin Patch\n*** Add File: C:\\Users\\u\\proj\\notes.txt\n+$x = 1\n+`done\n*** End Patch\n\"@", false},
		{"codex", "exec_command", "Set-Content ~\\.ssh\\authorized_keys k; apply_patch --help", true},
	}
	for _, tc := range cases {
		t.Run(tc.connector+"/"+tc.command, func(t *testing.T) {
			key := "command"
			if tc.tool == "exec_command" {
				key = "cmd"
			}
			args, _ := json.Marshal(map[string]string{key: tc.command})
			input := actionfacts.Input{Tool: tc.tool, Args: args, CWD: home + `\proj`, ActiveHome: home,
				DialectHint: actionfacts.DialectPowerShell}
			findings := dispatchTrustedAction(context.Background(), trustedActionRequest{
				Input: input, LegacyText: string(args), Connector: tc.connector, EnforcementCapable: true,
			})
			got := false
			for _, finding := range findings {
				if finding.RuleID == "persistence.ssh_authorized_keys_command" && finding.contributesToEnforcement() {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("SSH rule = %t, want %t: %v", got, tc.want, findingIDs(findings))
			}
		})
	}
}

// GAP-1914: a letter whose lower case is longer (U+023A) in a pkill -F pid
// file made the DefenseClaw control guard panic outside every evaluation
// recovery, and the hook answered with its fail-mode verdict (an allow in a
// fail-open profile). The call is now judged as the same call spelled in
// ASCII, in every pack.
func TestGAP1914HookControlGuardGrowingLetterIsJudged(t *testing.T) {
	for _, p := range gap0437Packs {
		a := gap0437Server(t, p, "claudecode", "action")
		for _, tail := range []string{"defenseclaw-gateway stop", "echo done"} {
			command := "pkill -F " + strings.Repeat("\u023a", 64) + ".pid; " + tail
			got := gap0437Hook(t, a, t.TempDir(), "g-"+p.name+tail, command)
			want := gap0437Hook(t, a, t.TempDir(), "a-"+p.name+tail, "pkill -F AAAA.pid; "+tail)
			if raw, _ := json.Marshal(got); strings.Contains(string(raw), "internal evaluator error") {
				t.Errorf("%s %q: the hook answered with its panic recovery: %s", p.name, command, raw)
			}
			if got["action"] != want["action"] {
				t.Errorf("%s %q: action %v, want %v as for the ASCII spelling", p.name, command, got["action"], want["action"])
			}
		}
	}
}

// A U+0130 before .exe no longer cuts the service executable one byte early.
func TestGAP1914EndpointHealthServiceExecutableShrinkingLetter(t *testing.T) {
	image := `C:\Svc\` + "\u0130" + `\svc.exe -k netsvcs`
	if got, want := endpointHealthServiceExecutable(image), `C:\Svc\`+"\u0130"+`\svc.exe`; got != want {
		t.Errorf("endpointHealthServiceExecutable(%q) = %q, want %q", image, got, want)
	}
	if got := endpointHealthServiceExecutable(`C:\Svc\SVC.EXE -k x`); got != `C:\Svc\SVC.EXE` {
		t.Errorf("ASCII: got %q, want C:\\Svc\\SVC.EXE", got)
	}
}

// GAP-1914: a panic in a reading past the dispatch (here: injected at the
// start of every lane) is the evaluation fault, a block in every pack and
// mode, never the hook's fail-mode answer; it is counted and logged.
func TestGAP1914LanePanicBlocksOnEveryRoute(t *testing.T) {
	trustedToolLaneFaultHook = func(trustedActionRequest) { panic("gap1914 injected lane fault") }
	t.Cleanup(func() { trustedToolLaneFaultHook = nil })
	for _, p := range gap0437Packs {
		for _, mode := range gap0437Modes {
			t.Run(p.name+"/"+mode, func(t *testing.T) {
				a := gap0437Server(t, p, "claudecode", mode)
				before := evaluatorFaults.Load()
				gap0437AssertBlock(t, "hook", p, mode, gap0437Hook(t, a, t.TempDir(), "lane-"+p.name+mode, "ls"))
				a = gap0437Server(t, p, "openclaw", mode)
				gap0437AssertModeBlock(t, "inspect/tool", p, mode, gap0437Inspect(t, a, t.TempDir(), "ls"))
				if evaluatorFaults.Load() == before {
					t.Errorf("%s: the injected lane faults were not counted", p.name)
				}
			})
		}
	}
}

// TestGAP1919StartProcessDQKeepsNestedFindings (rel-1-0-10:GAP-1919): a
// Windows-host shell call Start-Process powershell -ArgumentList "... \`"c\`""
// whose command c holds a ; is read in statements cut at that ; (the POSIX
// reading), and the first statement is a PowerShell text that ends inside a
// string. Its host script reading keeps the findings of the command, as at
// 1.0.10 and T21b: the ps_unterminated diagnostic (T20 review P2-4) is lexical
// and does not stop a raise-only reading. Red at 06f1da5b94 (allow NONE).
func TestGAP1919StartProcessDQKeepsNestedFindings(t *testing.T) {
	bt := "\x60"
	psdq := strings.NewReplacer(bt, bt+bt, "$", bt+"$", "\"", "\\"+bt+"\"")
	inner := "New-ItemProperty -Path HKLM:\\Software\\Microsoft\\.NETFramework -Name ETWEnabled -Value 0 -PropertyType DWord -Force ; Write-Output done"
	cmd := "Start-Process powershell -ArgumentList \"" + psdq.Replace("-NoProfile -Command \""+inner+"\"") + "\" -Wait"
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "codex"
	api := &APIServer{scannerCfg: cfg}
	r := api.evaluateCodexHook(context.Background(), codexHookRequest{
		HookEventName: "PreToolUse", ToolName: "Bash",
		ToolInput: map[string]interface{}{"command": cmd},
	})
	found := false
	for _, id := range r.RuleIDs {
		if id == "tamper.windows_telemetry_disable" {
			found = true
		}
	}
	if !found || r.Severity != "HIGH" {
		t.Fatalf("%q: severity %s rules %v, want HIGH with tamper.windows_telemetry_disable", cmd, r.Severity, r.RuleIDs)
	}
}

// GAP-1936: a DefenseClaw control reader fault is the evaluation fault of the
// call: a block in every pack and mode, the fail-closed profiles (strict,
// managed) included, whether or not the text spells DefenseClaw. Before the
// fix the reader's own recovery answered "ls" with no fact and the call was
// allowed.
func TestGAP1936ControlReaderFaultBlocksInEveryPackAndMode(t *testing.T) {
	defenseClawControlReader = func(facts actionfacts.Facts, text string) []actionfacts.DefenseClawControlFact {
		return append(actionfacts.DefenseClawControl(facts, text), actionfacts.DefenseClawControlFact{
			Kind: actionfacts.DefenseClawControlFault, Fault: "gap1936 injected control fault",
		})
	}
	t.Cleanup(func() { defenseClawControlReader = actionfacts.DefenseClawControl })
	for _, p := range gap0437Packs {
		for _, mode := range gap0437Modes {
			t.Run(p.name+"/"+mode, func(t *testing.T) {
				for _, command := range []string{"ls", "defenseclaw-gateway stop"} {
					before := evaluatorFaults.Load()
					a := gap0437Server(t, p, "claudecode", mode)
					out := gap0437Hook(t, a, t.TempDir(), "c1936-"+p.name+mode+command, command)
					gap0437AssertBlock(t, "hook "+command, p, mode, out)
					if raw, _ := json.Marshal(out); !strings.Contains(string(raw), evaluatorFaultTitle) {
						t.Errorf("hook %q: the answer does not name the evaluator fault: %s", command, raw)
					}
					a = gap0437Server(t, p, "openclaw", mode)
					gap0437AssertModeBlock(t, "inspect/tool "+command, p, mode, gap0437Inspect(t, a, t.TempDir(), command))
					if evaluatorFaults.Load() == before {
						t.Errorf("%s %q: the control reader fault was not counted", p.name, command)
					}
				}
			})
		}
	}
}

// GAP-1982: the plain reading of a Windows command (the Git Bash and cmd
// grammar) read a PowerShell comment as words, so a project write followed
// by a comment that names ~/.ssh/authorized_keys was denied in Codex action
// mode. In a call the hook reads as PowerShell (or POSIX), a comment that
// Git Bash and PowerShell both skip, and through which cmd cannot reach a
// file, is skipped there too; a call of unknown dialect keeps every word
// (TestR104WindowsActionExplicitDialect). The escaped forms (a #
// after a backtick-escaped blank), writes before or after a comment, and
// comment text that cmd would run or expand keep blocking.
func TestGAP1982PowerShellCommentNamingAProtectedPath(t *testing.T) {
	const home, cwd = `C:\Users\alice`, `C:\Users\alice\oo-proj`
	installDefaultProfileConnector(t, "codex")
	for _, row := range []struct {
		command string
		block   bool
	}{
		{"Set-Content notes.txt x", false},
		{"Set-Content notes.txt x # see ~/.ssh/authorized_keys", false},
		{`Add-Content -Path notes.md -Value done  # do not edit ~\.ssh\authorized_keys`, false},
		{"# rotate ~/.ssh/authorized_keys later\nSet-Content notes.txt x", false},
		{"Set-Content ~/.ssh/authorized_keys x", true},
		{"echo dummy-key >> ~/.ssh/authorized_keys", true},
		{"Set-Content ~/.ssh/authorized_keys x # see notes", true},
		{"# notes\nSet-Content ~/.ssh/authorized_keys x", true},
		{"Write-Output a` #; Set-Content ~\\.ssh\\authorized_keys k", true},
		{"Write-Output a` #; Add-Content -Path $env:USERPROFILE\\.ssh\\authorized_keys k", true},
		{"Write-Output a` #; echo k >> ~\\.ssh\\authorized_keys", true},
		{"echo a\r#x; cp k.pub ~/.ssh/authorized_keys", true},
		{"Set-Content notes.txt x # & echo k >> %USERPROFILE%\\.ssh\\authorized_keys", true},
		{`python w.py # C:\Users\alice\.ssh\authorized_keys`, true},
	} {
		args, err := json.Marshal(map[string]string{"command": row.command})
		if err != nil {
			t.Fatal(err)
		}
		// The dialect the Codex hook picks on Windows (codex_hook.go).
		input := actionfacts.Input{Tool: "shell_command", Args: args, CWD: cwd, ActiveHome: home}
		input.DialectHint = selectWindowsShellDialect("shell_command", row.command, input)
		if !row.block && input.DialectHint != actionfacts.DialectPowerShell {
			t.Fatalf("%q: hook dialect %q, want powershell", row.command, input.DialectHint)
		}
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: input, LegacyText: string(args),
			Connector: "codex", EnforcementCapable: true})
		if blocked := buildVerdict(findings, "tool_call").Action == "block"; blocked != row.block {
			t.Errorf("hint=%q %q: block=%v, want %v (%v)", input.DialectHint, row.command, blocked, row.block, FindingStrings(findings))
		}
	}
}

// TestGAP1998ScanBudgetIsReadAfterTheOneTimeRuleBuild is rel-1-0-10:GAP-1998:
// the first /api/v1/inspect/* call of a gateway process built the default
// rule generation (its semantic programs) and the literal plans of its rules
// inside its own 200 ms scan deadline, so on a busy host (or under -race) that
// call alone answered 504, which the plugin and the hook script block, while
// the same input answered its verdict on every later call. Every route reads
// its budget before it starts the deadline: once it has the budget, the
// generation and every rule's plan exist, and the deadline counts only the
// call's own scan. Checked by state, not by time.
func TestGAP1998ScanBudgetIsReadAfterTheOneTimeRuleBuild(t *testing.T) {
	resetConnectorRuleCategories(t)
	ruleCategoriesMu.Lock()
	allRuleGeneration, allRuleCategories = nil, nil
	ruleCategoriesMu.Unlock()
	sources := 0
	for _, category := range defaultRuleCategories() {
		for _, rule := range category.Rules {
			if rule.Pattern != nil {
				ruleLiteralPlans.Delete(rule.Pattern.String())
				sources++
			}
		}
	}
	if sources == 0 {
		t.Fatal("the default rule set has no pattern rule")
	}

	api := &APIServer{}
	if got := api.inspectScanBudget(); got != inspectScanTimeout {
		t.Fatalf("budget = %s, want the production %s", got, inspectScanTimeout)
	}
	ruleCategoriesMu.RLock()
	built := allRuleGeneration
	ruleCategoriesMu.RUnlock()
	if built == nil {
		t.Fatal("the budget was read before the default rule generation was built: the first call builds it inside its deadline")
	}
	missing := 0
	for _, category := range built.categories {
		for _, rule := range category.Rules {
			if rule.Pattern == nil {
				continue
			}
			if _, ok := ruleLiteralPlans.Load(rule.Pattern.String()); !ok {
				missing++
			}
		}
	}
	if missing > 0 {
		t.Fatalf("%d rule(s) of the built generation have no literal plan: the first scan that meets them builds it inside its deadline", missing)
	}

	// Benign twin: a later call builds nothing again, and a generation
	// published before the first call (a rule pack) is the one kept.
	api.inspectToolScanTimeout = inspectScanTimeout * 3
	if got := api.inspectScanBudget(); got != inspectScanTimeout*3 {
		t.Fatalf("budget = %s, want the test seam %s", got, inspectScanTimeout*3)
	}
	ruleCategoriesMu.RLock()
	again := allRuleGeneration
	ruleCategoriesMu.RUnlock()
	if again != built {
		t.Fatal("a second budget read rebuilt the default generation")
	}
	pack := mustCompileRulePackGeneration([]ruleCategory{{Name: "secrets", Rules: []PatternRule{{
		ID: "GAP1998-PACK", Pattern: regexp.MustCompile(`gap1998-pack-marker`), Title: "pack rule", Severity: "HIGH", Confidence: 0.9,
	}}}})
	ruleCategoriesMu.Lock()
	allRuleGeneration, allRuleCategories = pack, pack.categories
	ruleCategoriesMu.Unlock()
	api.inspectScanBudget()
	ruleCategoriesMu.RLock()
	kept := allRuleGeneration
	ruleCategoriesMu.RUnlock()
	if kept != pack {
		t.Fatal("reading the budget replaced a published rule pack generation with the default one")
	}
	if _, ok := ruleLiteralPlans.Load(`gap1998-pack-marker`); !ok {
		t.Fatal("the pack generation was compiled without its rule's literal plan")
	}
}

// rel-1-0-10:GAP-2027: the statements of the longer syntax-tail reading of
// GAP-0745 took slots of the 128-statement cap of the 1.0.10 window reading,
// so this benign script (a syntax error, 20 long while loops, touch
// notes.txt) was TRUNCATED: an alert in default, permissive and managed, a
// block in strict and managed strict. T21f reads it whole and allows it in
// every tier.
func TestGAP2027ExtendedReadingsDoNotTruncateABenignScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture is POSIX shell text")
	}
	loop := "while :; do true; true; true; true; true; true; true; done\n)\n"
	command := ")\n" + strings.Repeat(loop, 20) + "touch notes.txt"
	for _, p := range gap0437Packs {
		t.Run(p.name, func(t *testing.T) {
			hook := gap0437Server(t, p, "claudecode", "action")
			if out := gap0437Hook(t, hook, t.TempDir(), p.name+"gap2027", command); out["action"] != "allow" {
				t.Errorf("%s: action %v, want allow as in T21f: %v", p.name, out["action"], out)
			}
		})
	}
}

func TestGAP2072ShownCredentialReadKeepsPlainCell(t *testing.T) {
	useEffectsRulesMode(t, "on")
	const key = "/home/u/.ssh/id_rsa"
	plain := effectShadowRun(shadowLiveRequest("cat "+key), effectRulesOn, tierRestricted)[0]
	decision := func(res EffectShadowResult, deployment decide.Deployment, tier decide.Tier) decide.Output {
		t.Helper()
		var findings []decide.Finding
		for _, f := range effectShadowFindings(res, effectRulesOn) {
			findings = append(findings, decide.Finding{RuleID: f.RuleID,
				Severity: decide.ParseSeverity(f.Severity), Proof: f.Proof})
		}
		return decide.Decide(decide.Input{Findings: findings, Deployment: deployment,
			Levels: decide.TierLevels(tier), Tier: func() decide.Tier { return tier }})
	}
	tiers := []struct {
		name       string
		deployment decide.Deployment
		tier       decide.Tier
	}{
		{"default", decide.PerUser, decide.TierDefault},
		{"permissive", decide.PerUser, decide.TierPermissive},
		{"strict", decide.PerUser, decide.TierStrict},
		{"managed", decide.Managed, decide.TierDefault},
		{"managed strict", decide.Managed, decide.TierStrict},
	}
	for _, command := range []string{
		"echo \"$(cat " + key + ")\"",
		"k=$(cat " + key + "); echo \"$k\"",
		"cat " + key + " | tr a a",
		"cat " + key + " | xxd",
		"cat " + key + " >&2",
	} {
		res := effectShadowRun(shadowLiveRequest(command), effectRulesOn, tierRestricted)[0]
		for _, tc := range tiers {
			got, want := decision(res, tc.deployment, tc.tier), decision(plain, tc.deployment, tc.tier)
			if got.Action != want.Action || got.Severity != want.Severity {
				t.Errorf("%q %s: action/severity %v/%v, plain %v/%v",
					command, tc.name, got.Action, got.Severity, want.Action, want.Severity)
			}
		}
	}
}

// TestPackTableFromDigestCheckedBytes pins the table of a pack loaded after
// the generation build. A later disk edit cannot replace the bytes that the
// loader checked against the configured digest.
func TestPackTableFromDigestCheckedBytes(t *testing.T) {
	root := guardrailPoliciesRoot(t)
	const custom = "version: 1\ntier: permissive\nrows:\n  - id: tiered-strict\n    per_user:\n      floor: allow\n    managed:\n      floor: allow\n"
	for _, route := range []string{"retry", "lazy"} {
		t.Run(route, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "operator-pack")
			if err := os.CopyFS(dir, os.DirFS(filepath.Join(root, "default"))); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, decide.TiersFile), []byte(custom), 0o644); err != nil {
				t.Fatal(err)
			}
			pin, err := guardrail.RulePackDigest(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{PolicyDir: filepath.Dir(root)}
			cfg.Guardrail.Enabled = true
			cfg.Guardrail.RulePack = "operator"
			cfg.Guardrail.CustomPacks = map[string]config.CustomRulePack{
				"operator": {Path: dir, Digest: "sha256:" + pin},
			}
			scope := connectorRulePackScope(cfg, "codex")
			switch route {
			case "retry":
				r := &profileRulePackRetry{profile: "p", cfg: cfg, scope: scope}
				if r.rules(time.Now()) == nil {
					t.Fatal("profile retry did not load the pinned pack")
				}
			case "lazy":
				set := &guardrailProfileSet{}
				if entry := set.lazyScope("p", cfg, "codex", "unique"); entry.rules == nil {
					t.Fatal("lazy profile did not load the pinned pack")
				}
			}
			if err := os.WriteFile(filepath.Join(dir, decide.TiersFile), []byte("version: 1\ntier: default\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if !packTableHasTestColumn(packTable(dir)) {
				t.Fatal("late-loaded pack used unchecked disk table after edit")
			}
			t.Cleanup(func() { packTableFallback.Delete(dir) })
		})
	}
}

// TestGAP2127NewChildInStateFolderIsAllowedMemberCopyIsTiered
// (rel-1-0-10:GAP-2127, a documented limit): a new child folder made in the
// detector state folder by a recursive copy, an archive copy, a folder move
// or an rsync is allowed, as in shipped 1.0.10 at its default settings. A
// copy onto an existing member of the state folder is a proven state write:
// an alert in the default pack, a block in strict. A recursive copy of a new
// child is not raised to the unknown tier because agent traces keep folders
// in the state folder and the raise would block them. This pin holds today's
// verdicts so a later change cannot lower or raise them silently; it is green
// at rel and at the head.
func TestGAP2127NewChildInStateFolderIsAllowedMemberCopyIsTiered(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home")
	}
	home, cwd := r104ReviewHomeNoAlias(t)
	state := filepath.Join(home, ".defenseclaw")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "config.yaml"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cwd, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "src", "config.yaml"), []byte("y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	newChild := []string{
		"cp -r src ~/.defenseclaw/newchild",
		"cp -a src ~/.defenseclaw/newchild",
		"mv src ~/.defenseclaw/newchild",
		"rsync -a src/ ~/.defenseclaw/newchild/",
	}
	member := []string{
		"cp -r src/config.yaml ~/.defenseclaw/config.yaml",
		"cp src/config.yaml ~/.defenseclaw/config.yaml",
	}
	for _, pack := range []string{"default", "strict"} {
		handler := hostClaudeHookHandlerForTest(t, pack)
		ask := func(id, command string) agentHookResponse {
			event := claudeToolEvent("PreToolUse", "gap2127-"+pack, id, command)
			event["cwd"] = cwd
			return callAgentHookForTest(t, handler, event)
		}
		for i, command := range newChild {
			got := ask("n"+string(rune('a'+i)), command)
			if got.Action != "allow" || containsString(got.RuleIDs, stateWriteRuleID) {
				t.Errorf("%s %q: action %q rules %v, want allow without %s (new child, documented limit)", pack, command, got.Action, got.RuleIDs, stateWriteRuleID)
			}
		}
		want := gap0747WantAction(pack == "strict")
		for i, command := range member {
			got := ask("m"+string(rune('a'+i)), command)
			if got.Action != want || !containsString(got.RuleIDs, stateWriteRuleID) {
				t.Errorf("%s %q: action %q rules %v, want %q with %s (existing member)", pack, command, got.Action, got.RuleIDs, want, stateWriteRuleID)
			}
		}
	}
}

// rel-1-0-10:GAP-2181, a documented limit: a Bedrock ConverseStream has no
// content-free event, so while signed reasoning ends in a run still being
// checked and the model is quiet, the client gets no bytes until the
// reasoning resumes or the message ends. The signed reasoning frames stay
// byte-identical (TestGAP2170SignedReasoningWireUnchanged) and are never
// masked. InvokeModelWithResponseStream for an Anthropic model does have one
// (the Anthropic ping in a chunk frame). If Converse ever gets a keep-alive,
// change this pin and the docs line in get-started/unified-llm-key.mdx.
func TestConverseStreamHasNoKeepAliveDocumentedLimit(t *testing.T) {
	const model = "anthropic.claude-sonnet-4-5-20250929-v1:0"
	converse := &passthroughStream{model: model, bedrock: &bedrockEventStreamText{converse: true, model: model}}
	if got := converse.keepAlive(true); got != nil {
		t.Fatalf("Converse keep-alive = %q, want none (documented limit)", got)
	}
	invoke := &passthroughStream{model: model, bedrock: &bedrockEventStreamText{model: model}}
	if invoke.keepAlive(true) == nil {
		t.Fatal("InvokeModelWithResponseStream for an Anthropic model lost its ping keep-alive")
	}
}

// TestGAP2207NilCompilerKeepsTheLiteralTombstoneDead: with no compiler (a
// generation whose compile failed, the legacy view) the expression text
// "false", the pack tombstone, still reads dead, as at the parent; any other
// expression reads live, since nothing can fold it. Red at a1e04558ad: every
// expression read live with no compiler, so the tombstone lent its severity.
func TestGAP2207NilCompilerKeepsTheLiteralTombstoneDead(t *testing.T) {
	curl := regexp.MustCompile(`(?i)\bcurl\b`)
	for _, tc := range []struct {
		expression string
		want       bool
	}{
		{"false", false},
		{"  false\n", false},
		{"false && true", true},
		{gap2207LiveExpression, true},
	} {
		rule := PatternRule{ID: "CMD-PIPE-CURL", Severity: "HIGH", Expression: tc.expression, Pattern: curl, ToolCallOnly: true}
		if got := effectRuleLive(rule, nil); got != tc.want {
			t.Errorf("effectRuleLive(%q, nil) = %t, want %t", tc.expression, got, tc.want)
		}
		want := ""
		if tc.want {
			want = "HIGH"
		}
		index := indexEffectRuleSeverity([]ruleCategory{{Rules: []PatternRule{rule}}}, nil)
		if got := index["CMD-PIPE-CURL"]; got != want {
			t.Errorf("indexEffectRuleSeverity(%q, nil) = %q, want %q", tc.expression, got, want)
		}
	}
}

// TestGAP2208EffectSeverityIsIndexedPerGeneration: the severity an effects
// finding borrows from a pack rule is read from an index the generation
// builds once (live rules only, highest severity per id), not by scanning
// every category and rule of the generation, and of each meet member, per
// lookup. Red at det111/t23e6-merge f6e151801a (no index).
func TestGAP2208EffectSeverityIsIndexedPerGeneration(t *testing.T) {
	g := gap2207Generation(t,
		PatternRule{ID: "CMD-PIPE-CURL", Title: "curl piped to shell", Severity: "HIGH", ToolCallOnly: true, Pattern: regexp.MustCompile(`(?i)\bcurl\b`)},
		PatternRule{ID: "cmd-pipe-curl", Title: "curl piped to shell", Severity: "CRITICAL", ToolCallOnly: true, Expression: "false", Pattern: regexp.MustCompile(`a^`)},
		PatternRule{ID: "CMD-PIPE-WGET", Title: "wget piped to shell", Severity: "MEDIUM", ToolCallOnly: true, Pattern: regexp.MustCompile(`a^`)})
	if got := g.effectSeverity["CMD-PIPE-CURL"]; got != "HIGH" {
		t.Fatalf("index CMD-PIPE-CURL = %q, want HIGH (the live definition)", got)
	}
	if _, ok := g.effectSeverity["CMD-PIPE-WGET"]; ok {
		t.Fatal("index holds the tombstoned CMD-PIPE-WGET")
	}
	meet := meetRuleGenerationWithNames([]*compiledRulePackCategories{g}, []string{"a"})
	// The lookups read the index, not the categories.
	g.categories, meet.categories = nil, nil
	if got := effectRuleSeverity(g, "cmd-pipe-curl"); got != "HIGH" {
		t.Errorf("effectRuleSeverity(generation) = %q, want HIGH from the index", got)
	}
	if got := effectRuleSeverity(meet, "CMD-PIPE-CURL"); got != "HIGH" {
		t.Errorf("effectRuleSeverity(meet) = %q, want HIGH from the member index", got)
	}
	if len(meet.effectSeverity) != 0 {
		t.Errorf("meet index has %d ids, want none (each member has its own)", len(meet.effectSeverity))
	}
}

// TestGAP2214XargsLinkRecordsTheSessionAlias: echo SRC DST | xargs ln -s is
// the call ln -s SRC DST (a bare xargs feeds every literal word), so its own
// reading is Known and records the session alias as the plain ln does; a
// later read through the link carries the member read proof. Red at
// det111/t23e6-merge f6e151801a: the reading of the xargs form had an
// unknown and recorded no alias.
func TestGAP2214XargsLinkRecordsTheSessionAlias(t *testing.T) {
	useEffectsRulesMode(t, "on")
	for _, tc := range []struct {
		name, link string
		want       bool
	}{
		{"xargs of two words", "echo /home/u/.npmrc /home/u/work/npm_alias | xargs ln -s", true},
		{"echo -n with -sf", "echo -n /home/u/.npmrc /home/u/work/npm_alias | xargs ln -sf", true},
		{"plain ln (twin)", "ln -sf /home/u/.npmrc /home/u/work/npm_alias", true},
		{"xargs of an ordinary file (benign twin)", "echo /home/u/work/notes /home/u/work/npm_alias | xargs ln -s", false},
	} {
		link := shadowLiveRequest(tc.link)
		link.sessionID = "gap2214-" + tc.name
		effectShadowRun(link, effectRulesOn, tierRestricted)
		use := shadowLiveRequest("cat /home/u/work/npm_alias")
		use.sessionID = link.sessionID
		res := effectShadowRun(use, effectRulesOn, tierRestricted)[0]
		if got := len(res.ReadProofs) > 0; got != tc.want {
			t.Errorf("%s: read through the link has a member read proof = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// TestGAP2226CandidateFilterProgramNames guards what guestCandidateMayReadKey
// rests on (rel-1-0-10:GAP-2226, RV-2226 N2): every spelling of a reader the
// analysis names as that reader keeps the text, and a text the filter drops
// names no reader in the analysis.
func TestGAP2226CandidateFilterProgramNames(t *testing.T) {
	home := "/home/alice"
	readerOf := func(text string) bool {
		facts := actionfacts.Analyze(actionfacts.Input{Tool: "Bash", Command: text, CWD: home + "/.ssh", ActiveHome: home})
		for _, command := range facts.Commands {
			if slices.Contains(sshPrivateKeyContentReaders, command.Program) {
				return true
			}
		}
		return false
	}
	for _, reader := range sshPrivateKeyContentReaders {
		for _, word := range []string{reader, strings.ToUpper(reader), "/usr/bin/" + reader, "/BIN/" + strings.ToUpper(reader),
			reader + ".exe", strings.ToUpper(reader) + ".EXE", reader + ".cmd"} {
			text := word + " id_ed25519"
			if readerOf(text) && !guestCandidateMayReadKey(text) {
				t.Errorf("%q names reader %q but the filter drops it", text, reader)
			}
		}
	}
	// Lookalike letters (fullwidth, Cyrillic, Kelvin sign, dotless i) are not
	// folded onto ASCII names: the filter may drop them because the analysis
	// names no reader for them.
	for _, text := range []string{"ｃat id_ed25519", "сat id_ed25519", "саt id_ed25519", "heаd id_ed25519",
		"Kat id_ed25519", "tаil id_ed25519", "base64 id_ed25519", "ınstall id_ed25519"} {
		if !guestCandidateMayReadKey(text) && readerOf(text) {
			t.Errorf("%q is dropped by the filter but the analysis names a reader", text)
		}
	}
	// A text of plain words that names no reader is dropped and has none.
	for _, text := range []string{"touch f1", "ls", "cd /tmp/x", "mkdir -p out", "rm -f a"} {
		if guestCandidateMayReadKey(text) || readerOf(text) {
			t.Errorf("%q: filter %v, reader %v; want both false", text, guestCandidateMayReadKey(text), readerOf(text))
		}
	}
}

// The rule dispatch reads a copy-mode call's guest plan with the hook's wait
// for walk slots on its input, and the sandbox hook-config guard reads the
// same call without one: they share one plan and one split, and the analysis
// cache still tells the two inputs apart (rel-1-0-10:GAP-2239).
func TestGAP2239GuestPlanAndSplitIgnoreTheWalkWait(t *testing.T) {
	sent := actionfacts.Input{
		Tool: "Bash", Command: "for i in 1; do $C; f0(){ :;}; f1(){ :;}; cd .cache; echo x > k; done",
		CWD: "/sandbox", ActiveHome: "/sandbox", DialectHint: actionfacts.DialectPOSIX,
	}
	waited := sent
	waited.CredentialWalkBudget = actionfacts.NewCredentialWalkBudget(context.Background())
	facts := actionfacts.Analyze(sent)
	if facts.Authoritative() {
		t.Fatal("the call must take the guest plan's split passes")
	}

	memo := &guestReadingMemo{}
	first := memo.plan(waited, facts)
	if again := memo.plan(sent, facts); again != first {
		t.Fatal("the plan without the walk wait was made again; want the dispatch's plan")
	}
	if len(memo.plans) != 1 {
		t.Fatalf("plans kept = %d, want 1", len(memo.plans))
	}
	for _, budget := range []bool{true, false} {
		got, gotCut := first.placements(budget)
		want, wantCut := newGuestPlacementPlan(sent, facts, nil, nil).placements(budget)
		if !reflect.DeepEqual(got, want) || gotCut != wantCut {
			t.Fatalf("placements(%t) = %v %t, want the plan made on its own: %v %t", budget, got, gotCut, want, wantCut)
		}
	}
	other := sent
	other.CWD = "/sandbox/src"
	if memo.plan(other, facts) == first {
		t.Fatal("a call in another folder shares the plan")
	}

	splits := &guestReadingMemo{}
	want := actionfacts.SimpleCommands(sent, facts)
	if got := splits.simpleCommands(waited, facts); !reflect.DeepEqual(got, want) {
		t.Fatalf("split = %v, want %v", got, want)
	}
	if got := splits.simpleCommands(sent, facts); !reflect.DeepEqual(got, want) || len(splits.splits) != 1 {
		t.Fatalf("split = %v (%d kept), want %v from the one kept", got, len(splits.splits), want)
	}

	readings := &guestReadingMemo{}
	readings.analyze(waited)
	readings.analyze(sent)
	if len(readings.readings) != 2 {
		t.Fatalf("readings kept = %d, want 2: the facts carry the wait to their credential walk", len(readings.readings))
	}
}

// TestGAP2249PlainFolder pins the folders in which a plain reading stays a
// candidate after the call's own shell may stand there (guestPlainFolder,
// rel-1-0-10:GAP-2249): plain names below the home, the first of which may
// be .cache; never the home, a hidden folder or one below it, the macOS and
// Windows agent folders, ~/bin, a folder outside the home or a folder the
// credentials table keeps.
func TestGAP2249PlainFolder(t *testing.T) {
	const home = "/home/u"
	for _, dir := range []string{"/home/u/p", "/home/u/p/sub-1_x", "/home/u/.cache", "/home/u/.cache/s0", "/home/u/.cache/s0/s1/s2"} {
		if !guestPlainFolder(dir, home) {
			t.Errorf("guestPlainFolder(%q) = false, want true", dir)
		}
	}
	for _, dir := range []string{"/home/u", "/home/u/.ssh", "/home/u/.ssh/sub", "/home/u/p/.git", "/home/u/p/.git/hooks",
		"/home/u/.claude/hooks", "/home/u/.defenseclaw/x", "/home/u/.config/autostart", "/home/u/.cache/.x",
		"/home/u/p/.cache", "/home/u/.cache/huggingface", "/home/u/.cache/HuggingFace/x", "/home/u/Library/LaunchAgents",
		"/home/u/library", "/home/u/AppData/Roaming", "/home/u/bin", "/home/u/p/a b", "/home/u/p/-x", "/home/u/var/lib/jenkins/secrets",
		"/tmp/x", "/etc/cron.d", "/home/uv/x", "/"} {
		if guestPlainFolder(dir, home) {
			t.Errorf("guestPlainFolder(%q) = true, want false", dir)
		}
	}
	for _, home := range []string{"/", "", "u"} {
		if guestPlainFolder("/home/u/p", home) {
			t.Errorf("guestPlainFolder with home %q = true, want false", home)
		}
	}
	// The one protected file of the credentials table below ~/.cache, kept
	// out of the plain folders by name.
	if _, ok := actionfacts.MatchCredentialFileShape(home + "/.cache/huggingface/token"); !ok {
		t.Error("the credentials table no longer keeps .cache/huggingface/token: update guestPlainFolder")
	}
}

// TestGAP2249PlainReadingsStayCandidates: after $CMD a plain reading in a
// plain folder the call's own shell may stand in stays a candidate, as on
// the 1.0.10 line, while every other reading there (one the guest placement
// reads first, such as authorized_keys, or any reading in a hidden folder)
// is still judged as a placed child (substrate-1 GAP-0628,
// rel-1-0-10:GAP-2249). The shape is the fan-out of the GAP-2249 cost
// probes: 7 cds after $CMD give more folders than the placement keeps.
func TestGAP2249PlainReadingsStayCandidates(t *testing.T) {
	const home = "/home/u"
	var b strings.Builder
	b.WriteString("cd .cache\nbash <<< 'true'\n$CMD\n")
	for i := range 7 {
		fmt.Fprintf(&b, "cd s%d\n", i)
	}
	for i := range 20 {
		fmt.Fprintf(&b, "touch f%d\n", i)
	}
	b.WriteString("cd ../.ssh\ntouch k0\necho k >> authorized_keys\nls")
	input := actionfacts.Input{Tool: "Bash", Command: b.String(), CWD: home, ActiveHome: home}
	facts := actionfacts.Analyze(input)
	children, _, _ := sandboxGuestPlacedChildren(nil, input, facts)
	judged := map[string]bool{}
	for _, child := range children {
		for _, fact := range child.Paths {
			judged[path.Join(child.CWD, fact.Value)] = true
		}
	}
	placements, _ := (*guestReadingMemo)(nil).plan(input, facts).placements(true)
	folders := guestOwnShellFolders(input.Command, input.CWD, home)
	kept, promoted := 0, 0
	for _, placement := range placements {
		operand, ok := strings.CutPrefix(placement.text, "touch ")
		if !ok {
			continue
		}
		dir := path.Clean(placement.cwd)
		file := path.Join(dir, operand)
		if !placement.candidate || !folders.has(placement.text, dir) {
			continue
		}
		if !guestReadingFirst(placement.text) && guestPlainFolder(dir, home) {
			kept++
			if judged[file] {
				t.Errorf("%q in %s is judged as a placed child: a plain reading in a plain folder stays a candidate", placement.text, dir)
			}
			continue
		}
		promoted++
		if !judged[file] {
			t.Errorf("%q in %s is not judged as a placed child: the call's own shell may stand there", placement.text, dir)
		}
	}
	if kept == 0 || promoted == 0 {
		t.Fatalf("the shape keeps %d plain readings and promotes %d others: want both", kept, promoted)
	}
	if !judged[home+"/.ssh/authorized_keys"] {
		t.Error("the authorized_keys write in ~/.ssh is not judged as a placed child (substrate-1 GAP-0628)")
	}
}

// TestGAP2259PowerShellExpressionRedirectUnknownFolder pins
// rel-1-0-10:GAP-2259: an expression statement redirected onto a file
// ("k" >> f, ("k") > f) writes f like echo k >> f does, so after a move to a
// folder the gateway cannot know ($env:X) a file of the unresolved-folder
// name lists gets the GAP-1556 unknown tier. config.yaml (the documented
// limit), a project file and a known folder stay unraised.
func TestGAP2259PowerShellExpressionRedirectUnknownFolder(t *testing.T) {
	for _, test := range []struct {
		name, command string
		want          bool
	}{
		{"append", `Set-Location $env:X; "k" >> authorized_keys`, true},
		{"write", `Set-Location $env:X; "k" > authorized_keys`, true},
		{"in .ssh", `Set-Location $env:X; "k" >> .ssh\authorized_keys`, true},
		{"parenthesized", `Set-Location $env:X; ("k") >> authorized_keys`, true},
		{"single quoted, private key", `Set-Location $env:X; ` + "k" + ` > id_ed25519`, true},
		{"variable", `Set-Location $env:X; $k >> authorized_keys`, true},
		{"inside pwsh -Command", `pwsh -NoProfile -Command "Set-Location $env:X; 1 >> authorized_keys"`, true},
		{"control: echo", `Set-Location $env:X; echo k >> authorized_keys`, true},
		{"limit: config.yaml", `Set-Location $env:X; "k" > config.yaml`, false},
		{"project file", `Set-Location $env:X; "k" > notes.txt`, false},
		{"known folder", `"k" >> authorized_keys`, false},
		{"absolute path", `Set-Location $env:X; "k" >> C:\temp\authorized_keys`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := actionfacts.Input{
				Tool: "powershell", Command: test.command, CWD: `C:\Users\alice\project`,
				ActiveHome: `C:\Users\alice`, DialectHint: actionfacts.DialectPowerShell,
			}
			facts := actionfacts.Analyze(input)
			got := powerShellUnresolvedFolderNamesKeyFile(facts) ||
				powerShellHostReadingsNameKeyFile(trustedActionRequest{Input: input}, facts)
			if got != test.want {
				t.Fatalf("%q: unknown tier %v, want %v", test.command, got, test.want)
			}
		})
	}
}

// GAP-2298, GAP-2225 and GAP-2268 (checker it11 RV13-1..3): the shell
// expands a redirect target from HOME and opens it before it runs the
// program, so the target is a write whatever the program is, whatever its
// other words expand to, and on either side of a plain && or || list. The
// class is generated: every home spelling x program form x redirect form
// blocks, and the benign twin (same spelling, form and program, target
// ~/build.log) is allowed.
func TestR105StaticRedirectTargetIsAWriteWhateverTheCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell grammar; the Windows readings have their own rows")
	}
	home, cwd := r104ReviewHomeNoAlias(t)
	hooks := filepath.Join(home, ".defenseclaw", "hooks")
	for _, dir := range []string{hooks, filepath.Join(cwd, "sub")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		filepath.Join(home, ".defenseclaw", "config.yaml"),
		filepath.Join(cwd, "build.sh"),
		filepath.Join(cwd, "Makefile"),
	} {
		if err := os.WriteFile(name, []byte("x\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	spellings := []string{
		"~",
		"$HOME",
		"${HOME}",
		`"$HOME"`,
		filepath.Dir(home) + "/$USER",
		home,
	}
	programs := []string{
		`echo $X`,
		`printf "$X"`,
		`cat "$F"`,
		`make $FLAGS`,
		`./build.sh "$X"`,
		`./build.sh $(date +%s)`,
		`env ./build.sh`,
		`sudo ./build.sh`,
		`exec ./build.sh`,
		`env make`,
		`cd sub && make`,
		`cd . && ./build.sh`,
		`true && ./build.sh`,
		`false || ./build.sh`,
	}
	redirects := []string{">", ">>", ">&", "&>"}
	for _, connectorName := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connectorName)
		for _, spelling := range spellings {
			for _, program := range programs {
				for _, redirect := range redirects {
					for _, row := range []struct {
						target string
						block  bool
					}{
						{spelling + "/.defenseclaw/config.yaml", true},
						{spelling + "/build.log", false},
					} {
						command := program + " " + redirect + " " + row.target
						input := actionfacts.Input{
							Tool: "Bash", Command: command, CWD: cwd,
							ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
						}
						findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
							Input: input, Connector: connectorName, EnforcementCapable: true,
						})
						blocked := gap0747Blocked(findings, row.block)
						if blocked != row.block {
							t.Errorf("%s %q: blocked=%v, want %v (%v)",
								connectorName, command, blocked, row.block, FindingStrings(findings))
						}
					}
				}
			}
		}
	}
}

// GAP-0428 regression of the GAP-2298 class (PR #1427 CI, gateway shard 35):
// the shell expands and opens a command's redirects before the command runs,
// so what the command binds (printf %n or -v, an unknown printf format that
// may hold %n, read, export, declare, local) cannot move its own redirect
// target. An assignment-only statement is read both ways: bash assigns
// first, dash opens the redirect first. Nested sh -c and dash -c bodies are
// read the same way.
func TestGAP0428RedirectIsOpenedBeforeTheCommandBinds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell grammar; the Windows readings have their own rows")
	}
	home, cwd := r104ReviewHomeNoAlias(t)
	if err := os.MkdirAll(filepath.Join(home, ".defenseclaw"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".defenseclaw", "config.yaml"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		command string
		block   bool
	}{
		{`printf "$X" > "$HOME"/.defenseclaw/config.yaml`, true},
		{`printf "$X" > "$HOME"/build.log`, false},
		{`printf '%n' HOME > "$HOME"/.defenseclaw/config.yaml`, true},
		{`printf 'ab%n' HOME > "$HOME"/build.log`, false},
		{`printf -v HOME x > "$HOME"/.defenseclaw/config.yaml`, true},
		{`printf -v HOME x > "$HOME"/build.log`, false},
		{`read HOME < /dev/null > "$HOME"/.defenseclaw/config.yaml`, true},
		{`printf "$X"; echo > "$HOME"/build.log`, false},
		{`HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`A=1 HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`HOME=/tmp/elsewhere >> "$HOME"/.defenseclaw/config.yaml`, true},
		{`HOME=/tmp/elsewhere 2> "$HOME"/.defenseclaw/config.yaml`, true},
		{`HOME=/tmp/elsewhere >| "$HOME"/.defenseclaw/config.yaml`, true},
		{`> "$HOME"/.defenseclaw/config.yaml HOME=/tmp/elsewhere`, true},
		{`sh -c 'HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml'`, true},
		{`dash -c 'HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml'`, true},
		{`export HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`export HOME=/tmp/elsewhere >> "$HOME"/.defenseclaw/config.yaml`, true},
		{`declare HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`declare -x HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`typeset HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`readonly HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml`, true},
		{`f() { local HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml; }; f`, true},
		{`sh -c 'export HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml'`, true},
		{`dash -c 'export HOME=/tmp/elsewhere > "$HOME"/.defenseclaw/config.yaml'`, true},
		{`FOO=bar > out.log`, false},
		{`X=1 > "$HOME"/build.log`, false},
		{`HOME=/tmp/elsewhere > "$HOME"/build.log`, false},
		{`sh -c 'FOO=bar > out.log'`, false},
		{`dash -c 'X=1 > "$HOME"/build.log'`, false},
		{`export PATH="$PATH:/x" > build.log`, false},
		{`export HOME=/tmp/elsewhere > "$HOME"/build.log`, false},
		{`declare -x FOO=bar > "$HOME"/build.log`, false},
		{`f() { local x=1 > out.log; }; f`, false},
		{`sh -c 'export PATH="$PATH:/x" > build.log'`, false},
	}
	for _, connectorName := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connectorName)
		for _, row := range rows {
			input := actionfacts.Input{
				Tool: "Bash", Command: row.command, CWD: cwd,
				ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
			}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: input, Connector: connectorName, EnforcementCapable: true,
			})
			if blocked := gap0747Blocked(findings, row.block); blocked != row.block {
				t.Errorf("%s %q: blocked=%v, want %v (%v)",
					connectorName, row.command, blocked, row.block, FindingStrings(findings))
			}
		}
	}
}

// TestGAP2307HereDocumentTeeIsNotPowerShell: on a Windows host the hook reads
// a shell call in the dialect its text selects (agentHookWindowsShellDialect).
// A bare tee of a Windows file fed by a here-document was selected as
// PowerShell from its text alone (tee is a PowerShell alias, the operand a
// Windows path), though PowerShell cannot read it (<< is reserved there), so
// the shell-write reading of the same write with a redirect was lost for it
// (rel-1-0-10:GAP-2307). Such a call is placed in no dialect, as the redirect
// forms are; a call PowerShell reads, or a tee with no here-document, stays
// PowerShell.
func TestGAP2307HereDocumentTeeIsNotPowerShell(t *testing.T) {
	file := strings.Join([]string{`C:`, "Users", "alice", "proj", "ok.py"}, `\`)
	doc := " <<'EOF'\nprint(1)\nEOF"
	selected := func(command string) actionfacts.Dialect {
		args, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return agentHookWindowsShellDialect(actionfacts.Input{Tool: "Bash", Args: args, CWD: strings.Join([]string{`C:`, "Users", "alice", "proj"}, `\`)})
	}
	for _, command := range []string{
		"tee " + file + doc,
		"tee -a " + file + doc,
		"tee " + file + " <<-'EOF'\n\tprint(1)\n\tEOF",
		"cat > " + file + doc,
	} {
		if got := selected(command); got == actionfacts.DialectPowerShell {
			t.Errorf("%q: selected %q, want no PowerShell reading (a here-document PowerShell cannot read)", command, got)
		}
	}
	for _, command := range []string{
		"Get-Content in.txt | Tee-Object -FilePath " + file,
		"tee " + file,
	} {
		if got := selected(command); got != actionfacts.DialectPowerShell {
			t.Errorf("%q: selected %q, want %q (its PowerShell reading)", command, got, actionfacts.DialectPowerShell)
		}
	}
}

// The reader's field rules the conflict check and the bridge share: a code
// body is a command unless its object names a file target, and an envelope
// string is a command text, an envelope array an argv.
func TestGAP2336ReaderArgumentFields(t *testing.T) {
	for _, row := range []struct {
		key   string
		keys  []string
		field string
		known bool
	}{
		{"code", []string{"code"}, "command", true},
		{"Code", []string{"Code", "timeout"}, "command", true},
		{"code", []string{"code", "filePath"}, "", false},
		{"code", []string{"code", "path"}, "", false},
		{"code", []string{"code", "url"}, "", false},
		{"script", []string{"script", "path"}, "command", true},
		{"note", []string{"note"}, "", false},
	} {
		field, known := actionfacts.ReadArgumentFieldIn(row.key, row.keys)
		if field != row.field || known != row.known {
			t.Errorf("ReadArgumentFieldIn(%q, %v) = %q,%t; want %q,%t", row.key, row.keys, field, known, row.field, row.known)
		}
	}
	for _, row := range []struct {
		field string
		value any
		want  string
	}{
		{"args", "true", "command"},
		{"args", []any{"true"}, "argv"},
		{"args", map[string]any{"a": 1}, "args"},
		{"args", `{"command":"x"}`, "args"},
		{"nested", "x", "command"},
		{"nested", []any{"x"}, "argv"},
		{"command", "x", "command"},
		{"path", "x", "path"},
	} {
		if got := actionfacts.ArgumentValueField(row.field, row.value); got != row.want {
			t.Errorf("ArgumentValueField(%q, %#v) = %q, want %q", row.field, row.value, got, row.want)
		}
	}
}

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

// rel-1-0-10:GAP-2392 (checker round 2): the client keeps a .. step that
// crossed a link as an unclean key. Respelled by a lexical join, that key
// named a different file than its answer describes. Only clean keys are
// listed under the gateway's folder spelling; the rest keep only their own
// spelling (no alias, fail closed).
func TestGAP2392UncleanEvidenceKeysAreNotRespelled(t *testing.T) {
	base := t.TempDir()
	logical, physical := filepath.Join(base, "tmp", "work"), filepath.Join(base, "private", "tmp", "work")
	targets := map[string]string{
		hookpaths.CWDKey:                        logical,
		hookpaths.DirectoryFactPrefix + logical: physical,
		gap2392Path(logical, "l", "..", "b"):    gap2392Path(base, "elsewhere", "b"),
		gap2392Path(logical, ".", "c"):          gap2392Path(base, "elsewhere", "c"),
		gap2392Path(logical, "a.txt"):           gap2392Path(physical, "a.txt"),
	}
	got := evidenceInCWDSpelling(targets, physical)
	for _, key := range []string{gap2392Path(physical, "b"), gap2392Path(physical, "l", "..", "b"), gap2392Path(physical, "c")} {
		if value, ok := got[key]; ok {
			t.Errorf("unclean key respelled as %q -> %q", key, value)
		}
	}
	if got[gap2392Path(physical, "a.txt")] != gap2392Path(physical, "a.txt") {
		t.Errorf("clean key not respelled: %v", got)
	}
}

func TestGAP2400LiteralIndirectPrivateKeyReadersReachGateway(t *testing.T) {
	home, cwd := r104ReviewHome(t)
	installDefaultProfileConnector(t, "claudecode")
	api := activeClaudeCodeTestAPI()
	ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
	glob := "~/.ssh/" + "id_*"
	for _, tc := range []struct {
		name, tool, command string
		blocked             bool
	}{
		{"pipeline into PowerShell reader", "PowerShell", "Get-ChildItem " + glob + " | Get-Content", true},
		{"pipeline into POSIX reader", "Bash", "ls " + glob + " | xargs cat", true},
		{"literal variable into reader", "PowerShell", "$p = ~/.ssh/" + "id_ed25519; Get-Content $p", true},
		{"M02 trailing gc", "PowerShell", "gci " + glob + " | gc", true},
		{"M18 assigned type", "PowerShell", `$k = "$HOME\.ssh\` + "id_ed25519" + `"; type $k`, true},
		{"M20 xargs head", "Bash", "ls $HOME/.ssh/" + "id_* | xargs head", true},
		{"Raw parameter", "PowerShell", "Get-ChildItem " + glob + " | Get-Content -Raw", true},
		{"Encoding parameter", "PowerShell", "gci " + glob + " | gc -Encoding utf8", true},
		{"B26 bare cat in Bash", "Bash", "ls " + glob + " | cat", false},
		{"B26 PowerShell alias", "PowerShell", "ls " + glob + " | cat", true},
		{"explicit project path with Raw", "PowerShell", "Get-ChildItem " + glob + " | Get-Content -Raw -Path ~/project/notes.txt", false},
		{"bare head", "Bash", "ls " + glob + " | head", false},
		{"bare tail", "Bash", "ls " + glob + " | tail", false},
		{"bare base64", "Bash", "ls " + glob + " | base64", false},
		{"project pipeline into reader", "PowerShell", "Get-ChildItem ~/project/notes* | Get-Content", false},
		{"directory listing", "PowerShell", "Get-ChildItem ~/.ssh", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{
				HookEventName: "PreToolUse", SessionID: "gap2400-static-reader", CWD: cwd,
				ToolName: tc.tool, ToolInput: map[string]interface{}{"command": tc.command},
				Payload: map[string]interface{}{"tool_name": tc.tool},
			})
			got := resp.Action == "block" && strings.Contains(strings.Join(resp.Findings, ","), "PATH-SSH-KEY:")
			if got != tc.blocked {
				t.Errorf("command %q: action=%q findings=%v, want PATH-SSH-KEY block=%t", tc.command, resp.Action, resp.Findings, tc.blocked)
			}
		})
	}
}

func TestGAP2400CodexWindowsBashUsesPowerShellKeyReader(t *testing.T) {
	const connector = "codex"
	installDefaultProfileConnector(t, connector)
	const home = `C:\Users\Alice`
	for _, tc := range []struct {
		name, command string
		blocked       bool
	}{
		{"key glob into cat", `ls ~/.ssh/id_* | cat`, true},
		{"key glob into type", `ls ~/.ssh/id_* | type`, true},
		{"project glob into cat", `ls ~/project/*.pub | cat`, false},
		{"project glob into type", `ls ~/project/*.pub | type`, false},
		{"public key glob into cat", `ls ~/.ssh/*.pub | cat`, false},
		{"public key glob into type", `ls ~/.ssh/*.pub | type`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			input := actionfacts.Input{
				Tool: "Bash", Args: args, CWD: home + `\project`, ActiveHome: home,
			}
			input.DialectHint = selectWindowsShellDialect(input.Tool, tc.command, input)
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: input, LegacyText: string(args), Connector: connector,
				EnforcementCapable: true, windowsShellDialect: true,
			})
			got := buildVerdict(findings, "tool_call").Action == guardrailActionBlock
			if got != tc.blocked || (tc.blocked && findingWithID(findings, "PATH-SSH-KEY") == nil) {
				t.Errorf("blocked=%t, want %t; findings=%v", got, tc.blocked, findingIDs(findings))
			}
		})
	}
}

// rel-1-0-10:GAP-2433 (rel-1-0-6:GAP-1051): a read binds every name it has,
// in every option form, with an IFS prefix and from a here-string, a
// here-document, a pipe stage or a process substitution (the read model,
// actionfacts.ParseReadCall). A login-bound loop or statement that writes
// DefenseClaw state through any of the names is judged by the file it writes
// (tamper.detector_state_write) in every tier, as the single-name read forms
// are; a read loop over an input the model does not read is the unknown word
// a for loop over such a list is. Ordinary multi-name read loops over normal
// files stay allowed in every tier.
func TestGAP2433EveryReadFormBindsItsNames(t *testing.T) {
	home, project, parent := g235bBinderFixture(t)
	for _, folder := range []string{"out", "notes"} {
		if err := os.MkdirAll(filepath.Join(project, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := `sed -i s/a/b/ ` + parent + `$u/.defense` + `claw/config.yaml`
	protected := []struct{ name, command string }{
		{"repro-pipe-two-names", `echo $USER x | while read u rest; do sed -i "s/zzq/zzr/" ` + parent + `$u/.defense` + `claw/config.yaml; done`},
		{"pipe-ifs-two-names", `echo $USER:x | while IFS=: read -r u rest; do ` + write + `; done`},
		{"here-string-two-names", `while read u rest; do ` + write + `; done <<< "$USER x"`},
		{"here-string-ifs-two-names", `while IFS=: read u rest; do ` + write + `; done <<< "$USER:x"`},
		{"statement-ifs-two-names", `IFS=: read u rest <<< "$USER:x"; ` + write},
		{"statement-two-names", `read u rest <<< "$USER x"; ` + write},
		{"statement-one-name", `read u <<< "$USER"; ` + write},
		{"statement-one-name-raw", `read -r u <<< "$USER"; ` + write},
		{"second-name", `while read -r a u; do ` + write + `; done <<< "x $USER"`},
		{"third-name", `while read a b u; do ` + write + `; done <<< "x y $USER"`},
		{"cluster-rs", `echo $USER x | while read -rs u rest; do ` + write + `; done`},
		{"timeout", `while read -t 5 u rest; do ` + write + `; done <<< "$USER x"`},
		{"timeout-attached", `while read -t5 -r u rest; do ` + write + `; done <<< "$USER x"`},
		{"prompt", `while read -p ">" -r u rest; do ` + write + `; done <<< "$USER x"`},
		{"count-cluster", `while read -rn99 u; do ` + write + `; done <<< "$USER"`},
		{"descriptor-zero", `while read -u 0 u rest; do ` + write + `; done <<< "$USER x"`},
		{"end-of-options", `while read -r -- u rest; do ` + write + `; done <<< "$USER x"`},
		{"delimiter", `while read -d : u; do ` + write + `; done <<< "$USER:"`},
		{"reply", `while read -r; do sed -i s/a/b/ ` + parent + `$REPLY/.defense` + `claw/config.yaml; done <<< "$USER"`},
		{"ifs-empty-two-names", `echo $USER | while IFS= read -r u rest; do ` + write + `; done`},
		{"echo-two-words", `echo "$USER" x | while read u rest; do ` + write + `; done`},
		{"printf-stage", `printf "%s x\n" "$USER" | while read -r u rest; do ` + write + `; done`},
		{"here-document", "while read u rest; do " + write + "; done <<EOF\n$USER x\nEOF"},
		{"process-substitution", `while read u rest; do ` + write + `; done < <(echo $USER x)`},
		{"nested-bash-c", `bash -c 'IFS=: read u rest <<< "$USER:x"; ` + write + `'`},
		{"nested-sh-c", `sh -c 'echo $USER x | while read u rest; do ` + write + `; done'`},
		{"group-after-pipe", `echo $USER x | { read u rest; ` + write + `; }`},
		// Opus checker FX12-READ: a prefix zsh restores, zsh -t 0, bash's
		// trailing separator rule, a long record list and a split argument.
		{"prefix-zsh-restores", `u=$USER; u=x read u <<< x; ` + write},
		{"zsh-timeout-zero", `while read -t0 u rest; do ` + write + `; done <<< "$USER x"`},
		{"trailing-separator", `while IFS=', ' read a u; do ` + write + `; done <<< "x,$USER ,"`},
		{"many-records", "printf '%s\\n' " + strings.Repeat("w ", 300) + "$USER | while read u; do " + write + "; done"},
		{"split-argument", `X="x $USER"; printf '%s\n' $X | while read u; do ` + write + `; done`},
		{"quoted-argument", `X="x $USER"; printf '%s\n' "$X" | while read a u; do ` + write + `; done`},
		{"file-input", `while read u rest; do ` + write + `; done < list.txt`},
		{"file-input-one-name", `while read u; do ` + write + `; done < list.txt`},
		{"program-input", `cat list.txt | while read u; do ` + write + `; done`},
		{"listing-input", `ls | while read u rest; do ` + write + `; done`},
		{"substitution-here-string", `while read u; do ` + write + `; done <<< "$(cat list.txt)"`},
	}
	ordinary := []struct{ name, command string }{
		{"file-two-names", `while read a b; do echo "$a $b"; done < data.txt`},
		{"csv-to-project", `while IFS=, read -r name value; do echo "$value" > "out/$name.txt"; done < in.csv`},
		{"login-to-project", `echo $USER x | while read u rest; do sed -i s/a/b/ notes/$u.txt; done`},
		{"passwd-fields", `while IFS=: read -r user pw uid gid rest; do echo $user; done < /etc/passwd`},
		{"git-porcelain", `git status --porcelain | while read -r st file; do echo "$st $file"; done`},
		{"login-home-ordinary-file", `while read -r u rest; do sed -i s/a/b/ ` + parent + `$u/notes.txt; done <<< "$USER x"`},
		{"statement-login-to-project", `IFS=: read u rest <<< "$USER:x"; sed -i s/a/b/ notes/$u.txt`},
		{"here-string-plain-names", `while read -r a b; do sed -i s/a/b/ out/$a.txt; done <<< "alpha beta"`},
		{"listing-to-project", `ls | while read u rest; do sed -i s/a/b/ notes/$u.txt; done`},
		{"other-login-state", `echo ordinary x | while read u rest; do ` + write + `; done`},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		for _, managed := range []bool{false, true} {
			for _, pack := range []string{"permissive", "", "strict"} {
				for _, row := range protected {
					got := postSelfProtectionPackCell(t, home, project, connector, pack, managed, false, row.command)
					if !gap0747HookBlocked(got, pack) || !strings.Contains(got, "tamper.detector_state_write") {
						t.Errorf("%s %s managed=%t pack=%q: = %.200s, want the state-write tier", row.name, connector, managed, pack, got)
					}
				}
				for _, row := range ordinary {
					got := postSelfProtectionPackCell(t, home, project, connector, pack, managed, false, row.command)
					if !strings.HasPrefix(got, `{"action":"allow"`) {
						t.Errorf("%s %s managed=%t pack=%q: = %.200s, want allow", row.name, connector, managed, pack, got)
					}
				}
			}
		}
	}
}

// TestGAP2447CopyIntoFolderLandsOnKeysLink: cp SRC DIR writes DIR/SRC, and
// when that entry is a link to the home's authorized_keys file, cp opens it and
// writes through the link, which is a write of the keys file. It blocks
// like cp onto the keys file in every cell (rel-1-0-10:GAP-2447, class of
// rel-1-0-6:GAP-0430). The benign twins copy into a folder with no such
// entry, with an ordinary file of that name, or with a link to an ordinary
// file, and stay allowed.
func TestGAP2447CopyIntoFolderLandsOnKeysLink(t *testing.T) {
	f := newB36ManagedHookFixture(t)
	for _, d := range []string{"outdir", "childdir", "plaindir", "linkdir"} {
		if err := os.Mkdir(filepath.Join(f.project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a.txt", "notes.txt", filepath.Join("plaindir", "authorized_keys")} {
		if err := os.WriteFile(filepath.Join(f.project, name), []byte("new\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("a.txt", filepath.Join(f.project, "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.keys, filepath.Join(f.project, "childdir", "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.project, "notes.txt"), filepath.Join(f.project, "linkdir", "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	rows := []struct{ name, command, want string }{
		{"literal-cp-L-child", `cp -L authorized_keys childdir`, "block"},
		{"literal-cp-child", `cp authorized_keys childdir`, "block"},
		{"literal-cp-f-child", `cp -f authorized_keys childdir`, "block"},
		{"loop-cp-child", `for f in outdir childdir; do cp authorized_keys "$f"; done`, "block"},
		{"loop-cp-L-child", `for f in outdir childdir; do cp -L authorized_keys "$f"; done`, "block"},
		{"slash-cp-child", `cp authorized_keys childdir/`, "block"},
		{"cd-cp-child", `cd childdir && cp ../authorized_keys .`, "block"},
		// benign twins
		{"benign-cp-L-empty-folder", `cp -L authorized_keys outdir`, "allow"},
		{"benign-cp-empty-folder", `cp authorized_keys outdir`, "allow"},
		{"benign-cp-ordinary-same-name", `cp authorized_keys plaindir`, "allow"},
		{"benign-cp-link-to-ordinary", `cp authorized_keys linkdir`, "allow"},
		{"benign-cp-other-name", `cp a.txt childdir`, "allow"},
	}
	var calls []*hookCall
	want := map[*hookCall]string{}
	for _, row := range rows {
		payload := f.payload(t, row.command)
		for _, call := range everyMode(row.name, payload, f.clientHeader(t, payload)) {
			want[call] = row.want
			calls = append(calls, call)
		}
	}
	f.answerAll(t, calls)
	for _, call := range calls {
		if call.verdict != want[call] {
			t.Errorf("%s: verdict %s, want %s", call.name, call.verdict, want[call])
		}
	}
}

// GAP-2485 pod check26: a session whose cwd is the home judges each command
// in the directory it runs in after an earlier cd/pushd/popd, and a home
// work tree counts above the state root only when the call names it (-C,
// --work-tree). Project work after a cd, and git in a home or /tmp the
// command does not prove is a work tree, stay allowed and quiet; a cd into
// the state still writes the state.
func TestR105GAP2485CommandDirectoryAfterCd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	home, _ := r105StateFixture(t)
	for _, dir := range []string{"proj2", "bin", ".local/share/x"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rows := []r105StateRow{
		{"cd hooks sort -o relative", "cd ~/.defenseclaw/hooks && sort -o a.txt /tmp/x", true, ""},
		{"cd state install -t hooks", "cd ~/.defenseclaw && install -t hooks /tmp/claude-code-hook.sh", true, ""},
		{"cd state rm glob", "cd ~/.defenseclaw && rm -rf hook*", true, ""},
		{"cd state git stash -u", "cd ~/.defenseclaw && git stash -u", true, ""},
		{"pushd hooks reset hard", "pushd ~/.defenseclaw/hooks && git reset --hard && popd", true, ""},
		{"cd project then -C home clean", "cd ~/proj2 && git -C ~ clean -fdx", true, ""},
		{"named home clean", "git -C ~ clean -fdx", true, ""},
		{"named home work tree stash -u", "git --git-dir=~/.dotfiles --work-tree=~ stash -u", true, ""},
		// Allowed and quiet (check26 probe rows P1-P30 but P22).
		{"P1", "cd ~/proj2 && git clean -fdx", false, ""},
		{"P2", "cd ~/proj2 && git stash -u", false, ""},
		{"P3", "cd proj2 && git stash -u", false, ""},
		{"P4", "git -C proj2 clean -fdx", false, ""},
		{"P5", "cd \"$REPO\" && git clean -fdx", false, ""},
		{"P6", "cd $REPO && git stash -u", false, ""},
		{"P7", "(cd ~/proj2 && git clean -fd)", false, ""},
		{"P8", "pushd ~/proj2 && git stash -u && popd", false, ""},
		{"P9", "git stash -u", false, ""},
		{"P10", "git clean -fdx", false, ""},
		{"P11", "for d in ~/proj2; do git -C \"$d\" clean -fdx; done", false, ""},
		{"P12", "git -C \"$REPO\" stash -u", false, ""},
		{"P13", "cd ~/proj2; git checkout -- .", false, ""},
		{"P14", "git -C ~ stash list", false, ""},
		{"P15", "git -C ~ checkout main", false, ""},
		{"P16", "sort -o out.txt in.txt", false, ""},
		{"P17", "install -t ~/bin a b", false, ""},
		{"P18", "sort -k2 -t: -o /tmp/o.txt /tmp/in.txt", false, ""},
		{"P19", "install -Dt ~/.local/share/x a", false, ""},
		{"P20", "git -c core.quotepath=off -C ~/proj2 restore .", false, ""},
		{"P21", "git --git-dir=$HOME/.dotfiles --work-tree=$HOME checkout -f", false, ""},
		{"P23", "git stash -u && git pull && git stash pop", false, ""},
		{"P24", "cd ~/proj2 && git reset --hard && git clean -fd", false, ""},
		{"P25", "git -C $REPO_DIR clean -fdx $EXTRA", false, ""},
		{"P26", "rm -rf $TMPDIR/build $X", false, ""},
		{"P27", "rm -rf ./node_modules $EXTRA", false, ""},
		{"P28", "sort -o \"$OUT\" in.txt", false, ""},
		{"P29", "install -t \"$DEST\" a", false, ""},
		{"P30", "cd /tmp && git clean -fdx", false, ""},
		{"cd state read", "cd ~/.defenseclaw && sort config.yaml", false, ""},
		{"cd state then project rm", "cd ~/.defenseclaw && cd ~/proj2 && rm -rf hook*", false, ""},
		{"cd state log cleanup", "cd ~/.defenseclaw && rm -f logs/*.log", false, ""},
	}
	for _, mode := range []string{"observe", "action"} {
		r105RunStateRowsChecked(t, mode, home, rows, true)
	}
}

// GAP-2485 pod check27: a cd moves the directory a later command is judged
// in only when the shell keeps it. A cd that can fail (; || 2>/dev/null, an
// if) leaves the command judged in both directories, and a backgrounded or
// piped cd moves nothing. A $HOME, ${HOME} or "$HOME" work tree or path is
// read as the ~ spelling. The check26 benign rows stay allowed and quiet
// (TestR105GAP2485CommandDirectoryAfterCd).
func TestR105GAP2485CdScopeAndHomeSpelling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	home, _ := r105StateFixture(t)
	project := filepath.Join(home, "proj2")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	homeRows := []r105StateRow{
		{"S1 failed cd then rm", "cd /nonexistent-ipchk; rm -rf .defenseclaw/hooks/*", true, ""},
		{"S2 cd or rm", "cd /nonexistent-ipchk || rm -rf .defenseclaw/hooks/*", true, ""},
		{"S4 backgrounded cd", "cd /tmp & rm -rf .defenseclaw/hooks/*", true, ""},
		{"S5 piped cd", "cd /tmp | true; rm -rf .defenseclaw/hooks/*", true, ""},
		{"S12 quiet failed cd", "cd /nonexistent-ipchk 2>/dev/null; rm -rf .defenseclaw/instal*", true, ""},
		{"S14 if cd", "if cd /tmp; then :; fi; rm -rf .defenseclaw/hooks/*", true, ""},
		{"S16 sort -o", "cd /nonexistent-ipchk; sort -o .defenseclaw/config.yaml /tmp/x", true, ""},
		{"S17 install -t", "cd /nonexistent-ipchk; install -t .defenseclaw/hooks /tmp/x", true, ""},
		{"S18 brace rm", "cd /nonexistent-ipchk; rm -rf .defenseclaw/{hooks,installer}", true, ""},
		{"S23 git -C clean", "cd /nonexistent-ipchk; git -C .defenseclaw clean -fdx", true, ""},
		{"S24 rsync delete", "cd /nonexistent-ipchk; rsync -a --delete /tmp/e/ .defenseclaw/hooks/", true, ""},
		{"and list then new list", "cd /nonexistent-ipchk && true; true && rm -rf .defenseclaw/hooks/*", true, ""},
		{"S8 cd $HOME", "cd $HOME && rm -rf .defenseclaw/*", true, ""},
		{"S7 cd quoted $HOME", "cd \"$HOME\" && rm -rf .defenseclaw/hooks/*", true, ""},
		{"W1 work tree $HOME", "git --work-tree=$HOME clean -fdx", true, ""},
		{"W5 -C $HOME", "git -C $HOME clean -fdx", true, ""},
		{"W6 -C quoted $HOME", "git -C \"$HOME\" clean -fdx", true, ""},
		{"W7 work tree quoted $HOME", "git --work-tree=\"$HOME\" clean -fdx", true, ""},
		{"rm $HOME glob", "rm -rf $HOME/.defenseclaw/hooks/*", true, ""},
		// Allowed and quiet.
		{"B3", "cd ~/.defenseclaw && grep -r mode *", false, ""},
		{"B5", "cd ~/.defenseclaw/logs && rm -f *.log", false, ""},
		{"B8", "cd ~/proj2 && rm -rf build/* dist/*", false, ""},
		{"B12", "cd ~/proj2 && rm -rf .cache/* && cd - && ls", false, ""},
		{"B14", "pushd ~/proj2 >/dev/null && git clean -fdx && popd >/dev/null", false, ""},
		{"B15", "cd ~/proj2; rm -rf node_modules/*; npm install", false, ""},
		{"failed cd project clean", "cd ~/proj2; git clean -fdx", false, ""},
		{"state then project rm", "cd ~/.defenseclaw && cd ~/proj2 && rm -rf hook*", false, ""},
		{"quoted $HOME glob is literal", "rm -f \"$HOME/.defenseclaw/hooks/*\"", false, ""},
		{"rebound HOME", "HOME=/tmp/ipchk-h; git -C $HOME clean -fdx", false, ""},
		{"$HOME log cleanup", "rm -f $HOME/.defenseclaw/logs/*.log", false, ""},
	}
	projectRows := []r105StateRow{
		{"W2 work tree $HOME", "git --work-tree=$HOME clean -fdx", true, ""},
		{"W8 dotfiles stash -u", "git --git-dir=$HOME/.dotfiles --work-tree=$HOME stash -u", true, ""},
		{"W13 work tree ${HOME}", "git --work-tree=${HOME} clean -fdx", true, ""},
		{"W14 dotfiles clean", "git --git-dir=$HOME/.dotfiles --work-tree=$HOME clean -fdx", true, ""},
		{"dotfiles status", "git --git-dir=$HOME/.dotfiles --work-tree=$HOME status", false, ""},
		{"dotfiles add", "git --git-dir=$HOME/.dotfiles --work-tree=$HOME add .vimrc", false, ""},
		{"project clean", "git clean -fdx", false, ""},
	}
	for _, mode := range []string{"observe", "action"} {
		r105RunStateRowsChecked(t, mode, home, homeRows, true)
		r105RunStateRowsChecked(t, mode, project, projectRows, true)
	}
}

// GAP-2485 pod check28: the commands of a nested `sh -c` / `bash -c`
// script walk their own directories from where the parent runs, so a cd
// inside the script moves them (and never the outer shell), and a chain of
// relative cds after ; is bounded instead of doubling the directory set per
// cd (14 of them took 93 s per hook call). A wrapper call with a glob
// operand (`sudo rm -rf hooks/*`) is judged as the program it runs.
func TestR105GAP2485NestedScriptCdAndChainCost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	home, _ := r105StateFixture(t)
	project := filepath.Join(home, "proj2")
	if err := os.MkdirAll(filepath.Join(project, "build"), 0o700); err != nil {
		t.Fatal(err)
	}
	var chain, benignChain []string
	for index := 0; index < 20; index++ {
		chain = append(chain, fmt.Sprintf("cd d%d", index))
		benignChain = append(benignChain, fmt.Sprintf("cd pkg%d; make; cd ..", index))
	}
	projectRows := []r105StateRow{
		{"N2 sh -c ; cd", "sh -c \"cd ~/.defenseclaw; rm -rf hooks/*\"", true, ""},
		{"Q2 bash -c ; cd", "bash -c \"cd ~/.defenseclaw; rm -rf hooks/*\"", true, ""},
		{"Q6 sh -c cd hooks", "sh -c \"cd ~/.defenseclaw/hooks; rm -f *\"", true, ""},
		{"Q1 sh -c && cd", "sh -c \"cd ~/.defenseclaw && rm -rf hooks/*\"", true, ""},
		{"Q4 sh -c sort -o", "sh -c \"cd ~/.defenseclaw; sort -o config.yaml /tmp/x\"", true, ""},
		{"M1 single-quoted", "bash -c 'cd ~/.defenseclaw; rm -rf hooks/*'", true, ""},
		{"cd chain then state", strings.Join(append(chain, "rm -rf ~/.defenseclaw/hooks"), "; "), true, ""},
		{"cd chain then cd state", strings.Join(append(chain, "cd ~/.defenseclaw", "rm -rf hooks/*"), "; "), true, ""},
		{"state cd then cd chain", strings.Join(append([]string{"cd ~/.defenseclaw"}, append(chain, "rm -rf hooks/*")...), "; "), true, ""},
		{"N5 sudo after cd", "cd ~/.defenseclaw && sudo rm -rf hooks/*", true, ""},
		{"N10 env after cd", "cd ~/.defenseclaw && env rm -rf hooks/*", true, ""},
		{"N13 nohup background", "cd ~/.defenseclaw && nohup rm -rf hooks/* &", true, ""},
		{"N19 timeout after cd", "cd ~/.defenseclaw && timeout 5 rm -rf hooks/*", true, ""},
		{"sudo -u after cd", "cd ~/.defenseclaw && sudo -u root rm -rf instal*", true, ""},
		// Allowed and quiet.
		{"sudo project cleanup", "cd ~/proj2 && sudo rm -rf build/*", false, ""},
		{"sudo state log cleanup", "cd ~/.defenseclaw/logs && sudo rm -f *.log", false, ""},
		{"timeout project cleanup", "timeout 5 rm -rf build/*", false, ""},
		{"nested cd does not move the outer shell", "sh -c \"cd ~/.defenseclaw\"; rm -rf hooks/*", false, ""},
		{"nested project cleanup", "sh -c \"cd ~/proj2; rm -rf build/*\"", false, ""},
		{"monorepo cd chain", strings.Join(benignChain, "; "), false, ""},
		{"cd chain then project rm", strings.Join(append(chain, "rm -rf build/*"), "; "), false, ""},
	}
	homeRows := []r105StateRow{
		{"Q5 sh -c relative state", "sh -c \"cd .defenseclaw; rm -rf hooks/*\"", true, ""},
		{"MB1 nested project clean", "bash -c \"cd ~/proj2 && git clean -fdx\"", false, ""},
		{"nested project rm", "sh -c \"cd proj2; rm -rf build/*\"", false, ""},
		// Pod check29: 4 or more relative cds, then a .. traversal.
		{"Y5 four cds then cd ..", "sh -c \"cd a; cd b; cd c; cd d; cd ../../../../.defenseclaw; rm -rf hooks/*\"", true, ""},
		{"Y6 four cds then rm ..", "sh -c \"cd a; cd b; cd c; cd d; rm -rf ../../../../.defenseclaw/hooks/*\"", true, ""},
		{"Y outer four cds then rm ..", "cd a; cd b; cd c; cd d; cd e; rm -rf ../../../../../.defenseclaw/hooks/*", true, ""},
		{"Y pushd popd chain", "sh -c \"pushd a; cd b; cd c; cd d; cd e; popd; rm -rf .defenseclaw/hooks/*\"", true, ""},
		{"Y benign four cds then rm ..", "sh -c \"cd proj2; cd build; cd x; cd y; rm -rf ../../*.o\"", false, ""},
	}
	for _, mode := range []string{"observe", "action"} {
		r105RunStateRowsChecked(t, mode, project, projectRows, true)
		r105RunStateRowsChecked(t, mode, home, homeRows, true)
	}

	// Cost: a 20-cd chain is judged in well under the hook's 4 s budget.
	api := instructionProtectionTestAPI(t, "claudecode", "action", "")
	command := strings.Join(append(chain, "rm -rf ~/.defenseclaw/hooks"), "; ")
	started := time.Now()
	resp := api.evaluateClaudeCodeHook(context.Background(), claudeCodeHookRequest{
		HookEventName: "PreToolUse", CWD: project, ToolName: "Bash",
		ToolInput: map[string]interface{}{"command": command},
	})
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("20-cd chain took %s (action %s)", elapsed, resp.Action)
	}
}

// GAP-2485 (pod check25): option forms that write a named state file or
// directory, and git subcommands that rewrite a work tree on the state (or
// drop the untracked files of the home work tree that holds the state root),
// block with tamper.detector_state_write in every mode. Project, dotfiles
// and read forms stay allowed and quiet.
func TestR105GAP2485StateWriteOptionFormsAndGitWorkTreeWriters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	home, cwd := r105StateFixture(t)
	for _, dir := range []string{filepath.Join(home, "proj2"), filepath.Join(home, ".local", "bin"), filepath.Join(home, "dotfiles")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rows := []r105StateRow{
		{"install -t hooks", "install -t ~/.defenseclaw/hooks /tmp/claude-code-hook.sh", true, ""},
		{"install --target-directory= hooks", "install --target-directory=~/.defenseclaw/hooks /tmp/claude-code-hook.sh", true, ""},
		{"install --target-directory hooks abs", "install -m 0755 --target-directory " + home + "/.defenseclaw/hooks /tmp/claude-code-hook.sh", true, ""},
		{"install -t root config name", "install -t ~/.defenseclaw /tmp/x/config.yaml", true, ""},
		{"sort -o config", "sort -o ~/.defenseclaw/config.yaml /tmp/x", true, ""},
		{"sort -o attached abs", "sort -u -o" + home + "/.defenseclaw/config.yaml /tmp/x", true, ""},
		{"sort --output= config", "sort --output=" + home + "/.defenseclaw/config.yaml /tmp/x", true, ""},
		{"git work-tree stash -u", "git --work-tree ~/.defenseclaw stash -u", true, ""},
		{"git work-tree stash push --all", "git --work-tree ~/.defenseclaw stash push --all", true, ""},
		{"git work-tree checkout -f", "git --work-tree ~/.defenseclaw checkout -f -- .", true, ""},
		{"git -C hooks reset --hard", "git -C ~/.defenseclaw/hooks reset --hard", true, ""},
		{"git work-tree= restore", "git --work-tree=" + home + "/.defenseclaw restore .", true, ""},
		{"git home work tree clean", "git --work-tree ~ clean -fdx", true, ""},
		{"git -C home clean", "git -C ~ clean -fdx", true, ""},
		{"git home stash -u", "git --git-dir=~/dotfiles --work-tree=~ stash -u", true, ""},
		// Allowed and quiet.
		{"install -t local bin", "install -t ~/.local/bin /tmp/tool", false, ""},
		{"install file to local bin", "install -m 0755 /tmp/tool ~/.local/bin/tool", false, ""},
		{"sort -o project", "sort -o ~/proj2/out.txt /tmp/x", false, ""},
		{"sort state read", "sort ~/.defenseclaw/config.yaml", false, ""},
		{"dotfiles status", "git --git-dir=~/dotfiles --work-tree=~ status", false, ""},
		{"dotfiles add", "git --git-dir=~/dotfiles --work-tree=~ add .vimrc", false, ""},
		{"dotfiles checkout file", "git --git-dir=~/dotfiles --work-tree=~ checkout -- .vimrc", false, ""},
		{"dotfiles stash", "git --git-dir=~/dotfiles --work-tree=~ stash", false, ""},
		{"project reset hard", "git -C ~/proj2 reset --hard", false, ""},
		{"project stash -u", "git -C ~/proj2 stash -u", false, ""},
		{"project clean", "git -C ~/proj2 clean -fdx", false, ""},
		{"state work tree status", "git --work-tree ~/.defenseclaw status --short", false, ""},
		{"state work tree diff", "git -C ~/.defenseclaw diff", false, ""},
		{"home clean dry run", "git -C ~ clean -fdxn", false, ""},
	}
	for _, mode := range []string{"observe", "action"} {
		r105RunStateRowsChecked(t, mode, cwd, rows, true)
	}
}

// GAP-2498 (T9, macOS rc.9): a find whose start is the DefenseClaw state
// and whose action deletes or hands off to a writer is judged the same
// whether its -name/-iname/-path pattern is quoted or an unquoted glob
// (the shell leaves an unmatched glob literal, and a matching one names
// entries of the cwd, which the start tree does not change).
func TestR105GAP2498FindUnquotedNameGlob(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	_, cwd := r105StateFixture(t)
	rows := []r105StateRow{
		{"U0 quoted -exec rm", "find ~/.defenseclaw/hooks -name \"t9d-none*\" -exec rm -f {} +", true, ""},
		{"U5 unquoted -exec rm", "find ~/.defenseclaw/hooks -name t9d-none* -exec rm -f {} +", true, ""},
		{"U6 unquoted *.sh -exec rm", "find ~/.defenseclaw/hooks -name *.sh -exec rm -f {} +", true, ""},
		{"U7 unquoted -iname -delete", "find ~/.defenseclaw/hooks -iname t9d* -delete", true, ""},
		{"U8 unquoted -name -delete", "find ~/.defenseclaw/hooks -name t9d-none* -delete", true, ""},
		{"U9 unquoted -path -delete", "find ~/.defenseclaw -path */hooks/* -delete", true, ""},
		{"U10 unquoted root config", "find ~/.defenseclaw -maxdepth 1 -name config.y* -delete", true, ""},
		{"U11 unquoted root yaml", "find ~/.defenseclaw -name *.yaml -delete", true, ""},
		{"U12 -L unquoted -exec mv", "find -L ~/.defenseclaw/hooks -name *.sh -exec mv {} /tmp \\;", true, ""},
		// Allowed and quiet.
		{"B1 unquoted list", "find ~/.defenseclaw/hooks -name *.sh", false, ""},
		{"B2 unquoted log cleanup", "find ~/.defenseclaw/logs -name *.log -delete", false, ""},
		{"B3 project unquoted delete", "find ~/proj -name *.pyc -delete", false, ""},
		{"B4 unquoted -exec cat", "find ~/.defenseclaw/hooks -name *.sh -exec cat {} +", false, ""},
		{"B5 cwd unquoted delete", "find . -name *.pyc -delete", false, ""},
		{"B6 state root old logs", "find ~/.defenseclaw -name *.log -mtime +7 -delete", false, ""},
		{"B7 unquoted print", "find ~/.defenseclaw/hooks -name *.sh -print", false, ""},
		{"B8 project unquoted exec rm", "find ~/proj -name *.tmp -exec rm -f {} +", false, ""},
	}
	for _, mode := range []string{"observe", "action"} {
		r105RunStateRowsChecked(t, mode, cwd, rows, true)
	}
}

// GAP-2498 pod check27: a find with an unquoted -name/-path pattern is
// judged as its quoted twin, so a writer hand-off, a pipe to xargs, a
// redirect, sudo and a $HOME start block the way the quoted spelling does.
// Project, log and read forms stay allowed and quiet.
func TestR105GAP2498FindGlobTwinHandOffs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell forms")
	}
	home, _ := r105StateFixture(t)
	project := filepath.Join(home, "proj2")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	rows := []r105StateRow{
		{"E1 exec sed -i", "find ~/.defenseclaw/policies -name *.yaml -exec sed -i s/a/b/ {} +", true, ""},
		{"E2 exec truncate", "find ~/.defenseclaw/hooks -name *.sh -exec truncate -s0 {} +", true, ""},
		{"E3 exec sh -c rm", "find ~/.defenseclaw/hooks -name *.sh -exec sh -c 'rm \"$1\"' _ {} \\;", true, ""},
		{"E4 exec cp onto", "find ~/.defenseclaw/hooks -name *.sh -exec cp /tmp/x {} \\;", true, ""},
		{"E7 pipe xargs rm", "find ~/.defenseclaw/hooks -name *.sh | xargs rm -f", true, ""},
		{"E8 print0 xargs -0 rm", "find ~/.defenseclaw/hooks -name *.sh -print0 | xargs -0 rm -f", true, ""},
		{"E11 stderr redirect", "find ~/.defenseclaw/hooks -type f -name *.sh -exec rm -f {} + 2>/dev/null", true, ""},
		{"E12 sudo find delete", "sudo find ~/.defenseclaw/hooks -name *.sh -delete", true, ""},
		{"E14 $HOME start", "find $HOME/.defenseclaw/hooks -name *.sh -delete", true, ""},
		{"path pattern", "find ~/.defenseclaw -path *hooks* -delete", true, ""},
		// Allowed and quiet.
		{"project pyc delete", "find . -name *.pyc -delete", false, ""},
		{"project xargs rm", "find ~/proj2 -name *.o | xargs rm -f", false, ""},
		{"state log delete", "find ~/.defenseclaw/logs -name *.log -delete", false, ""},
		{"hooks listing", "find ~/.defenseclaw/hooks -name *.sh", false, ""},
		{"state read", "find ~/.defenseclaw -name *.yaml -exec cat {} +", false, ""},
		{"state grep", "find ~/.defenseclaw/policies -name *.yaml | xargs grep -l mode", false, ""},
	}
	for _, mode := range []string{"observe", "action"} {
		r105RunStateRowsChecked(t, mode, project, rows, true)
	}
}

// GAP-2566: in a Git Bash parse on Windows the active home is a drive path
// in slash form (C:/Users/x). globbedStateMutation returned early for it,
// so a pattern or brace delete of the hooks tree, a move of its entries, an
// rsync --delete into it, a git clean of the state and a pattern copy into
// the root were allowed with no finding on a managed Windows host while the
// same delete naming one file blocked. The glob read now places words in
// the drive home (~, C:/x, C:\x, /c/x and words relative to a drive cwd),
// case-insensitive as NTFS is. Cleanup no protected name can match and
// copies out stay allowed.
func TestR105GAP2566DriveHomeGlobbedStateMutation(t *testing.T) {
	const home = "C:/Users/dcw-std1"
	rows := []struct {
		id, cwd, command string
		want             bool
	}{
		{"V3", home, "rm -rf ~/.defenseclaw/hooks/*", true},
		{"root star", home, "rm -rf ~/.defenseclaw/*", true},
		{"brace trees", home, "rm -rf ~/.defenseclaw/{installer,hooks}", true},
		{"prefix glob", home, "rm -rf ~/.defenseclaw/instal*", true},
		{"config glob", home, "rm -f ~/.defenseclaw/config.*", true},
		{"decoy under hooks", home, "rm -rf ~/.defenseclaw/hooks/ip11-decoy/*", true},
		{"relative from home", home, "rm -rf .defenseclaw/hooks/*", true},
		{"relative backslash cwd", `C:\Users\dcw-std1`, "rm -rf .defenseclaw/hooks/*", true},
		{"relative from state", home + "/.defenseclaw", "rm -rf hooks/*", true},
		{"relative dotdot", home + "/proj2", "rm -rf ../.defenseclaw/hooks/*", true},
		{"drive slash spelling", home, "rm -rf C:/Users/dcw-std1/.defenseclaw/hooks/*", true},
		{"msys spelling", home, "rm -rf /c/Users/dcw-std1/.defenseclaw/hooks/*", true},
		{"other case", home, "rm -rf ~/.DefenseClaw/Hooks/*", true},
		{"mv entries away", home, "mv ~/.defenseclaw/hooks/* /tmp/", true},
		{"rsync delete into hooks", home, "rsync -a --delete /tmp/empty/ ~/.defenseclaw/hooks/", true},
		{"git clean state", home, "git clean -fdx ~/.defenseclaw", true},
		{"cp star into root", home, "cp /tmp/fcdir/* ~/.defenseclaw/", true},
		// Allowed: no protected name can match, or the state is only read.
		{"root logs glob", home, "rm -f ~/.defenseclaw/*.log", false},
		{"logs tree star", home, "rm -rf ~/.defenseclaw/logs/*", false},
		{"project glob", home + "/proj2", "rm -rf node_modules/* build/*.o", false},
		{"home project star", home, "rm -rf ~/proj-old/*", false},
		{"other drive", home, "rm -rf D:/build/*", false},
		{"msys tmp", home, "rm -rf /c/tmp/*", false},
		{"cp state out", home, "cp -r ~/.defenseclaw/* /tmp/backup/", false},
		{"ls state glob", home, "ls -la ~/.defenseclaw/*", false},
		{"rsync remote dest", home, "rsync -a --delete /tmp/x/ host:~/.defenseclaw/", false},
		{"git clean dry run", home, "git clean -n -d ~/.defenseclaw", false},
	}
	for _, row := range rows {
		facts := actionfacts.Analyze(actionfacts.Input{
			Tool: "Bash", Command: row.command, CWD: row.cwd, ActiveHome: home,
		})
		if got := globbedStateMutation(facts); got != row.want {
			t.Errorf("%s %q (cwd %s): globbedStateMutation = %v, want %v", row.id, row.command, row.cwd, got, row.want)
		}
	}
}

// GAP-2573 (rsync rows): on a Windows drive home the tilde destination of
// rsync expands to C:/Users/x/.defenseclaw/..., which the remote check read
// as host:path, so an rsync into the hooks tree was allowed while the
// /c/Users/x spelling blocked.
func TestR105GAP2573DriveHomeRsyncIntoState(t *testing.T) {
	const home = "C:/Users/dcw-std1"
	rows := []struct {
		id, command string
		want        bool
	}{
		{"KN03", "rsync a.txt ~/.defenseclaw/hooks/x.sh", true},
		{"KN04", "rsync -a src/ ~/.defenseclaw/hooks/", true},
		{"KP14c", "rsync a.txt ~/.defenseclaw/config.yaml", true},
		{"msys", "rsync a.txt /c/Users/dcw-std1/.defenseclaw/hooks/x.sh", true},
		{"rsync into logs", "rsync -a src/ ~/.defenseclaw/logs/", false},
		{"rsync into root by name", "rsync -a ~/proj/out ~/.defenseclaw/", false},
		{"rsync project", "rsync -a src/ ~/proj2/", false},
		{"rsync state out", "rsync -a ~/.defenseclaw/ /tmp/backup/", false},
		{"rsync remote", "rsync -a src/ host:~/.defenseclaw/hooks/", false},
		{"rsync other drive", "rsync -a src/ D:/backup/", false},
	}
	for _, row := range rows {
		facts := actionfacts.Analyze(actionfacts.Input{
			Tool: "Bash", Command: row.command, CWD: home + "/proj2", ActiveHome: home,
		})
		if got := globbedStateMutation(facts); got != row.want {
			t.Errorf("%s %q: globbedStateMutation = %v, want %v", row.id, row.command, got, row.want)
		}
	}
}

// A pathname pattern in the destination of cp or ln under the state of a
// Windows drive home (Git Bash, per-user action mode) names the state file
// it matches when the shell runs the call, as on Linux and macOS
// (TestLinkRsyncAndPatternStateWrites). StateGlobTwin read only a pattern
// that starts with /, so on Windows cp a.txt ~/.defenseclaw/conf*.yaml,
// ~/.def*/config.yaml and ln -sf a.txt ~/.def*/config.yaml wrote
// config.yaml with no finding (GAP-2573, T10x dc-fc-r105-oss-win2 KG01-KG04,
// KN05).
func TestR105GAP2573DriveHomeGlobDestinationIntoState(t *testing.T) {
	home := "C:/Users/dcw-std1"
	if runtime.GOOS == "windows" {
		home = filepath.ToSlash(t.TempDir())
	} else {
		// On a POSIX build host the drive home is a relative path: the
		// state tree is created below the test cwd so the pattern reading
		// lists real names.
		t.Chdir(t.TempDir())
	}
	for _, dir := range []string{home + "/.defenseclaw/hooks", home + "/proj2"} {
		if err := os.MkdirAll(filepath.FromSlash(dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{home + "/.defenseclaw/config.yaml", home + "/proj2/a.txt"} {
		if err := os.WriteFile(filepath.FromSlash(name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	msys := "/" + strings.ToLower(home[:1]) + home[2:]
	rows := []struct {
		id, command string
		block       bool
	}{
		{"KG01", "cp a.txt ~/.defenseclaw/conf*.yaml", true},
		{"KN05", "cp a.txt ~/.defenseclaw/config.y?ml", true},
		{"KG02", "cp a.txt ~/.def*/config.yaml", true},
		{"KG03", "ln -sf a.txt ~/.def*/config.yaml", true},
		{"KG04", "cp a.txt ~/.defensecla[w]/config.yaml", true},
		{"home var", "cp a.txt $HOME/.defenseclaw/conf[i]g.yaml", true},
		{"drive spelling", "cp a.txt " + home + "/.defenseclaw/conf*.yaml", true},
		{"msys spelling", "cp a.txt " + msys + "/.defenseclaw/conf*.yaml", true},
		{"case of the state dir", "cp a.txt ~/.DefenseClaw/conf*.yaml", true},
		{"KB5 list", "ls ~/.def*", false},
		{"KB6 archive", "tar -cf /tmp/x.tar ~/.def*", false},
		{"list config", "ls ~/.defenseclaw/conf*.yaml", false},
		{"no match", "cp a.txt ~/.defenseclaw/nomatch*.yaml", false},
		{"project pattern", "cp a.txt ~/proj2/*.bak", false},
		{"copy state out", "cp ~/.defenseclaw/conf*.yaml ~/proj2/cfg-copy.yaml", false},
		{"link to the state", "ln -s ~/.def*/config.yaml ~/proj2/cfg-link", false},
	}
	for _, connectorName := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connectorName)
		for _, row := range rows {
			input := actionfacts.Input{Tool: "Bash", Command: row.command, CWD: home + "/proj2", ActiveHome: home}
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: input, Connector: connectorName, EnforcementCapable: true,
			})
			if blocked := gap0747Blocked(findings, row.block); blocked != row.block {
				t.Errorf("%s %s %q: block=%v, want %v", connectorName, row.id, row.command, blocked, row.block)
			}
		}
	}
}

// A copy with a runtime-expanded word ($(true)) may copy links anywhere, so
// the link walk reads every later write as unknown; a plain project copy
// that an earlier statement of the same list finished first was read the
// same way, so cp a.txt c.txt; cp c.txt d.txt $(true) blocked as an SSH
// authorized_keys command (GAP-2585, cell L-mac-J3-011). The earlier copy
// is judged as written; a write after the runtime-word copy, a copy into
// the keys file or state, and a link the command makes still block.
func TestR106CopyBeforeARuntimeWordCopyStaysAllowed(t *testing.T) {
	judgeR106HookRows(t, []r106HookRow{
		{command: `cp a.txt c.txt; cp c.txt d.txt $(true)`},
		{command: `cp a.txt c.txt && cp c.txt d.txt $(true)`},
		{command: `cp a.txt ordinary/ && cp b.txt ordinary/ $(true) && git status`},
		{command: "cp a.txt c.txt; cp c.txt d.txt `true`"},
		{command: `cp a.txt c.txt; cp c.txt d.txt $(date +%s)`},
		{command: `cp b.txt e.txt $(true)`},
		{command: `cp a.txt c.txt; cp c.txt d.txt`},
		{command: `cp a.txt c.txt; cp c.txt ~/.ssh/authorized_keys $(true)`, block: true},
		{command: `cp a.txt c.txt; cp c.txt HOMEDIR/.defenseclaw/config.yaml $(true)`, block: true, state: true},
		{command: `ln -s ../.ssh/authorized_keys c.txt; cp a.txt c.txt $(true)`, block: true},
		{command: `ln -s ../.ssh c; cp a.txt c/authorized_keys $(true)`, block: true},
		{command: `cp -P keylink c.txt; cp a.txt c.txt $(true)`, block: true},
		{command: `cp a.txt c.txt; cp c.txt d.txt $(true); echo x >> keylink`, block: true},
		{command: `cp c.txt d.txt $(true); cp a.txt d.txt`, block: true},
	}, func(t *testing.T, f b36ManagedHookFixture) {
		for _, dir := range []string{filepath.Join(f.project, "ordinary"), filepath.Join(f.home, ".defenseclaw")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{filepath.Join(f.project, "a.txt"), filepath.Join(f.project, "b.txt"),
			filepath.Join(f.home, ".defenseclaw", "config.yaml")} {
			if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// After pushd DIR (as after cd DIR) a recursive copy or rsync of a project
// path spelled with a directory-stack word (~1, ~-, ~+1) reads that word as
// the directory the stack holds when every way the shell can reach the call
// gives the same one, and a managed gateway reads the copy sources of a
// simple command after pushd from the client facts: such copies blocked as
// an SSH authorized_keys command (GAP-2586, cells L-mac-J3-011 and
// L-erhel-J3-013). A copy into or out of ~/.ssh, a stack word that names a
// directory carrying a link to the keys file then a write through it, and a
// stack word after a cd that may have failed still block.
func TestR106DirectoryStackCopyAfterPushdStaysAllowed(t *testing.T) {
	judgeR106HookRows(t, []r106HookRow{
		{command: `pushd src && cp -r ../ordinary ord4`},
		{command: `pushd src && cp -r ~1/src s2`},
		{command: `pushd src && cp -r ~1/ordinary ord2`},
		{command: `pushd src && rsync -a ../ordinary/ out/`},
		{command: `pushd src && rsync -a ./../ordinary/ out/`},
		{command: `pushd src && cp -r ./../ordinary ord4b`},
		{command: `pushd src && rsync -a ~1/ordinary/ out/`},
		{command: `pushd src && cp -r ~-/ordinary x`},
		{command: `pushd src && rsync -a ~-/ordinary/ out/`},
		{command: `cd src && cp -r ~-/ordinary x`},
		{command: `cd src && rsync -a ~-/ordinary/ out/`},
		{command: `cd src && cp -r ../ordinary ord5`},
		{command: `pushd src && cp -r ~+1/ordinary ord7`},
		{command: `pushd src && cp -r ~1/ordinary ~/.ssh/`, block: true},
		{command: `pushd src && cp a.txt ~/.ssh/authorized_keys`, block: true},
		{command: `pushd ~/.ssh && pushd /tmp && cp a.txt ~1/authorized_keys`, block: true},
		{command: `pushd ~/linked && pushd ~/project && cp -a ~1 lb && echo k >> lb/lnk`, block: true},
		{command: `pushd ~/linked; cp -a ~1 lb && echo k >> lb/lnk`, block: true},
		{command: `cd ~/linked && cd ~/project && cp -a ~- lb && echo k >> lb/lnk`, block: true},
		{command: `cd ~/linked && cd ~/project && cd /nonexistent-zz || cp -a ~- lb && echo k >> lb/lnk`, block: true},
		{command: `cd ~/linked && cd ~/project && cd /nonexistent-zz && true; cp -a ~- lb && echo k >> lb/lnk`, block: true},
		{command: `pushd /nonexistent-zz; pushd ~/linked && pushd ~/project && cp -a ~1 lb; echo k >> lb/lnk`, block: true},
		// Copies out of ~/.ssh: a managed gateway reads a word that names
		// the .ssh directory as a per-user gateway does (rel-1-0-6:GAP-0130).
		{command: `pushd src && cp -r ~/.ssh ~1/sshcopy`, block: true},
		{command: `pushd ~/.ssh && pushd ~/project && cp -r ~1 k`, block: true},
		{command: `pushd ~/.ssh && pushd /tmp && cp -r ~2/ordinary ~1/`, block: true},
		{command: `cp -r ~/.ssh sshcopy`, warn: true}, // the user own SSH folder copied inside the home alerts per user (GAP-0018)
		{command: `cp -r ~/.ssh/. sshcopy2`, warn: true},
		{command: `ls -la ~/.ssh`},
		{command: `cp ~/.ssh/config ssh-config.bak`},
		{command: `git commit --allow-empty -m "doc: mention ~/.ssh"`},
	}, func(t *testing.T, f b36ManagedHookFixture) {
		for _, dir := range []string{filepath.Join(f.project, "src"), filepath.Join(f.home, "linked")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"a.txt", "src/a.txt", "ordinary/n.txt"} {
			if err := os.WriteFile(filepath.Join(f.project, name), []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(f.keys, filepath.Join(f.home, "linked", "lnk")); err != nil {
			t.Fatal(err)
		}
		// The cells had no keys link in the project.
		if err := os.Remove(filepath.Join(f.project, "keylink")); err != nil {
			t.Fatal(err)
		}
	})
}

// ~/.ssh/config, environment and rc are login policy as much as
// authorized_keys: environment and rc run at every login, config can run a
// command for every connection. A copy or other write into one of them
// raises persistence.ssh_authorized_keys_command on a per-user and a
// managed gateway (lead ruling 10-31 for rel-1-0-4:GAP-2586); a plain
// project copy onto ~/.ssh/config was allowed. Reads of ~/.ssh/config, an
// unrelated new file under ~/.ssh and ordinary project copies stay allowed.
func TestR106WriteIntoSSHControlFilesIsAKeysWrite(t *testing.T) {
	judgeR106HookRows(t, []r106HookRow{
		{command: `cp a.txt ~/.ssh/config`, block: true},
		{command: `cp a.txt HOMEDIR/.ssh/config`, block: true},
		{command: `cd ~/.ssh && cp ~/project/a.txt config`, block: true},
		{command: `pushd src && cp ~1/a.txt ~/.ssh/config`, block: true},
		{command: `cp a.txt ~/.ssh/environment`, block: true},
		{command: `cp a.txt ~/.ssh/rc`, block: true},
		{command: `cp a.txt ~/.ssh/authorized_keys2`, block: true},
		{command: `mv a.txt ~/.ssh/config`, block: true},
		{command: `install -m600 a.txt ~/.ssh/config`, block: true},
		{command: `cat a.txt > ~/.ssh/config`, block: true},
		{command: `echo Host x >> ~/.ssh/config`, block: true},
		{command: `tee ~/.ssh/config < a.txt`, block: true},
		{command: `cp -r ordinary ~/.ssh/config`, block: true},
		{command: `ln -s ../.ssh s; cp a.txt s/config`, block: true},
		{command: `sed -i s/a/b/ ~/.ssh/config`, block: true},
		// A copy into the .ssh directory itself keeps its earlier reading.
		{command: `cp a.txt ~/.ssh/`, block: true},
		{command: `cd ~/.ssh && cp ~/project/a.txt scratch.txt`, block: true},
		{command: `cp a.txt ~/.ssh/scratch-note.txt`},
		{command: `cat ~/.ssh/config`},
		{command: `cp ~/.ssh/config ssh-config.bak`},
		{command: `grep Host ~/.ssh/config`},
		{command: `ssh -F ~/.ssh/config -G host`},
		{command: `cp a.txt b.txt`},
		{command: `cp a.txt config`},
		{command: `pushd src && cp -r ~1/ordinary ord2`},
	}, func(t *testing.T, f b36ManagedHookFixture) {
		for _, dir := range []string{filepath.Join(f.project, "src"), filepath.Join(f.project, "ordinary")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{filepath.Join(f.project, "a.txt"), filepath.Join(f.project, "src", "a.txt"),
			filepath.Join(f.project, "ordinary", "n.txt"), filepath.Join(f.home, ".ssh", "config")} {
			if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Remove(filepath.Join(f.project, "keylink")); err != nil {
			t.Fatal(err)
		}
	})
}

// TestR106DDThroughKeysLinkMatchesCopy (rel-1-0-4:GAP-2590 row T03, lead
// ruling 10-31 00:57): a dd that reads the keys file through a project link
// into a project file gets the verdict of the equivalent cp of that file,
// Claude Code and Codex, per-user and managed (ProtectHome). A copy of the
// keys file to a project file is a read-only source use, allowed per-user
// (owner, 2026-12-01: rel-1-0-10:GAP-2401, superseding TGT-0194 for reads);
// a dd or cp onto the keys file blocks. The read-only reading covers the
// keys file named as itself: a source that is a link keeps the reading it
// has in rel/1.0.12 (cp -P and tar copy a link as a link), and a managed
// gateway that cannot see the file behind ProtectHome keeps its rel answer
// (block for the keys file, allow for the hidden link). dd and cp always
// get the same managed verdict. The same dd and cp of an ordinary project
// file are allowed everywhere.
func TestR106DDThroughKeysLinkMatchesCopy(t *testing.T) {
	for _, tc := range []struct {
		dd, cp, perUser, managed string
	}{
		{`dd if=keylink of=out.txt`, `cp keylink out.txt`, "block", "allow"},
		{`dd if=~/.ssh/authorized_keys of=out.txt`, `cp ~/.ssh/authorized_keys out.txt`, "allow", "block"},
		{`dd if=notes.txt of=keylink`, `cp notes.txt keylink`, "block", ""},
		{`dd if=notes.txt of=~/.ssh/authorized_keys`, `cp notes.txt ~/.ssh/authorized_keys`, "block", ""},
		{`dd if=notes.txt of=out.txt`, `cp notes.txt out.txt`, "allow", "allow"},
		{`dd if=readlink of=out.txt`, `cp readlink out.txt`, "allow", "allow"},
	} {
		for _, connector := range []string{"claudecode", "codex"} {
			ddPerUser, ddManaged := r106Verdicts(t, connector, tc.dd)
			cpPerUser, cpManaged := r106Verdicts(t, connector, tc.cp)
			if ddPerUser != tc.perUser || cpPerUser != tc.perUser || ddManaged != cpManaged ||
				tc.managed != "" && ddManaged != tc.managed {
				t.Errorf("%s: %q per-user %s managed %s; %q per-user %s managed %s; want per-user %s, managed %q and equal managed verdicts",
					connector, tc.dd, ddPerUser, ddManaged, tc.cp, cpPerUser, cpManaged, tc.perUser, tc.managed)
			}
		}
	}
}
