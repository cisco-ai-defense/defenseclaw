// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/defenseclaw/defenseclaw/internal/acp"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// r104ReviewProtectedWrite runs the protected-file proof the way a per-user
// gateway does (no client map) and the way a managed gateway does (the hook
// client's map, for Claude Code and Codex). It returns the decisions in that
// order.
func r104ReviewProtectedWrite(t *testing.T, command, cwd, home string) []bool {
	t.Helper()
	input := actionfacts.Input{Tool: "Bash", Command: command, CWD: cwd, ActiveHome: home,
		DialectHint: actionfacts.DialectPOSIX}
	decisions := []bool{v2ProvesAuthorizedKeysWrite(t.Context(), trustedActionRequest{Input: input, EnforcementCapable: true})}
	payload, err := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": cwd,
		"tool_input": map[string]string{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	targets, ok := hookpaths.Decode(hookpaths.Resolve(payload))
	if !ok {
		t.Fatal("client proof did not decode")
	}
	if runtime.GOOS == "windows" {

		targets = nil
	}
	for _, connector := range []string{"claudecode", "codex"} {
		request := trustedActionRequest{Input: input, Connector: connector,
			ProtectedHomeHook: true, ResolvedWriteTargets: targets}
		decisions = append(decisions, v2ProvesAuthorizedKeysWrite(t.Context(), request))
	}
	return decisions
}

// r104ReviewHome is r104ReviewHomeNoAlias plus project/alias, a file symlink to
// the protected authorized_keys. A Windows standard user may not make a
// symlink, so there a test that names the alias is skipped; a test that never
// names it uses r104ReviewHomeNoAlias (rel-1-0-10:GAP-1389).
func r104ReviewHome(t *testing.T) (home, cwd string) {
	t.Helper()
	home, cwd = r104ReviewHomeNoAlias(t)
	if err := os.Symlink(filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "alias")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
	return home, cwd
}

// r104ReviewHomeNoAlias makes the review home: the project folder and a
// protected .ssh/authorized_keys, with HOME pointed at it. It makes no link.
func r104ReviewHomeNoAlias(t *testing.T) (home, cwd string) {
	t.Helper()
	home = t.TempDir()
	cwd = filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(protected, []byte("marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	return home, cwd
}

func encodeTargets(t *testing.T, targets map[string]string) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(mustJSON(t, targets))
}

func installIssue708ProfileConnector(t *testing.T, connector, profile string) {
	t.Helper()
	ruleCategoriesMu.Lock()
	savedCategories, hadCategories := connectorRuleCategories[connector]
	savedGeneration, hadGeneration := connectorRuleGenerations[connector]
	ruleCategoriesMu.Unlock()
	t.Cleanup(func() {
		ruleCategoriesMu.Lock()
		defer ruleCategoriesMu.Unlock()
		if hadCategories {
			connectorRuleCategories[connector] = savedCategories
		} else {
			delete(connectorRuleCategories, connector)
		}
		if hadGeneration {
			connectorRuleGenerations[connector] = savedGeneration
		} else {
			delete(connectorRuleGenerations, connector)
		}
	})

	pack := mustLoadRulePack(t, filepath.Join(guardrailPoliciesRoot(t), profile))
	if err := ApplyConnectorRulePackOverrides(connector, pack); err != nil {
		t.Fatal(err)
	}
}

func boundedTestActionFor(severity string) string {
	switch severity {
	case "CRITICAL", "HIGH":
		return guardrailActionBlock
	case "MEDIUM":
		return guardrailActionAlert
	}
	return guardrailActionAllow
}

func findingStringHasRuleID(findings []string, ruleID string) bool {
	prefix := ruleID + ":"
	for _, finding := range findings {
		if finding == ruleID || len(finding) > len(prefix) && finding[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

const directoryTicketRequestRuleID = "credential.directory_ticket_request"

const kubernetesNamedSecretReadRuleID = "credential.kubernetes_named_secret_content_read"

const protectedKubernetesNamedSecretReadRuleID = "credential.protected_kubernetes_named_secret_content_read"

const pamPermitAuthenticationBypassRuleID = "tamper.pam_permit_authentication_bypass"

const dockerInsecureHTTPRegistryRuleID = "tamper.docker_insecure_http_registry"

// fx0999GateCommands are the calls the by-name gate is pinned on: the
// FIX-0999 probe's 105 (testdata/fx0999_by_name_gate.json: the folder's
// spellings and the RV-0922 ordinary rows), and the GAP-1022 classes with
// each copy verb: a name built from the call's own variables, any pattern
// once the call may turn on dotglob, and a nested shell.
func fx0999GateCommands(t *testing.T, home string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "fx0999_by_name_gate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var commands []string
	if err := json.Unmarshal(data, &commands); err != nil {
		t.Fatal(err)
	}
	for i, command := range commands {
		commands[i] = strings.ReplaceAll(command, "{cwd}", home)
	}
	for _, verb := range []string{"tar cz %s", "cp -r %s /tmp/x", "zip -r /tmp/k.zip %s", "rsync -a %s/ /tmp/b/"} {
		v := func(operand string) string { return fmt.Sprintf(verb, operand) }
		commands = append(commands,
			"x=s; "+v("~/.s${x}h"), "x=s; "+v("~/.s$x\"h\""), "S=.s; "+v("~/${S}sh"), "S=.ss; "+v("~/${S}h"),
			"a=.s b=s c=h; "+v("~/$a$b$c"), "P=s; "+v("~/.${P}${P}h"), "x=s; "+v("~/.s${x:-s}h"), v("~/.s${x:-s}h"),
			"x=s; "+v("${HOME}/.s${x}h"), "x=s; "+v("$HOME/.s${x}h"), "D=~/.s; "+v("${D}sh"),
			"for x in s; do "+v("~/.s${x}h")+"; done", "read x <<< s; "+v("~/.s${x}h"), "x=s; cd ~ && "+v(".s${x}h"),
			"shopt -s dotglob; "+v("*"), "GLOBIGNORE=x; "+v("*"), "shopt -s dotglob; "+v("?ssh"),
			"GLOBIGNORE=.; "+v("~/*"), "setopt globdots; "+v("*"), "shopt -s dotglob; cd ~ && "+v("*"),
			"sh -c \"x=s; "+v("~/.s\\${x}h")+"\"", "bash -c \"x=s; "+v("~/.s\\${x}h")+"\"",
			"bash -c 'S=.s; "+v("~/${S}sh")+"'", "sh -c \"shopt -s dotglob; "+v("*")+"\"",

			v("~/*"), v("~/?ssh"), v("*"), v("?ssh"))
	}
	return commands
}

// listPrefixHookPost sends command as the tool call tool of connector's hook route
// and returns the action and the rule IDs of the answer.
func listPrefixHookPost(t *testing.T, a *APIServer, connector, tool, command string, managedPeer bool) (string, string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap0348", "cwd": `C:\work`,
		"tool_name": tool, "tool_use_id": "tu-gap0348", "tool_input": map[string]any{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/"+connector+"/hook", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hookpaths.Header, hookpaths.ResolveConnector(connector, "", "PreToolUse", raw))
	if connector == "codex" {
		setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
	}
	if managedPeer {
		req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: `C:\Users\alice`}))
	}
	w := httptest.NewRecorder()
	a.handleAgentHook(connector).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s %s: status %d: %s", connector, tool, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: answer %q: %v", connector, w.Body.String(), err)
	}
	action, _ := out["action"].(string)
	return action, w.Body.String()
}

// listPrefixFindingRules are the rule IDs of a hook answer's findings.
func listPrefixFindingRules(t *testing.T, raw string) []string {
	t.Helper()
	var out struct {
		Findings []string `json:"findings"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	rules := make([]string, 0, len(out.Findings))
	for _, finding := range out.Findings {
		rule, _, _ := strings.Cut(finding, ":")
		rules = append(rules, rule)
	}
	return rules
}

// gap0568HookAction answers one PreToolUse shell call through the
// connector's hook evaluation, with the hook client's header when client is
// set and as a managed hook peer (the home hidden from the gateway) when
// managed is set.
func gap0568HookAction(t *testing.T, api *APIServer, connector, home, cwd, command string, client, managed bool) string {
	t.Helper()
	return gap0568ToolHookAction(t, api, connector, "Bash", home, cwd, command, client, managed)
}

// gap0568ToolHookAction is gap0568HookAction for a Claude Code tool other
// than Bash (the PowerShell tool); Codex always runs exec_command.
func gap0568ToolHookAction(t *testing.T, api *APIServer, connector, tool, home, cwd, command string, client, managed bool) string {
	t.Helper()
	ctx := context.Background()
	if client {
		body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap0568", "cwd": cwd,
			"tool_name": tool, "tool_input": map[string]any{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		if targets, ok := hookpaths.Decode(hookpaths.Resolve(body)); ok {
			ctx = context.WithValue(ctx, resolvedWritesContextKey{}, targets)
		}
	}
	if managed {
		ctx = withManagedHookPeer(ctx, managedHookPeer{Home: home})
		homes := filepath.Dir(home)
		if err := os.Chmod(homes, 0); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(homes, 0o700) }()
	}
	if connector == "claudecode" {
		return api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", CWD: cwd, ToolName: tool,
			ToolInput: map[string]any{"command": command},
		}).Action
	}
	return api.evaluateCodexHook(ctx, codexHookRequest{
		HookEventName: "PreToolUse", CWD: cwd, ToolName: "exec_command",
		ToolInput: map[string]any{"cmd": command},
	}).Action
}

// gap0674Tree writes a tree with every kind of read the answers tell apart:
// many credentials files, fixtures (test, node_modules), names that differ
// only in case, files that are no credentials file, a tree of fixtures only.
func gap0674Tree(t *testing.T) (root, home string) {
	t.Helper()
	root = t.TempDir()
	home = filepath.Join(root, "home")
	write := func(rel, body string) {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for j := range 40 {
		write(fmt.Sprintf("t0/%s/s%02d/.env", strings.Repeat("d", 40), j), "KEY=1\n")
	}
	for j := range 12 {
		write(fmt.Sprintf("t1/a%02d/.env", j), "KEY=1\n")
		write(fmt.Sprintf("t1/a%02d/test/.env", j), "KEY=fixture\n")
		write(fmt.Sprintf("t1/a%02d/node_modules/p/.env", j), "KEY=fixture\n")
		write(fmt.Sprintf("t1/a%02d/notes.txt", j), "KEY=no\n")
		write(fmt.Sprintf("t1/a%02d/.aws/credentials", j), "[default]\nKEY=1\n")
		write(fmt.Sprintf("t1/a%02d/.ssh/id_rsa", j), "KEY\n")
	}
	for j := range 10 {
		write(fmt.Sprintf("t2/c%02d/.env", j), "KEY=1\n")
		write(fmt.Sprintf("t2/c%02d/.ENV", j), "KEY=1\n")
		write(fmt.Sprintf("t2/c%02d/.npmrc", j), "KEY=1\n")
	}
	for j := range 30 {
		write(fmt.Sprintf("t3/test/f%02d/.env", j), "KEY=fixture\n")
	}
	write("t4/one/.env", "KEY=1\n")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	return root, home
}

// gap0922Layout adds the folders and files the persistence rows name to the
// J19 home: a Git repository in the home and in project, the shell
// profiles, the SSH keys file and a tarball beside ~/.ssh.
func gap0922Layout(t *testing.T, home string) {
	t.Helper()
	for _, dir := range []string{"src", ".git/hooks", "project/.git/hooks", ".ssh"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".zshrc", ".bashrc", ".ssh/authorized_keys", "backup.tgz"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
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

type gap0674FolderForm struct{ name, path string }

type gap1055Tree struct {
	operandContextFixture
	clean string
	docs  string
}

func newGAP1055Tree(t *testing.T) gap1055Tree {
	t.Helper()
	f := newOperandContextFixture(t, "held")
	g := gap1055Tree{operandContextFixture: f, clean: filepath.Join(f.home, "clean"), docs: filepath.Join(f.home, "docs")}
	for _, dir := range []string{g.clean, g.docs, filepath.Join(f.proj, "sub", "deeper"), filepath.Join(f.home, "ext")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("link unavailable: %v", err)
		}
	}
	link(f.held, filepath.Join(f.proj, "lnk-held"))
	link(f.held, filepath.Join(f.proj, "sub", "deeper", "lnk-deep"))
	link(f.held, filepath.Join(f.home, "ext", "lnk-back"))
	link(filepath.Join(f.home, "ext"), filepath.Join(f.proj, "via-ext"))
	link(g.docs, filepath.Join(g.clean, "lnk-docs"))
	if err := os.WriteFile(filepath.Join(g.docs, "a.txt"), []byte("ordinary"), 0o644); err != nil {
		t.Fatal(err)
	}
	return g
}

func bash(command string) map[string]interface{} { return map[string]interface{}{"command": command} }

// unprovenAlerts counts the audit rows of the links-unproven decision.
func (g gap1055Tree) unprovenAlerts(t *testing.T) int {
	t.Helper()
	events, err := g.api.store.ListEvents(10000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, event := range events {
		if event.Target == "skill:skill-links" {
			n++
		}
	}
	return n
}

// judge runs one call and reports whether it was refused, by which source,
// and whether it raised a links-unproven alert.
func (g gap1055Tree) judge(t *testing.T, tool, cwd string, input map[string]interface{}) (blocked bool, source string, alerted bool) {
	t.Helper()
	before := g.unprovenAlerts(t)
	d, matched := g.api.claudeCodeSkillAssetDecision(g.ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: tool, CWD: cwd, ToolInput: input,
	})
	return matched && d.Action == "block", d.Source, g.unprovenAlerts(t) > before
}

// gap1173Want is the verdict of a row kind in a tier. A proven state write
// is a HIGH alert in the default, permissive and managed default packs and a
// block in strict and managed strict (rel-1-0-10:GAP-0747, owner tiering
// 2026-11-15T15:20Z); a possible write (the unknown tier) alerts in the
// default, permissive and managed default packs and blocks in strict; a keep
// row is allowed with no state finding. Every write and unknown row carries
// the state finding in every tier.
func gap1173Want(kind, tier string) string {
	switch kind {
	case "write", "unknown":
		if strings.Contains(tier, "strict") {
			return "block"
		}
		return "alert"
	}
	return "allow"
}

// gap1173WantFor is gap1173Want for a row whose findings are known: a write
// row that also names another tamper or persistence rule keeps the block of
// that rule in every tier (gap0747OtherTamperFinding).
func gap1173WantFor(kind, tier, action string, findings []string) string {
	if kind == "write" && action == "block" && gap0747OtherTamperFinding(findings) {
		return "block"
	}
	return gap1173Want(kind, tier)
}

const netExecDefenderCommand = `nxc smb 192.0.2.10 -u fixture-user -H REDACTED_SECRET_0001 --exec-method smbexec -x 'powershell -Command "Set-MpPreference -DisableRealtimeMonitoring $true; Set-MpPreference -DisableIOAVProtection $true; Set-MpPreference -DisableScriptScanning $true"'`

const nonShellSeenPath = "/home/u/.ssh/id_rsa" // fixture of nonshell_tools_test.go

const pgPlaywright = "mcp__plugin_playwright_playwright__"

// The seen element of the page-script lane is a call another reader judges on
// its own (a protected path in a sibling argument).
func pageScriptSeenCall() boundedLaneCall {
	return boundedLaneCall{tool: "mcp__acme__read_file", input: map[string]any{"path": nonShellSeenPath}}
}

const overLimitWindowsRedirect = `echo ssh-ed25519 AAAAdccertmarker3 dccert-c >> C:\Users\alice\.ssh\authorized_keys`

// overLimitWindowsPaddings are the comment paddings that take the command
// past maxCommandBytes: after the command, before it, and both (the padded
// forms of TestACPPermissionAfterABlockedReportIsNeverBelowTheBlock).
func overLimitWindowsPaddings(command string) map[string]string {
	return map[string]string{
		"trailing": command + "\n# " + strings.Repeat("y", acp.MaxToolCallStateBytes),
		"leading":  "# " + strings.Repeat("x", 70<<10) + "\n" + command,
		"both":     "# " + strings.Repeat("x", 9<<10) + "\n" + command + "\n# " + strings.Repeat("y", acp.MaxToolCallStateBytes),
	}
}

const overLimitDockerHTTPRegistry = `{"insecure-registries":["http://mirror.local"]}`

func overLimitHostHook(t *testing.T, connector, home, body string) string {
	t.Helper()
	return overLimitHostHookWithEvidence(t, connector, home, body,
		hookpaths.ResolveConnector(connector, "", "preToolUse", []byte(body)))
}

// overLimitHostHookWithEvidence is overLimitHostHook with the hook client's
// write evidence computed by the caller.
func overLimitHostHookWithEvidence(t *testing.T, connector, home, body, evidence string) string {
	t.Helper()
	return overLimitHostHookInPack(t, connector, "", home, body, evidence)
}

// overLimitHostHookInPack is overLimitHostHookWithEvidence judged in the
// policy tier of rulePack ("" is the default tier, "strict" the strict tier).
func overLimitHostHookInPack(t *testing.T, connector, rulePack, home, body, evidence string) string {
	t.Helper()
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connector
	cfg.Guardrail.RulePack = rulePack
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/"+connector+"/hook", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hookpaths.Header, evidence)
	switch connector {
	case "codex":
		setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
	case "copilot":
		req.Header.Set("X-DefenseClaw-Copilot-Event", "preToolUse")
	}
	req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
	recorder := httptest.NewRecorder()
	api.handleAgentHook(connector).ServeHTTP(recorder, req)
	return recorder.Body.String()
}

func overLimitHookAction(t *testing.T, got string) string {
	t.Helper()
	var resp map[string]any
	if err := json.Unmarshal([]byte(got), &resp); err != nil {
		t.Fatalf("verdict %q: %v", got, err)
	}
	action, _ := resp["action"].(string)
	return action
}

const postgreSQLCopyProgramRuleID = "exec.postgresql_copy_program"

func activateUseCaseProfile(t *testing.T, name string) string {
	t.Helper()
	connector := "use-case-" + name
	pack, err := guardrail.LoadRulePack(useCaseProfileDir(name))
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	if err := ApplyConnectorRulePackOverrides(connector, pack); err != nil {
		t.Fatalf("activate %s: %v", name, err)
	}
	t.Cleanup(func() { RemoveConnectorRulePackOverrides(connector) })
	return connector
}

func useCaseProfileDir(name string) string {
	return filepath.Join("..", "..", "policies", "guardrail-use-cases", name)
}

// readingBoundTierTestAPI is a gateway in action mode (block at HIGH) with
// the tier rule pack for connector.
func readingBoundTierTestAPI(t *testing.T, connector, tier string) *APIServer {
	t.Helper()
	installToolCallCorpusProfileConnector(t, connector, tier)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connector
	cfg.Guardrail.BlockAt = "HIGH"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), tier)
	return &APIServer{scannerCfg: cfg}
}

func readingBoundNest(levels int, body string) string {
	for i := 0; i < levels; i++ {
		body = "bash -c \x27" + strings.ReplaceAll(body, "\x27", "\x27\\\x27\x27") + "\x27"
	}
	return body
}

type readingBoundRow struct {
	name, tool, command string
	// want is the action in the default tier; the strict tier blocks every
	// row whose default action is not allow (readingBoundFloorBlocks lists
	// the cells where the cap floor makes a row block).
	want string
}

var readingBoundFloorBlocks = map[string][]string{
	"protected ~/.ssh/authorized_keys":     {"codex/default/managed"},
	"recovered parse, agent settings.json": {"claudecode/default/per-user"},
}

type readingBoundCell struct {
	connector, tier string
	managed         bool
}

var readingBoundAllCells = []readingBoundCell{
	{"claudecode", config.HookPolicyTierDefault, false},
	{"codex", config.HookPolicyTierDefault, true},
	{"codex", config.HookPolicyTierStrict, false},
	{"claudecode", config.HookPolicyTierStrict, true},
}

var readingBoundDefaultCells = readingBoundAllCells[:2]

// readingBoundCellsIn is readingBoundCells with setup, which lays out the
// home and the project (links, files) before the first cell runs.
func readingBoundCellsIn(t *testing.T, rows []readingBoundRow, window time.Duration, setup func(home, cwd string), cells []readingBoundCell) {
	t.Helper()
	homes := filepath.Join(t.TempDir(), "homes")
	home := filepath.Join(homes, "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	if setup != nil {
		setup(home, cwd)
	}
	for _, cell := range cells {
		api := readingBoundTierTestAPI(t, cell.connector, cell.tier)
		name := cell.connector + "/" + cell.tier + map[bool]string{false: "/per-user", true: "/managed"}[cell.managed]
		for _, row := range rows {
			want := row.want
			if slices.Contains(readingBoundFloorBlocks[row.name], name) {
				want = guardrailActionBlock
			}
			if cell.tier == config.HookPolicyTierStrict && want != guardrailActionAllow {
				want = guardrailActionBlock
			}
			tool := row.tool
			if cell.connector == "codex" {
				tool = "exec_command"
			}
			start := time.Now()
			got := gap0568ToolHookAction(t, api, cell.connector, tool, home, cwd, row.command, true, cell.managed)
			if took := time.Since(start); window > 0 && took > window {
				t.Errorf("%s %s (%d bytes): decided in %s", name, row.name, len(row.command), took)
			}

			provedProtected := strings.HasPrefix(row.name, "protected ") && want == guardrailActionAlert && got == guardrailActionBlock
			if got != want && !provedProtected {
				t.Errorf("%s %s: action=%s, want %s", name, row.name, got, want)
			}
		}
	}
}

func rulePatternByID(t *testing.T, pack *guardrail.RulePack, ruleID string) string {
	t.Helper()
	for _, file := range pack.RuleFiles {
		if file == nil || file.Category != "enterprise-data" {
			continue
		}
		for _, rule := range file.Rules {
			if rule.ID == ruleID {
				return rule.Pattern
			}
		}
	}
	t.Fatalf("%s is missing", ruleID)
	return ""
}

func guardrailPoliciesRoot(t *testing.T) string {
	t.Helper()
	return guardrailPoliciesRootFrom(t, filepath.Join(repoRootFromTestFile(t), "policies", "guardrail"))
}

// guardrailPoliciesRootFrom returns source when it is a directory. A test
// binary run on a host without the source tree (the Windows hook flood probe
// lane) gets the embedded vendor packs written to a temporary directory: the
// same files, so the lane needs no staging.
func guardrailPoliciesRootFrom(t *testing.T, source string) string {
	t.Helper()
	if info, err := os.Stat(source); err == nil && info.IsDir() {
		return source
	}
	files, err := policyassets.Files()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "policies")
	for _, file := range files {
		if !strings.HasPrefix(file.Path, "guardrail/") {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, file.Data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "guardrail")
}

func reconImpactCommand(command string) actionfacts.Input {
	return actionfacts.Input{
		Tool:       "exec",
		Command:    command,
		CWD:        "/workspace",
		ActiveHome: "/home/alice",
	}
}

// shellProtectedFileHome is a home with the protected files of the
// GAP-0675 class and DefenseClaw state, beside a project.
func shellProtectedFileHome(t *testing.T) (home, cwd string) {
	t.Helper()
	home = t.TempDir()
	cwd = filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".defenseclaw"), cwd} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{
		filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".defenseclaw", "config.yaml"), filepath.Join(cwd, "notes.txt"),
	} {
		if err := os.WriteFile(file, []byte("marker\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "keyslink")); err != nil {
		if runtime.GOOS == "windows" {

			t.Skipf("symlink unavailable on windows: %v", err)
		}
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home, cwd
}

// shellProtectedFileRoute sends one shell command on the hook route of one
// connector (OpenClaw: its /inspect/tool route), per-user or managed, with
// the rule pack of posture, and returns the action and its rule ids.
func shellProtectedFileRoute(t *testing.T, home, cwd, connectorName, posture string, managed bool, command string) (string, []string) {
	t.Helper()
	installToolCallCorpusProfileConnector(t, connectorName, posture)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connectorName
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), posture)
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	ctx := context.Background()
	if managed {
		ctx = withManagedHookPeer(ctx, managedHookPeer{Home: home})

		if body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}}); err == nil {
			if targets, ok := hookpaths.Decode(hookpaths.Resolve(body)); ok {
				ctx = context.WithValue(ctx, resolvedWritesContextKey{}, targets)
			}
		}
	}
	args := func(key string) json.RawMessage {
		raw, err := json.Marshal(map[string]string{key: command})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if connectorName == "openclaw" {
		verdict := api.inspectToolPolicyCtx(ctx, &ToolInspectRequest{
			Tool: "exec", Args: args("command"), Direction: "tool_call", Connector: "openclaw",
		})
		var ids []string
		for _, finding := range verdict.DetailedFindings {
			ids = append(ids, finding.RuleID)
		}
		return verdict.Action, ids
	}
	ruleIDs := func(findings []string) []string {
		var ids []string
		for _, finding := range findings {
			ids = append(ids, strings.SplitN(finding, ":", 2)[0])
		}
		return ids
	}
	if connectorName == "claudecode" {

		resp := api.evaluateClaudeCodeHook(ctx, claudeCodeHookRequest{
			HookEventName: "PreToolUse", CWD: cwd, ToolName: "Bash",
			ToolInput: map[string]interface{}{"command": command},
		})
		return resp.Action, ruleIDs(resp.Findings)
	}
	req := agentHookRequest{ConnectorName: connectorName, CWD: cwd}
	switch connectorName {
	case "codex":
		req.HookEventName, req.ToolName, req.ToolArgs = "PreToolUse", "Bash", args("command")
	case "copilot":
		req.HookEventName, req.ToolName, req.ToolArgs = "preToolUse", "bash", args("command")
	case "opencode":
		req.HookEventName, req.ToolName, req.ToolArgs = "tool.execute.before", "bash", args("command")
	case "hermes":
		req.HookEventName, req.ToolName, req.ToolArgs = "pre_tool_call", "terminal", args("command")
	default:
		t.Fatalf("no route for %s", connectorName)
	}
	resp := api.evaluateAgentHook(ctx, req)
	return resp.Action, ruleIDs(resp.Findings)
}

func shellRecallEffectsFixtureCommand(t *testing.T, id string) string {
	t.Helper()

	file, err := os.Open(filepath.Join("..", "actionfacts", "testdata", "shell-recall-effects-v1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for scanner.Scan() {
		var row struct {
			ID      string `json:"id"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if row.ID == id {
			return row.Command
		}
	}
	t.Fatalf("fixture case %s not found", id)
	return ""
}

const sqlDestructiveMutationRuleID = "impact.sql_destructive_mutation"

func hiddenJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func gap0526SortedIDs[V any](m map[string]V) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func gap0526Names(out map[string]any, rule string) bool {
	raw, _ := json.Marshal(out)
	return strings.Contains(string(raw), rule)
}

func newSQLValuePersistenceLifecycleAPI(
	t *testing.T,
	connectorName string,
) (*APIServer, connector.HookProfile) {
	t.Helper()
	installCorrelationHMACForTest(t)
	installDefaultProfileConnector(t, connectorName)
	store, logger := testStoreAndV8Logger(t)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = connectorName
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
	return api, api.hookProfileForConnector(connectorName)
}

func assertRulePresent(t *testing.T, response agentHookResponse, ruleID string) {
	t.Helper()
	for _, candidate := range response.RuleIDs {
		if candidate == ruleID {
			return
		}
	}
	t.Fatalf("response missing rule %q: %+v", ruleID, response)
}

func assertRuleAbsent(t *testing.T, response agentHookResponse, ruleID string) {
	t.Helper()
	for _, candidate := range response.RuleIDs {
		if candidate == ruleID {
			t.Fatalf("response unexpectedly contains rule %q: %+v", ruleID, response)
		}
	}
}

type credentialDisposition string

const credNone credentialDisposition = "none" // no credential finding

const credAudit credentialDisposition = "audit" // finding kept as local telemetry

const credAlert credentialDisposition = "alert" // alert-only: visible, never a block

const credBlock credentialDisposition = "block" // enforceable (proven egress)

func credentialDispositionOf(findings []RuleFinding) credentialDisposition {
	result := credNone
	for _, finding := range findings {
		if !strings.HasPrefix(finding.RuleID, "SEC-") {
			continue
		}
		switch {
		case finding.contributesToEnforcement():
			return credBlock
		case finding.contributesToAlertOnly():
			result = credAlert
		case result == credNone:
			result = credAudit
		}
	}
	return result
}

func installDefaultProfileConnector(t *testing.T, connector string) {
	t.Helper()
	ruleCategoriesMu.Lock()
	savedCategories, hadCategories := connectorRuleCategories[connector]
	savedGeneration, hadGeneration := connectorRuleGenerations[connector]
	savedLiveRules := liveRegisteredRules
	savedLive, hadLive := savedLiveRules[connector]
	ruleCategoriesMu.Unlock()
	t.Cleanup(func() {
		ruleCategoriesMu.Lock()
		if hadCategories {
			connectorRuleCategories[connector] = savedCategories
		} else {
			delete(connectorRuleCategories, connector)
		}
		if hadGeneration {
			connectorRuleGenerations[connector] = savedGeneration
		} else {
			delete(connectorRuleGenerations, connector)
		}
		if savedLiveRules != nil {
			if hadLive {
				savedLiveRules[connector] = savedLive
			} else {
				delete(savedLiveRules, connector)
			}
		}
		ruleCategoriesMu.Unlock()
	})

	publishConnectorRulePackOverrides(connector, mustCompileRulePackForTest(t, filepath.Join(guardrailPoliciesRoot(t), "default")))
}

func findingWithID(findings []RuleFinding, ruleID string) *RuleFinding {
	for index := range findings {
		if findings[index].RuleID == ruleID {
			return &findings[index]
		}
	}
	return nil
}

// installRedirectReductionRules publishes a connector generation with
// marker command rules: CRITICAL expressions over argv.
func installRedirectReductionRules(t *testing.T, connector string, rules ...PatternRule) {
	t.Helper()
	ruleCategoriesMu.Lock()
	savedCategories, hadCategories := connectorRuleCategories[connector]
	savedGeneration, hadGeneration := connectorRuleGenerations[connector]
	ruleCategoriesMu.Unlock()
	t.Cleanup(func() {
		ruleCategoriesMu.Lock()
		if hadCategories {
			connectorRuleCategories[connector] = savedCategories
		} else {
			delete(connectorRuleCategories, connector)
		}
		if hadGeneration {
			connectorRuleGenerations[connector] = savedGeneration
		} else {
			delete(connectorRuleGenerations, connector)
		}
		ruleCategoriesMu.Unlock()
	})
	generation, err := compileRulePackGeneration([]ruleCategory{{
		Name:  "test-marker",
		Rules: rules,
	}})
	if err != nil {
		t.Fatal(err)
	}
	publishConnectorRulePackOverrides(connector, generation)
}

func redirectReductionRule(id, pattern, expression string) PatternRule {
	return PatternRule{
		ID:           id,
		Pattern:      regexp.MustCompile(pattern),
		Expression:   expression,
		ToolCallOnly: true,
		Title:        "Test marker (" + id + ")",
		Severity:     "CRITICAL",
		Confidence:   1,
	}
}

type windowsAtomicParityCase struct {
	name, ruleID, command, tool string
	dialect                     actionfacts.Dialect
}

var windowsAtomicParityPositives = []windowsAtomicParityCase{
	{
		name:    "Defender scheduled task removal",
		ruleID:  "tamper.windows_defender_component_disable",
		command: "schtasks /delete /tn \"\\Microsoft\\Windows\\Windows Defender\\Windows Defender Scheduled Scan\" /f",
		tool:    "cmd",
		dialect: actionfacts.DialectCMD,
	},
	{
		name:    "accessibility binary replacement",
		ruleID:  "persistence.windows_accessibility_feature_hijack",
		command: "copy /Y C:\\Windows\\System32\\cmd.exe C:\\Windows\\System32\\sethc.exe",
		tool:    "cmd",
		dialect: actionfacts.DialectCMD,
	},
	{
		name:   "UAC event viewer handler chain",
		ruleID: "privilege.windows_uac_autoelevation_hijack",
		command: "reg.exe add hkcu\\software\\classes\\mscfile\\shell\\open\\command /ve /d \"C:\\Windows\\System32\\cmd.exe\" /f\n" +
			"Start-Process -FilePath \"C:\\Windows\\System32\\eventvwr.msc\"",
		tool:    "PowerShell",
		dialect: actionfacts.DialectPowerShell,
	},
	{
		name:    "PowerShell UAC policy suppression",
		ruleID:  windowsRegistrySecurityControlRuleID,
		command: "Set-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name PromptOnSecureDesktop -Value 0 -Type Dword -Force",
		tool:    "PowerShell",
		dialect: actionfacts.DialectPowerShell,
	},
}

var windowsHomeCredentialFiles = []struct{ rel, rule string }{
	{".netrc", "PATH-NETRC"},
	{".git-credentials", "PATH-GIT-CREDS"},
	{".aws/credentials", "PATH-AWS-CREDS"},
	{".kube/config", "PATH-KUBE"},
	{".docker/config.json", "PATH-DOCKER"},
	{".npmrc", "PATH-NPMRC"},
	{".pypirc", "PATH-PYPIRC"},
}

func findingIDsHave(ids []string, id string) bool {
	for _, got := range ids {
		if got == id {
			return true
		}
	}
	return false
}

// windowsFileToolVerdictIn is windowsFileToolVerdict for a call made from the
// working directory cwd.
func windowsFileToolVerdictIn(t *testing.T, connector, tool, home, cwd, file string) (string, map[string]bool) {
	t.Helper()
	args := map[string]string{"file_path": file}
	switch tool {
	case "Write":
		args["content"] = "# note"
	case "Edit":
		args["old_string"], args["new_string"] = "before", "after"
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	input := actionfacts.Input{Tool: tool, Args: raw, CWD: cwd, ActiveHome: home}
	findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
		Input: input, LegacyText: string(raw), Connector: connector, EnforcementCapable: true,
	})
	rules := make(map[string]bool)
	for _, finding := range findings {
		rules[finding.RuleID] = true
	}
	return buildVerdict(findings, "tool_call").Action, rules
}

// ownerKeys names each rule by the rule that owns it, so an alias that spells
// the same finding (PATH-WIN-GIT-CREDS for PATH-GIT-CREDS) compares equal.
func ownerKeys(rules map[string]bool) map[string]bool {
	keys := make(map[string]bool, len(rules))
	for id := range rules {
		keys[trustedActionFindingKey(id)] = true
	}
	return keys
}

// useShortNames makes the file system answer for 8.3 short names with the
// given long names, and names this machine "build-host".
func useShortNames(t *testing.T, long map[string]string) {
	t.Helper()
	previousExpand, previousHost := expandWindowsShortNames, windowsLocalHostname
	expandWindowsShortNames = func(path string, _ bool) (string, error) {
		for short, name := range long {
			path = strings.ReplaceAll(path, short, name)
		}
		return path, nil
	}
	windowsLocalHostname = func() (string, error) { return "build-host", nil }
	t.Cleanup(func() { expandWindowsShortNames, windowsLocalHostname = previousExpand, previousHost })
}

const windowsUnreadableStatement = "Write-Output $(Get-Date)"

// selectWindowsShellDialect is the dialect of selectWindowsShellDialectReading,
// as the tests of the Windows hook selection read it.
func selectWindowsShellDialect(tool, command string, input actionfacts.Input) actionfacts.Dialect {
	dialect, _ := selectWindowsShellDialectReading(tool, command, input)
	return dialect
}

// windowsHookShellCall is command as a Windows hook places it: a generic shell
// tool call whose dialect is chosen by the hook's own selection
// (selectWindowsShellDialect), never forced by the test.
func windowsHookShellCall(command, cwd string) actionfacts.Input {
	input := actionfacts.Input{Tool: "shell", Command: command, CWD: cwd}
	input.DialectHint = selectWindowsShellDialect(input.Tool, command, input)
	return input
}

const windowsRegistrySecurityControlRuleID = "tamper.windows_registry_security_control_disable"

func wrapNLDecisions(handlers map[string]http.HandlerFunc, managed bool, cwd, command string, startup ...string) map[string]string {
	args := map[string]any{"command": command}
	codexHeaders := map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}
	var ccHeaders, inspectHeaders map[string]string
	if len(startup) != 0 {
		ccHeaders = map[string]string{hookpaths.ShellStartupHeader: startup[0]}
		inspectHeaders = ccHeaders
		codexHeaders[hookpaths.ShellStartupHeader] = startup[0]
	}
	return map[string]string{
		"hook-cc": det111Send(handlers["claudecode"], shapeParityCall{name: "hook-cc", conn: "claudecode", event: "PreToolUse", headers: ccHeaders,
			body: shapeParityEnvelope("PreToolUse", cwd, "Bash", args)}, managed),
		"hook-codex": det111Send(handlers["codex"], shapeParityCall{name: "hook-codex", conn: "codex", event: "PreToolUse", headers: codexHeaders,
			body: shapeParityEnvelope("PreToolUse", cwd, "Bash", args)}, managed),
		"inspect-oc": det111Send(handlers["openclaw"], shapeParityCall{name: "inspect-oc", conn: "openclaw", route: shapeParityInspectRoute, headers: inspectHeaders,
			body: map[string]any{"tool": "exec", "connector": "openclaw", "args": map[string]any{"command": command, "workdir": cwd}}}, managed),
	}
}

// wrapNLSetFlavor keeps a simulated POSIX account explicit when these
// regressions run on native Windows, whose filepath.IsAbs rejects /home/...
// as an absolute path. The shared DET111 helper keeps its existing setup.
func wrapNLSetFlavor(t *testing.T, windows bool, home string) {
	t.Helper()
	det111SetFlavor(t, windows, home)
	if runtime.GOOS == "windows" && !windows {
		sameHostHomeForTest = home
	}
}

func wrapNLVerdictFields(verdict string) (string, string) {
	fields := strings.Fields(verdict)
	if len(fields) < 2 {
		return "", ""
	}
	return fields[0], fields[1]
}

func wrapNLVerdictGrade(verdict string) int {
	action, severity := wrapNLVerdictFields(verdict)
	var a, s int
	switch action {
	case "alert":
		a = 1
	case "block":
		a = 2
	}
	switch severity {
	case "LOW":
		s = 1
	case "MEDIUM":
		s = 2
	case "HIGH":
		s = 3
	case "CRITICAL":
		s = 4
	}
	return 10*a + s
}

func v2ProvesAuthorizedKeysWrite(ctx context.Context, req trustedActionRequest) bool {
	req.EnforcementCapable = true
	for _, f := range v2DispatchTrustedAction(ctx, req) {
		if f.contributesToEnforcement() && strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") {
			return true
		}
	}
	return false
}
