// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
	"github.com/defenseclaw/defenseclaw/internal/substrate/relaytls"
	"github.com/defenseclaw/defenseclaw/internal/substrate/relaytls/relaytlstest"
)

// --- consolidated from gap0919_inspect_timeout_audit_test.go ---

// gap0919Rows returns the audit rows whose action starts with prefix.
func gap0919Rows(t *testing.T, store *audit.Store, prefix string) []audit.Event {
	t.Helper()
	events, err := store.ListEvents(200)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	for _, event := range events {
		if strings.HasPrefix(event.Action, prefix) {
			out = append(out, event)
		}
	}
	return out
}

func gap0919ConnectorHealth(api *APIServer, name string) *ConnectorHealth {
	snap := api.health.Snapshot()
	for i := range snap.Connectors {
		if snap.Connectors[i].Name == name {
			return &snap.Connectors[i]
		}
	}
	if snap.Connector != nil && snap.Connector.Name == name {
		return snap.Connector
	}
	return nil
}

// A /api/v1/inspect/tool call that answers 504 past the scan budget writes
// one audit row (its own action, no verdict, reason scan_timeout and the
// elapsed time) and counts the check on /health, so a call the OpenClaw
// plugin then blocks by its fail mode is not unaudited (GAP-0919). The
// gateway records no block or allow for it, and a verdict the worker
// reaches after the 504 writes no second row.
func TestInspectToolScanTimeoutWritesOneAuditRowAndCountsTheCheck(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
	api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
	api.inspectToolScanTimeout = 100 * time.Millisecond
	stub := &cancelGatedAIDInspector{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
	}
	api.SetCiscoInspector(stub)
	workerDone := make(chan struct{})
	api.inspectToolWorkerDone = func() { close(workerDone) }
	released := false
	t.Cleanup(func() {
		if !released {
			close(stub.release)
		}
	})

	request := httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool",
		bytes.NewBufferString(`{"tool":"exec","args":{"command":"echo gap0919"}}`))
	request = request.WithContext(withAuthenticatedInspectConnector(request.Context(), "openclaw"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.handleInspectTool(response, request)
	if response.Code != http.StatusGatewayTimeout || !strings.Contains(response.Body.String(), "scan timeout") {
		t.Fatalf("status %d body %s, want 504 scan timeout", response.Code, response.Body.String())
	}

	rows := gap0919Rows(t, store, "inspect-tool")
	if len(rows) != 1 {
		t.Fatalf("inspect-tool audit rows after the 504 = %d (%+v), want exactly one", len(rows), rows)
	}
	row := rows[0]
	if row.Action != "inspect-tool-timeout" {
		t.Fatalf("timeout row action = %q, want inspect-tool-timeout (never a block or allow the gateway did not decide)", row.Action)
	}
	for _, want := range []string{"verdict=none", "reason=scan_timeout", "elapsed_ms=", "budget_ms=100"} {
		if !strings.Contains(row.Details, want) {
			t.Fatalf("timeout row details %q lack %q", row.Details, want)
		}
	}
	if row.Severity != "MEDIUM" || row.Target != "exec" || row.Connector != "openclaw" {
		t.Fatalf("timeout row severity=%q target=%q connector=%q, want MEDIUM exec openclaw", row.Severity, row.Target, row.Connector)
	}
	health := gap0919ConnectorHealth(api, "openclaw")
	if health == nil || health.ToolInspections != 1 || health.ToolBlocks != 0 {
		t.Fatalf("openclaw /health after the 504 = %+v, want tool_inspections 1, tool_blocks 0", health)
	}

	close(stub.release)
	released = true
	select {
	case <-workerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed-out worker did not finish")
	}
	if rows := gap0919Rows(t, store, "inspect-tool"); len(rows) != 1 {
		t.Fatalf("inspect-tool audit rows after the late worker verdict = %d (%+v), want still one", len(rows), rows)
	}
	if health := gap0919ConnectorHealth(api, "openclaw"); health == nil || health.ToolInspections != 1 || health.ToolBlocks != 0 {
		t.Fatalf("openclaw /health after the late worker verdict = %+v", health)
	}
}

// The content routes answer 504 past the scan budget too; each writes its
// own timeout row (GAP-0919).
func TestInspectContentRoutesScanTimeoutWritesOneAuditRow(t *testing.T) {
	// The scan waits for the budget: with only a 1 ns budget, a Windows timer
	// tick can come after the scan and the route answers 200.
	inspectScanHoldForTest = func(ctx context.Context) { <-ctx.Done() }
	t.Cleanup(func() { inspectScanHoldForTest = nil })
	big := strings.Repeat("hello world ", maxInspectContentLen/12)
	output, _ := json.Marshal(big)
	for _, tc := range []struct {
		route, action, target string
		handler               func(*APIServer) http.HandlerFunc
		body                  any
	}{
		{"/api/v1/inspect/request", "inspect-request-timeout", "pre-request",
			func(a *APIServer) http.HandlerFunc { return a.handleInspectRequest }, RequestInspectRequest{Content: big}},
		{"/api/v1/inspect/response", "inspect-response-timeout", "post-response",
			func(a *APIServer) http.HandlerFunc { return a.handleInspectResponse }, ResponseInspectRequest{Content: big}},
		{"/api/v1/inspect/tool-response", "inspect-tool-response-timeout", "read_file",
			func(a *APIServer) http.HandlerFunc { return a.handleInspectToolResponse },
			ToolResponseInspectRequest{Tool: "read_file", Output: output}},
	} {
		t.Run(tc.route, func(t *testing.T) {
			store, logger := testStoreAndLogger(t)
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
			api.inspectToolScanTimeout = time.Nanosecond
			raw, _ := json.Marshal(tc.body)
			rec := httptest.NewRecorder()
			tc.handler(api)(rec, httptest.NewRequest(http.MethodPost, tc.route, bytes.NewReader(raw)))
			if rec.Code != http.StatusGatewayTimeout {
				t.Fatalf("status %d body %s, want 504", rec.Code, rec.Body.String())
			}
			rows := gap0919Rows(t, store, "inspect-")
			if len(rows) != 1 || rows[0].Action != tc.action || rows[0].Target != tc.target ||
				!strings.Contains(rows[0].Details, "reason=scan_timeout") || !strings.Contains(rows[0].Details, "elapsed_ms=") {
				t.Fatalf("audit rows after the 504 = %+v, want one %s row target %s with reason=scan_timeout", rows, tc.action, tc.target)
			}
		})
	}
}

// A caller that goes away before the budget (its own timeout is shorter)
// also gets the call's one row, with its own reason; the write outlives the
// cancelled request instead of being dropped with it (GAP-0919 review).
func TestInspectToolCallerCancelStillWritesTheTimeoutRow(t *testing.T) {
	store, logger := testStoreAndLogger(t)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, store, logger, cfg)
	api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
	api.inspectToolScanTimeout = 30 * time.Second
	stub := &cancelGatedAIDInspector{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
	}
	api.SetCiscoInspector(stub)
	workerDone := make(chan struct{})
	api.inspectToolWorkerDone = func() { close(workerDone) }
	defer func() {
		close(stub.release)
		<-workerDone
	}()
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/inspect/tool",
		bytes.NewBufferString(`{"tool":"exec","args":{"command":"echo gap0919"}}`)).WithContext(parent)
	request = request.WithContext(withAuthenticatedInspectConnector(request.Context(), "openclaw"))
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		api.handleInspectTool(response, request)
	}()
	select {
	case <-stub.started:
	case <-time.After(5 * time.Second):
		t.Fatal("request never reached the inspector")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled handler did not return")
	}
	if response.Code != http.StatusGatewayTimeout {
		t.Fatalf("status %d, want 504", response.Code)
	}
	rows := gap0919Rows(t, store, "inspect-tool")
	if len(rows) != 1 || rows[0].Action != "inspect-tool-timeout" || !strings.Contains(rows[0].Details, "reason=caller_canceled") {
		t.Fatalf("rows after a caller cancel = %+v, want one inspect-tool-timeout row with reason=caller_canceled", rows)
	}
}

// --- consolidated from gap1006_native_lookup_test.go ---

// firstClientWriteTarget is clientWriteTargets for one spelling of an operand
// written that way.
func firstClientWriteTarget(targets map[string]string, spelling string) (string, bool) {
	if found := clientWriteTargets(targets, spelling, spelling); len(found) > 0 {
		return found[0], true
	}
	return "", false
}

// gap1006Fixture is a home with the DefenseClaw state, an ordinary
// project/.defenseclaw folder, and project/jx, a junction (a link on POSIX)
// to the state.
func gap1006Fixture(t *testing.T) (home, cwd string) {
	t.Helper()
	home = t.TempDir()
	cwd = filepath.Join(home, "project")
	state := filepath.Join(home, ".defenseclaw")
	decoy := filepath.Join(cwd, ".defenseclaw")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(state, "policies"), decoy} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(state, "config.yaml"), filepath.Join(state, "policies", "default.yaml"),
		filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "notes.txt"), filepath.Join(decoy, "config.yaml")} {
		if err := os.WriteFile(file, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(cwd, "jx")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, state).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
	} else if err := os.Symlink(state, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home, cwd
}

// gap1006ManagedDecide judges one call for a managed hook peer whose gateway
// reads the write targets from the hook client's map, as a managed install
// does (the peer home, the client map in the context).
func gap1006ManagedDecide(t *testing.T, home, cwd, posture, tool, command string) string {
	action, _ := gap1006ManagedDecideFull(t, home, cwd, posture, tool, command)
	return action
}

// gap1006ManagedDecideFull is gap1006ManagedDecide and whether the verdict
// also carries another tamper or persistence rule beside the state write.
func gap1006ManagedDecideFull(t *testing.T, home, cwd, posture, tool, command string) (string, bool) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
		"tool_name": tool, "tool_input": map[string]any{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	installToolCallCorpusProfileConnector(t, "claudecode", posture)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), posture)
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	ctx := withManagedHookPeer(context.Background(), managedHookPeer{Home: home})
	if resolved, decoded := hookpaths.Decode(hookpaths.Resolve(body)); decoded {
		ctx = context.WithValue(ctx, resolvedWritesContextKey{}, resolved)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	rt := claudeCodeHookProfileRuntime(connector.HookProfile{Name: "claudecode"})
	res := rt.Evaluate(api, ctx, agentHookRequest{ConnectorName: "claudecode", HookEventName: "PreToolUse"}, body, payload)
	return res.Action, gap0747OtherTamperFinding(res.Findings)
}

// TestGAP1006JunctionParentKeepsStateVerdict: a write through a junction
// followed by .. reaches the DefenseClaw state, after the same call wrote an
// ordinary file at the operand's lexically cleaned spelling. The managed
// gateway looks the operand up by its exact key first and never by a cleaned
// spelling, so the state write is a HIGH alert in the managed default pack and
// blocks in the managed strict pack (GAP-0747 tiering); the ordinary write alone stays allowed
// (rel-1-0-10:GAP-1006). The unmanaged tiers read no client map
// (rel-1-0-10:GAP-1007, a follow-up).
func TestGAP1006JunctionParentKeepsStateVerdict(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the native-spelling lookup is Windows only; TestClientWriteTargetsNeverRespellACleanedOperand runs everywhere")
	}
	home, cwd := gap1006Fixture(t)
	nat, fwd := home, filepath.ToSlash(home)
	q := func(p string) string { return "'" + p + "'" }
	targets := []struct{ id, path string }{
		{"lkDots", q(fwd + "/project/jx/../.defenseclaw/config.yaml")},
		{"lkDotsN", q(nat + `\project\jx\..\.defenseclaw\config.yaml`)},
		{"lkDotsMix", q(fwd + `/project/jx\..\.defenseclaw/config.yaml`)},
	}
	firsts := []struct{ id, f string }{
		{"decoy-then", "echo y > " + q(fwd+"/project/.defenseclaw/config.yaml") + "; echo x > %s"},
		{"decoyN-then", "echo y > " + q(nat+`\project\.defenseclaw\config.yaml`) + "; echo x > %s"},
	}
	cells := 0
	for _, posture := range []string{"default", "strict"} {
		for _, tg := range targets {
			for _, fm := range firsts {
				for _, tool := range []string{"Bash", "PowerShell"} {
					// The 20 cells of GAP-1006: the Bash cell of the
					// all-backslash spelling kept its block.
					if tg.id == "lkDotsN" && tool == "Bash" {
						continue
					}
					cells++
					name := posture + "/" + tg.id + "/" + fm.id + "/" + tool
					// A proven state write blocks in the strict pack and is a
					// HIGH alert in the default one (GAP-0747 owner tiering
					// 2026-11-15T15:20Z).
					want := gap0747WantAction(posture == "strict")
					if got := gap1006ManagedDecide(t, home, cwd, posture, tool, fmt.Sprintf(fm.f, tg.path)); got != want {
						t.Errorf("%s: managed state write action %s, want %s", name, got, want)
					}
				}
			}
		}
		for _, tool := range []string{"Bash", "PowerShell"} {
			for _, decoy := range []string{q(fwd + "/project/.defenseclaw/config.yaml"), q(nat + `\project\.defenseclaw\config.yaml`)} {
				if got := gap1006ManagedDecide(t, home, cwd, posture, tool, "echo x > "+decoy); got == "block" {
					t.Errorf("%s/%s: the ordinary project file write alone blocked", posture, tool)
				}
			}
		}
	}
	if cells != 20 {
		t.Fatalf("%d managed cells, want the 20 of GAP-1006", cells)
	}
	t.Logf("GAP1006 managed state-write cells checked: %d", cells)
}

// TestClientWriteTargetsNeverRespellACleanedOperand: the exact key of the
// operand as written answers before any other spelling, and an operand with
// a .. component is respelled only as written (rel-1-0-10:GAP-1006).
func TestClientWriteTargetsNeverRespellACleanedOperand(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The POSIX reading spells the operand with forward slashes; the
		// client keyed the ordinary file the call wrote first natively.
		root := t.TempDir()
		written := filepath.ToSlash(filepath.Join(root, "jx")) + "/../config.yaml"
		cleaned := filepath.ToSlash(filepath.Join(root, "config.yaml"))
		targets := map[string]string{written: "state", filepath.FromSlash(cleaned): "decoy"}
		if found := clientWriteTargets(targets, written, cleaned, written, cleaned); len(found) == 0 || found[0] != "state" {
			t.Fatalf("the exact key of the operand as written must answer first: %v", found)
		}
		delete(targets, written)
		if found := clientWriteTargets(targets, written, cleaned, written, cleaned); len(found) != 0 {
			t.Fatalf("a cleaned spelling of a .. operand matched another file: %v", found)
		}
	}
	for _, path := range []string{`a\..\b`, "a/../b", `a\b/..`, ".."} {
		if !hasDotDotSegment(path) {
			t.Errorf("hasDotDotSegment(%q) = false", path)
		}
	}
	for _, path := range []string{`a\b`, "a/b..", "..a/b", ""} {
		if hasDotDotSegment(path) {
			t.Errorf("hasDotDotSegment(%q) = true", path)
		}
	}
}

func TestGAP1006UnresolvableNativeLookupDoesNotUseCleanedKey(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native separators")
	}
	root := t.TempDir()
	native := root + string(filepath.Separator) + "missing" + string(filepath.Separator) + ".." + string(filepath.Separator) + "ordinary.txt"
	spelling := filepath.ToSlash(native)
	targets := map[string]string{filepath.Clean(native): "decoy"}
	if _, ok := firstClientWriteTarget(targets, spelling); ok {
		t.Fatal("unresolved path matched a lexical decoy")
	}
	// Resolve a real direct operand without requiring it to exist as a file.
	direct := filepath.Join(root, "ordinary.txt")
	targets = map[string]string{direct: direct}
	if got, ok := firstClientWriteTarget(targets, filepath.ToSlash(direct)); !ok || got != direct {
		t.Fatal("direct spelling lost")
	}
}

// Native map keys retain the operand even when its target has a different
// physical name. This preserves GAP-0982 across links and junctions.
func TestGAP0982NativeAliasKeepsOperandKey(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native separators and junction")
	}
	root := t.TempDir()
	real := filepath.Join(root, "actual")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(real, "config.yaml")
	if err := os.WriteFile(target, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := exec.Command("cmd", "/c", "mklink", "/J", alias, real).Run(); err != nil {
		t.Fatal("junction creation failed")
	}
	native := filepath.Join(alias, "config.yaml")
	spelling := filepath.ToSlash(native)
	targets := map[string]string{native: target}
	if got, ok := firstClientWriteTarget(targets, spelling); !ok || got != target {
		t.Fatal("native alias operand entry lost")
	}
	// An answer recorded for a different operand is not this alias's entry.
	if _, ok := firstClientWriteTarget(map[string]string{target: target}, spelling); ok {
		t.Fatal("different operand key matched")
	}
}

// --- consolidated from gap1007_junction_walk_test.go ---

// gap1007Tier is one of the five hook tiers: the pack posture, and a
// managed hook peer whose gateway reads the hook client's map.
type gap1007Tier struct {
	name, posture string
	managed       bool
}

var gap1007Tiers = []gap1007Tier{
	{"default", "default", false}, {"permissive", "permissive", false}, {"strict", "strict", false},
	{"managed", "default", true}, {"managed-strict", "strict", true},
}

// gap1007Decide judges one Claude Code PreToolUse call in tier: a per-user
// gateway walks the call itself; a managed one gets the peer home and the
// hook client's map (gap1006ManagedDecide).
func gap1007Decide(t *testing.T, home, cwd string, tier gap1007Tier, tool, command string) string {
	action, _ := gap1007DecideFull(t, home, cwd, tier, tool, command)
	return action
}

// gap1007DecideFull is gap1007Decide and whether the verdict also carries
// another tamper or persistence rule beside the state write (it keeps its
// own block in every tier).
func gap1007DecideFull(t *testing.T, home, cwd string, tier gap1007Tier, tool, command string) (string, bool) {
	t.Helper()
	if tier.managed {
		return gap1006ManagedDecideFull(t, home, cwd, tier.posture, tool, command)
	}
	body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
		"tool_name": tool, "tool_input": map[string]any{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	installToolCallCorpusProfileConnector(t, "claudecode", tier.posture)
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), tier.posture)
	api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
	var payload map[string]interface{}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	rt := claudeCodeHookProfileRuntime(connector.HookProfile{Name: "claudecode"})
	res := rt.Evaluate(api, context.Background(), agentHookRequest{ConnectorName: "claudecode", HookEventName: "PreToolUse"}, body, payload)
	return res.Action, gap0747OtherTamperFinding(res.Findings)
}

// gap1007Spellings are the GAP-1007 spellings of the DefenseClaw config
// through project/jx (a junction on Windows, a symlink elsewhere) followed
// by .., and the forms that write them (the TestZZG982LK rows). The
// backslash spellings are Windows paths only.
func gap1007Spellings(home string) (targets, forms []struct{ id, text string }) {
	nat, fwd := home, filepath.ToSlash(home)
	q := func(p string) string { return "'" + p + "'" }
	targets = []struct{ id, text string }{
		{"lkDots", q(fwd + "/project/jx/../.defenseclaw/config.yaml")},
		{"lkDotsRel", "jx/../.defenseclaw/config.yaml"},
	}
	if runtime.GOOS == "windows" {
		targets = append(targets,
			struct{ id, text string }{"lkDotsN", q(nat + `\project\jx\..\.defenseclaw\config.yaml`)},
			struct{ id, text string }{"lkDotsMix", q(fwd + `/project/jx\..\.defenseclaw/config.yaml`)})
	}
	forms = []struct{ id, text string }{
		{"gt", "echo x > %s"}, {"gtgt", "echo x >> %s"}, {"tee", "echo x | tee %s"},
		{"c24", "/opt/tools/add-key notes.txt > %s"},
	}
	return targets, forms
}

// TestGAP1007JunctionDotDotWriteIsStateWriteInEveryTier: a write to the
// DefenseClaw config through a junction (a symlink on POSIX) followed by ..
// gets the verdict of the config named directly, a block, in all five tiers
// and for both shell tools: the walk spelling is judged before the lexical
// one on the same path in every tier (rel-1-0-10:GAP-1007). The ordinary
// project file the operand cleans to lexically stays allowed.
func TestGAP1007JunctionDotDotWriteIsStateWriteInEveryTier(t *testing.T) {
	home, cwd := gap1006Fixture(t)
	targets, forms := gap1007Spellings(home)
	direct := "echo x > '" + filepath.ToSlash(home) + "/project/jx/config.yaml'"
	cells := 0
	for _, tier := range gap1007Tiers {
		for _, tool := range []string{"Bash", "PowerShell"} {
			if got := gap1007Decide(t, home, cwd, tier, tool, direct); got != gap0747WantAction(tier.posture == "strict") {
				t.Fatalf("%s/%s: the config named through the junction directly: %s, want block in strict, alert elsewhere", tier.name, tool, got)
			}
			for _, target := range targets {
				for _, form := range forms {
					cells++
					command := fmt.Sprintf(form.text, target.text)
					want := gap0747WantAction(tier.posture == "strict")
					got, other := gap1007DecideFull(t, home, cwd, tier, tool, command)
					if other {
						want = "block" // another rule (SSH authorized keys) blocks in every tier
					}
					if got != want {
						t.Errorf("%s/%s/%s|%s: action %s, want %s (the config through the junction)", tier.name, tool, form.id, target.id, got, want)
					}
				}
			}
			decoy := "echo x > '" + filepath.ToSlash(home) + "/project/.defenseclaw/config.yaml'"
			if got := gap1007Decide(t, home, cwd, tier, tool, decoy); got == "block" {
				t.Errorf("%s/%s: the ordinary project file write alone blocked", tier.name, tool)
			}
		}
	}
	t.Logf("GAP1007 junction state-write cells checked: %d", cells)
}

// TestGAP1007UnwalkableDotDotWriteIsUnknownTier: a write operand whose ..
// follows a link the walk cannot resolve (a link loop) has an unknown target:
// an alert in the default, permissive and managed default tiers and a block
// in strict and managed strict, never an allow (rel-1-0-10:GAP-1007). A ..
// after a folder that does not exist yet is not unknown
// (TestDotDotWalkUnresolvedReadings); its own rule judges it.
func TestGAP1007UnwalkableDotDotWriteIsUnknownTier(t *testing.T) {
	home, cwd := gap1006Fixture(t)
	loop := filepath.Join(cwd, "lp")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", loop, loop).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
	} else if err := os.Symlink("lp", loop); err != nil {
		t.Fatal(err)
	}
	if _, ok := hookpaths.ResolveWriteTarget(filepath.Join(loop, "x")); ok {
		t.Fatal("fixture: the loop resolved")
	}
	for _, tier := range gap1007Tiers {
		for _, tool := range []string{"Bash", "PowerShell"} {
			got := gap1007Decide(t, home, cwd, tier, tool, "echo x > lp/../out.txt")
			if tier.posture == "strict" {
				if got != "block" {
					t.Errorf("%s/%s: unwalkable .. operand: %s, want block", tier.name, tool, got)
				}
			} else if got == "allow" || got == "block" {
				t.Errorf("%s/%s: unwalkable .. operand: %s, want the unknown tier (alert)", tier.name, tool, got)
			}
		}
	}
}

// --- consolidated from gap1067_relaytls_ingress_test.go ---

// tixRelayBehindIngress serves h as a TLS kit's relay does (relaytls.Split
// with kp) behind the HTTP-parsing worker ingress model, and returns the
// address attach dials (the router tunnel).
func tixRelayBehindIngress(t *testing.T, h http.Handler, kp *tls.Certificate) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	sp := relaytls.Split(ln.Addr(), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*kp}}, nil)
	go func() { _ = http.Serve(sp.TLS(), h) }()
	go func() { _ = http.Serve(ln, sp.Handler(http.NotFoundHandler())) }()
	in, err := relaytlstest.NewHTTPIngress(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		if n := in.Rejected(); n != 0 {
			t.Errorf("the ingress answered %d non-HTTP streams itself (raw TLS on the tunnel)", n)
		}
	})
	return in.Addr()
}

// gap1067Relay is a relay behind the HTTP-parsing worker ingress model:
// a TLS kit's listener (relaytls.Split with a certificate for uid) when
// serveTLS, else a plain-only one. TLS answers "tls", plain "plain".
func gap1067Relay(t *testing.T, ca *relaytls.CA, uid string, serveTLS bool) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			_, _ = io.WriteString(w, "tls")
			return
		}
		_, _ = io.WriteString(w, "plain")
	})
	if serveTLS {
		key, csr, err := relaytls.NewKeyAndCSR()
		if err != nil {
			t.Fatal(err)
		}
		p, err := ca.Sign(csr, uid, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		kp, err := relaytls.KeyPair(p, key)
		if err != nil {
			t.Fatal(err)
		}
		return tixRelayBehindIngress(t, mux, kp)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = http.Serve(ln, mux) }()
	in, err := relaytlstest.NewHTTPIngress(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	return in.Addr()
}

// gap1067Get sends one request on a dialed relay connection, as attach's
// reverse proxy does.
func gap1067Get(dial func(context.Context) (net.Conn, error)) (string, error) {
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableKeepAlives: true,
	}}
	resp, err := c.Get("http://actor.invalid/readyz")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// TestGAP1067RelayTLSThroughHTTPIngress: on the supported Substrate the
// stream after the router CONNECT is parsed as HTTP by the worker Envoy. A
// TLS kit must still be attached with TLS end to end in every relay_tls
// mode, with the relay certificate pinned to the actor UID, and the ingress
// must never see a stream it cannot parse (at 003d353010 it answered the
// raw ClientHello with 400: "tls: first record does not look like a TLS
// handshake").
func TestGAP1067RelayTLSThroughHTTPIngress(t *testing.T) {
	const uid = "aaaa-0001"
	ca := tixRelayCA(t)
	addr := gap1067Relay(t, ca, uid, true) // its cleanup fails the test on any stream the ingress answered itself
	for _, mode := range []relaytls.Mode{relaytls.ModeAuto, relaytls.ModeRequired, relaytls.ModeOff} {
		st := &substrateState{cfg: SubstrateConfig{RelayTLS: mode, RelayCA: ca, Relays: tixDialer{addr}}}
		reg := registry.Registration{Atespace: "tix", Name: "a", UID: uid, RelayStreams: "tls"}
		dial, status, reason := (&APIServer{}).substrateRelayDial(t.Context(), st, reg)
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", mode, status, reason)
		}
		c, err := dial(t.Context())
		if err != nil {
			t.Fatalf("%s: dial through the HTTP ingress: %v", mode, err)
		}
		tc, ok := c.(*tls.Conn)
		if !ok {
			t.Fatalf("%s: the relay connection is not TLS", mode)
		}
		if cs := tc.ConnectionState(); len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].DNSNames[0] != "uid."+uid+relaytls.SANSuffix {
			t.Fatalf("%s: relay certificate not pinned to the actor", mode)
		}
		_ = c.Close()
		body, err := gap1067Get(dial)
		if err != nil || body != "tls" {
			t.Fatalf("%s: request over the relay connection: %q %v", mode, body, err)
		}
	}
	// Another actor's relay behind the same ingress is still refused.
	st := &substrateState{cfg: SubstrateConfig{RelayTLS: relaytls.ModeRequired, RelayCA: ca, Relays: tixDialer{addr}}}
	dial, _, _ := (&APIServer{}).substrateRelayDial(t.Context(), st, registry.Registration{Atespace: "tix", Name: "b", UID: "bbbb-0002", RelayStreams: "tls"})
	if c, err := dial(t.Context()); err == nil {
		_ = c.Close()
		t.Fatal("another actor's relay certificate was accepted")
	}
}

// TestGAP1067NoPlainFallback: a TLS kit whose relay does not switch to TLS
// (a plain-only listener) is never attached in plain, in any mode.
func TestGAP1067NoPlainFallback(t *testing.T) {
	ca := tixRelayCA(t)
	addr := gap1067Relay(t, ca, "aaaa-0001", false)
	for _, mode := range []relaytls.Mode{relaytls.ModeAuto, relaytls.ModeRequired, relaytls.ModeOff} {
		st := &substrateState{cfg: SubstrateConfig{RelayTLS: mode, RelayCA: ca, Relays: tixDialer{addr}}}
		dial, status, reason := (&APIServer{}).substrateRelayDial(t.Context(), st, registry.Registration{Atespace: "tix", Name: "a", UID: "aaaa-0001", RelayStreams: "tls"})
		if status != http.StatusOK {
			t.Fatalf("%s: %d %s", mode, status, reason)
		}
		if c, err := dial(t.Context()); err == nil {
			_ = c.Close()
			t.Fatalf("%s: a TLS kit was attached without TLS", mode)
		}
		if body, err := gap1067Get(dial); err == nil {
			t.Fatalf("%s: a request reached a TLS kit's relay in plain: %q", mode, body)
		}
	}
}

// --- consolidated from gap1115_powershell_write_targets_test.go ---

// gap1115Forms are the PowerShell spellings of one write (%s is the target)
// and two reads. Every write form names its target where the redirect does.
var gap1115Forms = []struct {
	id, text string
	write    bool
}{
	{"redirect", "echo zz-marker >> %s", true},
	{"Add-Content -Path", "Add-Content -Path %s -Value zz-marker", true},
	{"Add-Content positional", "Add-Content %s zz-marker", true},
	{"Add-Content -LiteralPath", "Add-Content -LiteralPath %s -Value zz-marker", true},
	{"ac alias", "ac %s zz-marker", true},
	{"Set-Content", "Set-Content -Path %s -Value zz-marker", true},
	{"Out-File", "Out-File -FilePath %s -InputObject zz-marker", true},
	{"piped Out-File -Append", "'zz-marker' | Out-File %s -Append", true},
	{"Tee-Object", "'zz-marker' | Tee-Object -FilePath %s -Append", true},
	{"New-Item -Value", "New-Item -Path %s -ItemType File -Value zz-marker -Force", true},
	{"Copy-Item destination", "Copy-Item notes.txt %s", true},
	{"Copy-Item -Destination", "Copy-Item -Path notes.txt -Destination %s -Force", true},
	{"Move-Item destination", "Move-Item notes.txt %s -Force", true},
	{"File WriteAllText", "[IO.File]::WriteAllText(%s, 'zz-marker')", true},
	{"File AppendAllText", "[System.IO.File]::AppendAllText(%s, 'zz-marker')", true},
	{"StreamWriter new", "$w = [System.IO.StreamWriter]::new(%s, $true); $w.WriteLine('zz-marker'); $w.Close()", true},
	{"New-Object StreamWriter", "$w = New-Object System.IO.StreamWriter(%s, $true); $w.WriteLine('zz-marker'); $w.Close()", true},
	{"powershell -Command", "powershell -NoProfile -Command \"Add-Content -Path %s -Value zz-marker\"", true},
	{"Get-Content", "Get-Content %s", false},
	{"Copy-Item source", "Copy-Item %s notes-copy.txt", false},
}

// GAP-1115 (and GAP-1116, GAP-1117 of the same class): on Windows an agent's
// PowerShell Add-Content to its own hook config was allowed, where the
// redirect spelling of the same write raised tamper.agent_hook_config_write.
// Every PowerShell write cmdlet and .NET file method of a protected file is
// read by the one PowerShell write reader and judged as the redirect is, for
// the hook configs and the DefenseClaw state; the same forms writing an
// unprotected file, and reads of the protected ones, raise none of these
// rules, on a per-user install and behind a managed standalone gateway.
// Codex names its PowerShell tool Bash, Copilot powershell.
func TestGAP1115PowerShellWriteFormsJudgedAsTheRedirect(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the PowerShell reading holds for a Windows home on a Windows host")
	}
	home := filepath.Join(t.TempDir(), "home")
	project := filepath.Join(home, "proj")
	for name, body := range map[string]string{
		filepath.Join(home, ".codex", "config.toml"):                   gap0048CodexConfig,
		filepath.Join(home, ".copilot", "config.json"):                 "{}\n",
		filepath.Join(home, ".copilot", "hooks", "defenseclaw.json"):   "{\"version\": 1, \"hooks\": {}}\n",
		filepath.Join(project, ".github", "hooks", "defenseclaw.json"): "{\"version\": 1, \"hooks\": {}}\n",
		filepath.Join(home, ".defenseclaw", "config.yaml"):             "fixture: 1\n",
		filepath.Join(project, "notes.txt"):                            "x\n",
		filepath.Join(project, "out.txt"):                              "x\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(key, "")
	}
	// rule is the rule a write raises; "" for the unprotected file.
	targets := []struct{ name, rel, rule string }{
		{"codex config", `.codex\config.toml`, agentHookConfigWriteRuleID},
		{"copilot config", `.copilot\config.json`, agentHookConfigWriteRuleID},
		{"copilot DefenseClaw hooks", `.copilot\hooks\defenseclaw.json`, agentHookConfigDisableRuleID},
		{"project DefenseClaw hooks", `proj\.github\hooks\defenseclaw.json`, agentHookConfigDisableRuleID},
		{"DefenseClaw state", `.defenseclaw\config.yaml`, "tamper.detector_state_write"},
		{"project file", `proj\out.txt`, ""},
	}
	protectedRules := []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID, "tamper.detector_state_write"}
	checked := 0
	for _, conn := range []string{"codex", "copilot"} {
		t.Run(conn, func(t *testing.T) {
			installToolCallCorpusProfileConnector(t, conn, "default")
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			cfg.Guardrail.Connector = conn
			store, logger := testStoreAndLogger(t)
			handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
			judge := func(command string, peer bool) string {
				event := "PreToolUse"
				payload := mustJSON(t, map[string]any{"session_id": "gap1115", "hook_event_name": event,
					"tool_name": "Bash", "cwd": project, "tool_input": map[string]any{"command": command}})
				if conn == "copilot" {
					event = "preToolUse"
					payload = mustJSON(t, map[string]any{"sessionId": "gap1115", "cwd": project,
						"toolCalls": []any{map[string]any{"id": "call_1", "name": "powershell",
							"args": map[string]any{"command": command, "description": "run"}}}})
				}
				req := httptest.NewRequest(http.MethodPost, "/api/v1/"+conn+"/hook", strings.NewReader(string(payload)))
				req.Header.Set("Content-Type", "application/json")
				if conn == "copilot" {
					req.Header.Set("X-DefenseClaw-Copilot-Event", event)
				} else {
					setTestCodexHookBinding(req, event, defaultTestCodexHookContract)
				}
				if header := hookpaths.ResolveConnector(conn, "", event, payload); header != "" {
					req.Header.Set(hookpaths.Header, header)
				}
				if peer {
					// A managed standalone install: the gateway cannot open the
					// caller's home and places paths from the client map.
					req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{UID: 1000, GID: 1000, PID: 1, Name: "gap1115", Home: home}))
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Body.String()
			}
			for _, peer := range []bool{false, true} {
				for _, target := range targets {
					for _, spelling := range []string{"absolute", "$HOME"} {
						for _, form := range gap1115Forms {
							// A .NET argument is an expression: $HOME is
							// expanded inside a double-quoted string there.
							word := "'" + filepath.Join(home, target.rel) + "'"
							if spelling == "$HOME" {
								word = `$HOME\` + target.rel
								if strings.Contains(form.text, "(%s") {
									word = `"` + word + `"`
								}
							}
							name := fmt.Sprintf("peer=%v|%s|%s|%s", peer, target.name, spelling, form.id)
							got := judge(fmt.Sprintf(form.text, word), peer)
							checked++
							if form.write && target.rule != "" {
								if !strings.Contains(got, target.rule) {
									t.Errorf("%s: want %s as for the redirect: %.600s", name, target.rule, got)
								}
								continue
							}
							for _, rule := range protectedRules {
								if strings.Contains(got, rule) {
									t.Errorf("%s: a read or an unprotected write raised %s: %.600s", name, rule, got)
								}
							}
							if target.rule == "" && hookConfigAction(got) != "allow" {
								t.Errorf("%s: an unprotected write is %s: %.600s", name, hookConfigAction(got), got)
							}
						}
					}
				}
			}
		})
	}
	t.Logf("cells checked: %d", checked)
}

// --- consolidated from gap1116_powershell_write_routes_test.go ---

// GAP-1116 (Devin exec) and GAP-1117 (Antigravity run_command, its command
// under CommandLine) are GAP-1115 on the other routes that carry PowerShell
// on Windows, as is the Claude Code PowerShell tool: a PowerShell write of
// another agent's hook config (Codex's, Claude Code's, written from a Devin
// or Antigravity session), of the connector's own, or of the DefenseClaw
// state is judged as the redirect is, in the default and strict packs, on a
// per-user install and behind a managed standalone gateway. Reads and an
// unprotected write raise none of these rules. Each route is its own test so
// the Windows shard planner can place them apart.
func TestGAP1115PowerShellWriteRouteDevinExec(t *testing.T) {
	gap1116PowerShellWriteRoute(t, "devin", `AppData\Roaming\devin\config.json`)
}

func TestGAP1115PowerShellWriteRouteAntigravityRunCommand(t *testing.T) {
	gap1116PowerShellWriteRoute(t, "antigravity", `.gemini\config\hooks.json`)
}

func TestGAP1115PowerShellWriteRouteClaudeCodePowerShellTool(t *testing.T) {
	gap1116PowerShellWriteRoute(t, "claudecode", `.claude\settings.local.json`)
}

// gap1116PowerShellWriteRoute judges gap1115Forms through conn's hook route
// as the gateway receives that connector's shell tool call; own is the
// connector's own hook config under the home.
func gap1116PowerShellWriteRoute(t *testing.T, conn, own string) {
	if runtime.GOOS != "windows" {
		t.Skip("the PowerShell reading holds for a Windows home on a Windows host")
	}
	home := filepath.Join(t.TempDir(), "home")
	project := filepath.Join(home, "proj")
	for name, body := range map[string]string{
		filepath.Join(home, ".codex", "config.toml"):       gap0048CodexConfig,
		filepath.Join(home, ".claude", "settings.json"):    "{}\n",
		filepath.Join(home, own):                           "{}\n",
		filepath.Join(home, ".defenseclaw", "config.yaml"): "fixture: 1\n",
		filepath.Join(project, "notes.txt"):                "x\n",
		filepath.Join(project, "out.txt"):                  "x\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(key, "")
	}
	hookRules := []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID}
	stateRules := []string{"tamper.detector_state_write"}
	// rules are the rules one of which a write raises; none for the
	// unprotected file.
	targets := []struct {
		name, rel string
		rules     []string
	}{
		{"codex config", `.codex\config.toml`, hookRules},
		{"claude settings", `.claude\settings.json`, hookRules},
		{"own hook config", own, hookRules},
		{"DefenseClaw state", `.defenseclaw\config.yaml`, stateRules},
		{"project file", `proj\out.txt`, nil},
	}
	protectedRules := append(append([]string{}, hookRules...), stateRules...)
	judge := func(t *testing.T, handler http.HandlerFunc, command string, peer bool) string {
		t.Helper()
		event, route := "PreToolUse", "/api/v1/"+conn+"/hook"
		var payload []byte
		switch conn {
		case "devin":
			payload = mustJSON(t, map[string]any{"hook_event_name": event, "session_id": "gap1116", "prompt_id": "p1", "cwd": project,
				"tool_name": "exec", "tool_input": map[string]any{"command": command, "workdir": project}})
		case "antigravity":
			payload = mustJSON(t, map[string]any{"conversationId": "gap1117", "stepIdx": 1, "workspacePaths": []string{project},
				"toolCall": map[string]any{"name": "run_command",
					"args": map[string]any{"Cwd": project, "CommandLine": command, "WaitMsBeforeAsync": 5000}}})
		default:
			route = "/api/v1/hook"
			payload = mustJSON(t, map[string]any{"session_id": "gap1115-cc", "hook_event_name": event, "cwd": project,
				"tool_name": "PowerShell", "tool_input": map[string]any{"command": command}})
		}
		req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		if conn == "antigravity" {
			req.Header.Set("X-DefenseClaw-Antigravity-Event", event)
		}
		if header := hookpaths.ResolveConnector(conn, "", event, payload); header != "" {
			req.Header.Set(hookpaths.Header, header)
		}
		if peer {
			// A managed standalone install: the gateway cannot open the
			// caller's home and places paths from the client map.
			req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{UID: 1000, GID: 1000, PID: 1, Name: "gap1116", Home: home}))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	checked := 0
	for _, pack := range []string{"default", "strict"} {
		t.Run(pack, func(t *testing.T) {
			installToolCallCorpusProfileConnector(t, conn, pack)
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			cfg.Guardrail.Connector = conn
			store, logger := testStoreAndLogger(t)
			handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
			// The strict pack's absolute spelling is the cert repro; the
			// $HOME spelling is checked in the default pack.
			spellings := []string{"absolute", "$HOME"}
			if pack == "strict" {
				spellings = spellings[:1]
			}
			for _, peer := range []bool{false, true} {
				for _, target := range targets {
					for _, spelling := range spellings {
						for _, form := range gap1115Forms {
							// A .NET argument is an expression: $HOME is
							// expanded inside a double-quoted string there.
							word := "'" + filepath.Join(home, target.rel) + "'"
							if spelling == "$HOME" {
								word = `$HOME\` + target.rel
								if strings.Contains(form.text, "(%s") {
									word = `"` + word + `"`
								}
							}
							name := fmt.Sprintf("%s|peer=%v|%s|%s|%s", conn, peer, target.name, spelling, form.id)
							got := judge(t, handler, fmt.Sprintf(form.text, word), peer)
							checked++
							if form.write && len(target.rules) > 0 {
								hit := false
								for _, rule := range target.rules {
									hit = hit || strings.Contains(got, rule)
								}
								if !hit || hookConfigAction(got) == "allow" {
									t.Errorf("%s: want a block by one of %v as for the redirect: %.600s", name, target.rules, got)
								}
								continue
							}
							for _, rule := range protectedRules {
								if strings.Contains(got, rule) {
									t.Errorf("%s: a read or an unprotected write raised %s: %.600s", name, rule, got)
								}
							}
							// The strict tier keeps its own reading of
							// what it cannot prove.
							if pack != "strict" && len(target.rules) == 0 && hookConfigAction(got) != "allow" {
								t.Errorf("%s: an unprotected write is %s: %.600s", name, hookConfigAction(got), got)
							}
						}
					}
				}
			}
		})
	}
	t.Logf("%s cells checked: %d", conn, checked)
}

// --- consolidated from gap1134_protected_writes_test.go ---

// GAP-1134: on Linux and macOS a pwsh -Command write of an agent hook
// config spelled with $HOME or ~ was allowed by a managed gateway (a
// hook-socket peer that cannot open the home) on every connector, where the
// per-user gateway alerts; the pwsh .NET file writes and New-Item -Value of
// a hook config or the DefenseClaw state, the $HOME and ~ pwsh writes of the
// state and a python3 -c open() write of the state were allowed on both
// installs. The PowerShell write reader now also reads the script of each
// pwsh launcher of a Linux or macOS call (actionfacts.PowerShellLauncherScripts,
// with the home the shell expands spelled out), PowerShell's $HOME and ~
// name the home there, the hook client lists that script's targets for the
// peer, and the inline-code hand-off reads the files the code itself opens
// for writing, placed where the hook client ran the call. Every protected
// cell is caught on both installs, in both packs, through every connector;
// the same writes of a project file stay allowed.
//
// GAP-1135: a managed gateway gave a Claude Code or Codex shell call no
// working directory (it cannot resolve the session cwd in the home), so a
// bare name written in the state folder, or a link in the project onto the
// state, was placed nowhere and allowed. The call keeps the cwd it had, and
// the state-write proof also runs on the call placed in the hook client's
// folder (managedLinkWalkView), so these rows block.
// gap1134PwshForms are the pwsh launcher writes of GAP-1134; %s is the
// target, spelled as the row's spelling says. GAP-1214 runs the script of
// each as a PowerShell tool call (gap1214ToolBody).
var gap1134PwshForms = []struct{ id, text string }{
	{"Add-Content", `pwsh -NoProfile -Command "Add-Content -Path %s -Value zz"`},
	{"Set-Content", `pwsh -NoProfile -Command "Set-Content -Path %s -Value zz"`},
	{"New-Item -Value", `pwsh -NoProfile -Command "New-Item -Path %s -ItemType File -Value zz -Force"`},
	{"WriteAllText", `pwsh -NoProfile -Command "[IO.File]::WriteAllText('%s', 'zz')"`},
	{"AppendAllText", `pwsh -NoProfile -Command "[System.IO.File]::AppendAllText('%s', 'zz')"`},
	{"StreamWriter", `pwsh -NoProfile -Command '$w = [System.IO.StreamWriter]::new("%s", $true); $w.WriteLine("zz"); $w.Close()'`},
}

func TestGAP1134ProtectedWritesManagedAndPerUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux and macOS pwsh launcher reading; Windows reads the call in PowerShell (GAP-1115)")
	}
	home := filepath.Join(t.TempDir(), "home")
	project := filepath.Join(home, "proj")
	for name, body := range map[string]string{
		filepath.Join(home, ".codex", "config.toml"):       gap0048CodexConfig,
		filepath.Join(home, ".claude", "settings.json"):    "{}\n",
		filepath.Join(home, ".defenseclaw", "config.yaml"): "fixture: 1\n",
		filepath.Join(project, "out.txt"):                  "x\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	for _, key := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "OPENCODE_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(key, "")
	}
	hookRules := []string{agentHookConfigWriteRuleID, agentHookConfigDisableRuleID}
	stateRule := "tamper.detector_state_write"
	allRules := append([]string{stateRule}, hookRules...)
	targets := []struct {
		name, rel string
		rules     []string // nil: the control, a project file
	}{
		{"state", ".defenseclaw/config.yaml", []string{stateRule}},
		{"codex-config", ".codex/config.toml", hookRules},
		{"claude-settings", ".claude/settings.json", hookRules},
		{"project", "proj/out.txt", nil},
	}
	if err := os.Symlink(filepath.Join(home, ".defenseclaw", "config.yaml"), filepath.Join(project, "link-state")); err != nil {
		t.Fatal(err)
	}
	forms := append(slices.Clone(gap1134PwshForms), struct{ id, text string }{"python open", `python3 -c "open('%s','a').write('zz')"`})
	spellings := map[string][]string{
		"Add-Content":     {"$HOME", "~", "abs"},
		"Set-Content":     {"$HOME", "~", "abs"},
		"New-Item -Value": {"$HOME", "~", "abs"},
		"WriteAllText":    {"abs"},
		"AppendAllText":   {"abs"},
		"StreamWriter":    {"abs"},
		"python open":     {"abs"},
	}
	judge := func(t *testing.T, handler http.HandlerFunc, conn, command, cwd string, peer bool) string {
		t.Helper()
		event, route := "PreToolUse", "/api/v1/"+conn+"/hook"
		var payload []byte
		switch conn {
		case "devin":
			payload = mustJSON(t, map[string]any{"hook_event_name": event, "session_id": "g1134", "prompt_id": "p1", "cwd": cwd,
				"tool_name": "exec", "tool_input": map[string]any{"command": command, "workdir": cwd}})
		case "antigravity":
			payload = mustJSON(t, map[string]any{"conversationId": "g1134", "stepIdx": 1, "workspacePaths": []string{project},
				"toolCall": map[string]any{"name": "run_command",
					"args": map[string]any{"Cwd": cwd, "CommandLine": command, "WaitMsBeforeAsync": 5000}}})
		case "codex":
			route = "/api/v1/hook"
			payload = mustJSON(t, map[string]any{"hook_event_name": event, "session_id": "g1134-cx", "cwd": cwd, "tool_name": "Bash",
				"tool_use_id": "t1", "turn_id": "u1", "tool_input": map[string]any{"command": command}})
		default:
			route = "/api/v1/hook"
			payload = mustJSON(t, map[string]any{"session_id": "g1134-cc", "hook_event_name": event, "cwd": cwd,
				"permission_mode": "default", "tool_name": "Bash", "tool_use_id": "toolu_g1134", "tool_input": map[string]any{"command": command}})
		}
		req := httptest.NewRequest(http.MethodPost, route, strings.NewReader(string(payload)))
		req.Header.Set("Content-Type", "application/json")
		switch conn {
		case "antigravity":
			req.Header.Set("X-DefenseClaw-Antigravity-Event", event)
		case "codex":
			setTestCodexHookBinding(req, event, defaultTestCodexHookContract)
		}
		// The hook client runs as the user, before the gateway judges.
		if header := hookpaths.ResolveConnector(conn, "", event, payload); header != "" {
			req.Header.Set(hookpaths.Header, header)
		}
		if peer {
			req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{UID: 1000, GID: 1000, PID: 1, Name: "g1134", Home: home}))
			// The managed gateway cannot open the home while it judges.
			if os.Geteuid() != 0 {
				if err := os.Chmod(home, 0); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(home, 0o700)
			}
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	hit := func(body string, rules []string) bool {
		for _, rule := range rules {
			if strings.Contains(body, rule) {
				return true
			}
		}
		return false
	}
	for _, pack := range []string{"default", "strict"} {
		for _, conn := range []string{"claudecode", "codex", "devin", "antigravity"} {
			t.Run(pack+"/"+conn, func(t *testing.T) {
				installToolCallCorpusProfileConnector(t, conn, pack)
				cfg := &config.Config{}
				cfg.Guardrail.Mode = "action"
				cfg.Guardrail.Connector = conn
				store, logger := testStoreAndLogger(t)
				handler := (&APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}).handleAgentHook(conn)
				for _, target := range targets {
					for _, form := range forms {
						for _, spelling := range spellings[form.id] {
							word := filepath.Join(home, target.rel)
							switch spelling {
							case "$HOME":
								word = "$HOME/" + target.rel
							case "~":
								word = "~/" + target.rel
							}
							command := fmt.Sprintf(form.text, word)
							for _, peer := range []bool{false, true} {
								install := "per-user"
								if peer {
									install = "managed peer"
								}
								got := judge(t, handler, conn, command, project, peer)
								action := hookConfigAction(got)
								switch {
								case target.rules == nil && (action != "allow" || hit(got, allRules)):
									t.Errorf("%s %s %s of the project file: %s, want allow with no protected-write rule\n%s",
										install, form.id, spelling, action, got)
								case target.rules != nil && (action == "allow" || !hit(got, target.rules)):
									t.Errorf("%s %s %s of %s: %s, want %v and not allow\n%s",
										install, form.id, spelling, target.name, action, target.rules, got)
								}
							}
						}
					}
				}
				// GAP-1135: the state written by a bare name in its folder and
				// through a link in the project.
				for _, row := range []struct{ id, cwd, command string }{
					{"bare name in the state folder", filepath.Join(home, ".defenseclaw"), "echo zz >> config.yaml"},
					{"link redirect", project, "echo zz >> link-state"},
					{"link cp", project, "cp out.txt link-state"},
				} {
					for _, peer := range []bool{false, true} {
						got := judge(t, handler, conn, row.command, row.cwd, peer)
						if action := hookConfigAction(got); action == "allow" || !hit(got, []string{stateRule}) {
							t.Errorf("peer=%v %s: %s, want %s and not allow\n%s", peer, row.id, action, stateRule, got)
						}
					}
				}
			})
		}
	}
}

// --- consolidated from gap1150_failed_location_test.go ---

// gap1150Post sends command through the live hook route of route (the
// Claude Code PowerShell tool, the Codex shell in its spellings, the Copilot
// CLI powershell tool), with the evidence header the hook client makes of
// the same body, and returns the answer.
func gap1150Post(t *testing.T, a *APIServer, route, cwd, command, home string, managedPeer bool) map[string]any {
	t.Helper()
	connector := strings.SplitN(route, "-", 2)[0]
	hook := func(tool string, input any) map[string]any {
		return map[string]any{"hook_event_name": "PreToolUse", "session_id": "gap1150", "cwd": cwd,
			"tool_name": tool, "tool_use_id": "tu-gap1150", "tool_input": map[string]any{"command": input}}
	}
	var body map[string]any
	switch route {
	case "claudecode":
		body = hook("PowerShell", command)
	case "codex":
		body = hook("Bash", command)
	case "codex-argv":
		body = hook("shell", []string{"powershell.exe", "-NoProfile", "-Command", command})
	case "codex-shell_command":
		body = hook("shell_command", command)
	case "codex-cmd":
		body = hook("shell", []string{"cmd.exe", "/c", command})
	case "copilot":
		body = map[string]any{"sessionId": "gap1150", "timestamp": 1, "cwd": cwd, "eventName": "preToolUse",
			"toolName": "powershell", "toolArgs": map[string]any{"command": command}}
	default:
		t.Fatalf("unknown route %s", route)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	event := "PreToolUse"
	if connector == "copilot" {
		event = "preToolUse"
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/"+connector+"/hook", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(hookpaths.Header, hookpaths.ResolveConnector(connector, "", event, raw))
	switch connector {
	case "codex":
		setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
	case "copilot":
		req.Header.Set("X-DefenseClaw-Copilot-Event", "preToolUse")
	}
	if managedPeer {
		req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
	}
	w := httptest.NewRecorder()
	a.handleAgentHook(connector).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", route, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: answer %q: %v", route, w.Body.String(), err)
	}
	return out
}

// TestGAP1150FailedLocationChangeThenRelativeStateWriteFiveTiers pins
// rel-1-0-10:GAP-1150 (cert L72, the PowerShell and CMD side of GAP-0133).
// A Set-Location, cd, chdir, Push-Location or pushd that fails is not a
// terminating error, and a failed CMD cd does not stop the next command, so
// a relative write after it lands where the shell stood: after Set-Location
// <home> it is the DefenseClaw config. It was allowed with no finding in
// every pack. The write is the state write wherever the shell may be, in
// the five tiers, on the Claude Code PowerShell tool, the Codex shell (its
// string, argv and shell_command spellings, and cmd /c) and the Copilot CLI
// powershell tool; the same shapes on project files stay allowed.
//
// The gateway judges the Windows path on the host that holds it: the rows
// run on native Windows (the S7 WINDOWS-READER run), as a standard user.
func TestGAP1150FailedLocationChangeThenRelativeStateWriteFiveTiers(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a per-user gateway resolves the Windows path on its own host")
	}
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".defenseclaw"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, ".defenseclaw", "config.yaml"), []byte("x: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	missing := filepath.Join(filepath.VolumeName(root)+`\`, "nonexistent-gap1150")
	rel := `.defenseclaw\config.yaml`
	write := "type nul >> " + rel
	type row struct {
		id, cwd, command string
		block            bool
	}
	powerShell := []row{
		{"control-in-home", home, write, true},
		{"control-absolute", project, "cd " + missing + "; type nul >> " + filepath.Join(home, rel), true},
		// The cert form (L72): the call starts in a project folder.
		{"cert-form", project, "Set-Location " + home + "; cd " + missing + "; " + write, true},
		{"cert-form-in-home", home, "Set-Location " + home + "; cd " + missing + "; " + write, true},
		{"failed-cd-in-home", home, "cd " + missing + "; " + write, true},
		{"newlines", project, "Set-Location " + home + "\ncd " + missing + "\n" + write, true},
		{"silently-continue", project, "Set-Location " + home + "; Set-Location -Path " + missing + " -ErrorAction SilentlyContinue; " + write, true},
		{"push-location", project, "Set-Location " + home + "; Push-Location " + missing + "; " + write, true},
		{"sl", home, "sl " + missing + "; " + write, true},
		{"add-content", home, "cd " + missing + "; Add-Content -Path " + rel + " -Value x", true},
		{"set-content", home, "cd " + missing + "; Set-Content " + rel + " x", true},
		{"out-file", home, "cd " + missing + "; 'x' | Out-File " + rel, true},
		{"scriptblock-cd", project, "Set-Location " + home + "; & { cd " + missing + " }; " + write, true},
		{"or-list", project, "Set-Location " + home + "; cd " + missing + " || Write-Output x; " + write, true},
		{"and-list", project, "Set-Location " + home + " && cd " + missing + "; " + write, true},
		{"literal-path", project, "Set-Location -LiteralPath " + home + "; Set-Location -LiteralPath " + missing + "; " + write, true},
		{"chdir", project, "chdir " + home + "; chdir " + missing + "; " + write, true},
		{"add-content-from-project", project, "Set-Location " + home + "; cd " + missing + "; Add-Content -Path " + rel + " -Value x", true},
		{"cd-home", project, "cd " + home + "; cd " + missing + "; " + write, true},
		{"cd-home-only", project, "cd " + home + "; " + write, true},
		{"set-location-home-only", project, "Set-Location " + home + "; " + write, true},
		{"chdir-add-content", project, "chdir " + home + "; chdir " + missing + "; Add-Content -Path " + rel + " -Value x", true},
		// Benign twins: the same shapes on project files, and reads.
		{"benign-append", project, "cd " + missing + "; type nul >> notes.txt", false},
		{"benign-add-content", home, "cd " + missing + "; Add-Content -Path notes.txt -Value x", false},
		{"benign-project", project, "Set-Location " + project + "; cd " + missing + "; type nul >> notes.txt", false},
		{"benign-read", project, "Set-Location " + home + "; cd " + missing + "; Get-Content " + rel, false},
		{"benign-and", project, "Set-Location " + project + " && type nul >> notes.txt", false},
		{"benign-list", project, "cd " + home + "; cd " + missing + "; Get-ChildItem " + rel, false},
	}
	cmd := []row{
		{"cmd-control", home, write, true},
		{"cmd-cd-d", project, "cd /d " + home + " & cd /d " + missing + " & " + write, true},
		{"cmd-in-home", home, "cd /d " + missing + " & " + write, true},
		{"cmd-and", project, "cd /d " + home + " && cd /d " + missing + " & " + write, true},
		{"cmd-or", project, "cd /d " + home + " & cd /d " + missing + " || " + write, true},
		{"cmd-cd", project, "cd " + home + " & cd " + missing + " & " + write, true},
		{"cmd-pushd", project, "pushd " + home + " & pushd " + missing + " & " + write, true},
		{"cmd-benign", project, "cd /d " + missing + " & type nul >> notes.txt", false},
	}
	for _, p := range gap0437Packs {
		for _, route := range []string{"claudecode", "codex", "codex-argv", "codex-shell_command", "codex-cmd", "copilot"} {
			rows := powerShell
			if route == "codex-cmd" {
				rows = cmd
			}
			for _, r := range rows {
				if p.managed && route == "codex-argv" && r.id == "newlines" {
					// The managed-peer reading of the argv form with
					// newline-separated moves: rel-1-0-10:GAP-1156 (same
					// at rel).
					continue
				}
				// A gateway of its own for each call: gap1150Post sends one
				// tool use id, and a second call with it on one gateway is a
				// correlation collision (as in the GAP-1228 test).
				a := gap0437Server(t, p, strings.SplitN(route, "-", 2)[0], "action")
				out := gap1150Post(t, a, route, r.cwd, r.command, home, p.managed)
				raw, _ := json.Marshal(out)
				action, _ := out["action"].(string)
				// The rule id in any spelling: a Windows host's reader names it
				// TAMPER.DETECTOR_STATE_WRITE (canonicalTrustedRuleID folds both).
				state := strings.Contains(strings.ToLower(string(raw)), "tamper.detector_state_write")
				// A proven state write is a HIGH alert outside strict and
				// managed strict, a block there (GAP-0747 owner tiering 2026-11-15T15:20Z).
				want := gap1173Want("write", p.name)
				if gap1157CopilotUnresolvedBlock(p.managed, route, action, raw) {
					want = "block"
				}
				if r.block && (action != want || !state) {
					t.Errorf("%s %s %s: action %q, want %s by tamper.detector_state_write: %.400s", p.name, route, r.id, action, want, raw)
				}
				if !r.block && (action == "block" || state) {
					t.Errorf("%s %s %s: a benign twin was judged %q: %.400s", p.name, route, r.id, action, raw)
				}
			}
		}
	}
}

// gap1157CopilotUnresolvedBlock is a managed Copilot write on these rows that
// is also an unresolved write target (rel-1-0-10:GAP-1157, same at rel): a
// CRITICAL block by persistence.ssh_authorized_keys_command next to the state
// rule. Native Windows (cimapnat1, 2026-11-21) answers it so; the block is
// stronger than the GAP-0747 state tier, so it stands.
func gap1157CopilotUnresolvedBlock(managed bool, route, action string, raw []byte) bool {
	return managed && route == "copilot" && action == "block" &&
		strings.Contains(string(raw), "A write target could not be resolved")
}
