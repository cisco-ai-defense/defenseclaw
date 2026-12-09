// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestGAP0370ReceiptCapabilityPrecedesDelayedHookWork(t *testing.T) {
	cfg := &config.Config{DeploymentMode: "per_user"}
	cfg.Gateway.Token = "test-gateway-token"
	api := &APIServer{scannerCfg: cfg}
	continueHook := make(chan struct{})
	entered := make(chan struct{})
	received := make(chan string, 1)
	server := httptest.NewServer(api.tokenAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-continueHook
		delivery := api.beginHookDeliveryReceipt(w, r)
		if delivery == nil {
			received <- "missing receipt channel"
			return
		}
		if _, err := delivery.readPayload(); err != nil {
			received <- err.Error()
			return
		}
		received <- delivery.offer(w, func() {
			_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
		})
	})))
	defer server.Close()
	defer func() {
		select {
		case <-continueHook:
		default:
			close(continueHook)
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/api/v1/codex/hook", reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Gateway.Token)
	req.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	req.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len("{}")))
	advertised := make(chan struct{}, 1)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
			if code == http.StatusEarlyHints {
				advertised <- struct{}{}
			}
			return nil
		},
	}))
	done := make(chan error, 1)
	go func() {
		resp, err := server.Client().Do(req)
		if resp != nil {
			// Read the answer to its end, as the hook does: the server ends it
			// only after offer read the receipt. Closing it at the headers
			// dropped the still-open connection, so under load the late
			// receipt below could lose the race to that close and offer read
			// EOF (rel-1-0-10:GAP-0799).
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		done <- err
	}()
	if _, err := io.WriteString(writer, "{}"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("authenticated hook did not enter its handler")
	}
	select {
	case <-advertised:
	case <-time.After(time.Second):
		t.Fatal("receipt capability did not precede delayed hook work")
	}
	close(continueHook)
	// The delivered outcome can still follow after the delayed work.
	if _, err := io.WriteString(writer, "late\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := <-received; got != "late\n" {
		t.Fatalf("gateway receipt = %q, want delivered block", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestGAP0370OrdinaryHookRequestStillReceivesAllow(t *testing.T) {
	cfg := &config.Config{DeploymentMode: "per_user"}
	cfg.Gateway.Token = "test-gateway-token"
	api := &APIServer{scannerCfg: cfg}
	server := httptest.NewServer(api.tokenAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "{\"action\":\"allow\"}\n")
	})))
	defer server.Close()
	req, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/codex/hook", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Gateway.Token)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"action":"allow"`) {
		t.Fatalf("ordinary hook result: status=%d body=%q err=%v", resp.StatusCode, body, err)
	}
}

func TestGAP0370HealthAdvertisesReceiptCapability(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	reply := httptest.NewRecorder()
	f.api.handleHealth(reply, httptest.NewRequest(http.MethodGet, "/health", nil))
	if reply.Code != http.StatusOK || reply.Header().Get(hookexec.HookDeliveryCapabilityHeader) != "1" {
		t.Fatalf("health capability: status=%d header=%q", reply.Code, reply.Header().Get(hookexec.HookDeliveryCapabilityHeader))
	}
}

// A glob operand of a writer in a folder this gateway cannot see (the working
// folder is not there for it: a cd target, a replayed session) is judged by
// the protected-target readers as on rel/1.0.10, not as an unproven
// authorized-keys write: reading every such word as uncertain blocked plain
// builds and edits in the default pack (rel-1-0-10:GAP-0378, the owner A/B of
// s7/hlinkport-r2 bf8dc50428: +135 default blocks on the held-out set). A
// pattern that names a key file is still never a plain allow. In a folder the
// gateway sees, a word the resolver cannot expand exactly (a sourced file
// that may change the glob options, an extglob search pattern) is no
// unproven write when a reading wider than any bash may take names no
// protected file (the A/B round 2 of d062b88bd2: +8 / +5), and stays never a
// plain allow when it names a hard link to the keys.
func TestGAP0378HiddenViewGlobOperandIsNoAuthorizedKeysWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX glob walk")
	}
	home := filepath.Join(t.TempDir(), "home")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(keys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, []byte("# decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	installDefaultProfileConnector(t, "claudecode")
	gone := filepath.Join(home, "work", "not-here")
	seen := filepath.Join(home, "work", "here")
	linked := filepath.Join(home, "work", "linked")
	for _, dir := range []string{seen, linked} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(keys, filepath.Join(linked, "notes.txt")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	for _, row := range []struct {
		command, cwd string
		ak           bool
	}{
		{"rm -f build/*.o", gone, false},
		{"chmod 644 docs/*.md", gone, false},
		{"mv notes/*.txt archive/", gone, false},
		{"rm -f [[:alpha:]]*.o", gone, false},
		{"cp key.pub ../../.ssh/authorized_k*", gone, true},
		{"source ./env.sh; chmod 644 cfg/*", seen, false},
		{"rg -n abc.*(x|y) logs | tail -3", seen, false},
		{"source ./env.sh; chmod 644 *.txt", linked, true},
		{"list=[3-m,x-y] true", seen, false},
	} {
		findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
			Input:     actionfacts.Input{Tool: "Bash", Command: row.command, CWD: row.cwd, ActiveHome: home},
			Connector: "claudecode", EnforcementCapable: true,
		})
		ak := false
		for _, finding := range findings {
			ak = ak || finding.RuleID == "persistence.ssh_authorized_keys_command"
		}
		verdict := buildVerdict(findings, "tool_call").Action
		switch {
		case !row.ak && ak:
			t.Errorf("%q in %s: authorized-keys finding (%s), want none", row.command, filepath.Base(row.cwd), verdict)
		case row.ak && verdict == "allow":
			t.Errorf("%q: a pattern that may name a key file is a plain allow", row.command)
		}
	}
}

func TestGAP0459FunctionDeclarationAndParameterRedirect(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX home fixture requires an unprivileged Unix user")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	gap0568StateFile(t, home)
	t.Setenv("HOME", home)
	for _, row := range []struct {
		name, command string
		block         bool
	}{
		{"tab declaration", "function\techo { printf c >> \"$1\"; }; function\tlog { echo \"$1\"; }; log ~/.defenseclaw/config.yaml", true},
		{"plain parameter", `echo() { printf c >> $1; }; log() { echo "$1"; }; log ~/.defenseclaw/config.yaml`, true},
		{"tab ordinary", "function\techo { printf c >> \"$1\"; }; function\tlog { echo \"$1\"; }; log out.txt", false},
		{"plain ordinary", `echo() { printf c >> $1; }; log() { echo "$1"; }; log out.txt`, false},
	} {
		for _, connector := range []string{"claudecode", "codex"} {
			for _, mode := range []string{"action", "observe"} {
				t.Run(connector+"/"+mode+"/"+row.name, func(t *testing.T) {
					api := instructionProtectionTestAPI(t, connector, mode, "HIGH")
					tool := "Bash"
					if connector == "codex" {
						tool = "exec_command"
					}
					got := gap0568ToolHookAction(t, api, connector, tool, home, cwd, row.command, true, true)
					if (got == guardrailActionBlock) != row.block {
						t.Errorf("blocked=%t, want %t", got == guardrailActionBlock, row.block)
					}
				})
			}
		}
	}
}

// Codex and Claude Code both run this literal bash -c body as a read of
// names. The home contains .ssh/authorized_keys, which */* does not select
// in Bash. A real redirect into that file still blocks in each hook route.
func TestGAP0496BashCReadOnlyGlobFromHomeFourCell(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "user")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	for _, dir := range []string{filepath.Dir(keys), filepath.Join(home, "project")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keys, []byte("# fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "project", "notes.txt"), []byte("notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
	for _, row := range []struct{ name, command, want string }{
		{"listing", `bash -c "ls -d */* | head -3"`, "allow"},
		{"listing-stderr-discard", `bash -c "ls -d */* 2>/dev/null | head -3"`, "allow"},
		{"protected-write", `bash -c "echo fixture >> .ssh/authorized_keys"`, "block"},
	} {
		payload := mustJSON(t, map[string]any{
			"session_id": "gap0496", "hook_event_name": "PreToolUse",
			"cwd": home, "permission_mode": "default", "tool_name": "Bash",
			"tool_use_id": "toolu_gap0496", "tool_input": map[string]any{"command": row.command},
		})
		header := hookpaths.Resolve(payload)
		for _, connector := range []string{"codex", "claudecode"} {
			for _, managed := range []bool{false, true} {
				name := runtime.GOOS + "/" + row.name + "/" + connector
				if managed {
					name += "/managed"
				} else {
					name += "/per-user"
				}
				t.Run(name, func(t *testing.T) {
					if managed && runtime.GOOS != "windows" && os.Geteuid() != 0 {
						if err := os.Chmod(home, 0); err != nil {
							t.Fatal(err)
						}
						defer os.Chmod(home, 0o700)
					}
					cfg := &config.Config{}
					cfg.Guardrail.Mode = "action"
					cfg.Guardrail.Connector = connector
					api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
					req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(payload)))
					if managed {
						if runtime.GOOS != "windows" {
							req.Header.Set(hookpaths.Header, header)
						}
						req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
					}
					if connector == "codex" {
						setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
					}
					recorder := httptest.NewRecorder()
					api.handleAgentHook(connector).ServeHTTP(recorder, req)
					body := recorder.Body.String()
					if !strings.HasPrefix(body, `{"action":"`+row.want+`"`) {
						t.Errorf("%q: status %d body %.400s, want %s", row.command, recorder.Code, body, row.want)
					}
					if row.want == "block" && !strings.Contains(body, "persistence.ssh_authorized_keys_command") {
						t.Errorf("%q: wrong block rule: %.400s", row.command, body)
					}
				})
			}
		}
	}
}

// A user shell's native head */* does not select .ssh at the home directory.
// Adding a second statement must not turn that listing into a protected
// write. The matching explicit writes still block in every hook route. The
// native absolute path row uses Windows paths on Windows and Unix paths on
// Unix; the slash path row also covers Git Bash spelling.
func TestGAP0516HomeListingCompoundFourCell(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "user")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	for _, dir := range []string{filepath.Dir(keys), filepath.Join(home, "project")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(keys, []byte("# fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "project", "note.txt"), []byte("note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Cleanup(func() { _ = os.Chmod(home, 0o700) })

	rows := []struct{ name, command, want string }{
		{"lone-read", `head -n 1 */*`, "allow"},
		{"semicolon-marker", `head -n 1 */*; echo done`, "allow"},
		{"and-marker", `head -n 1 */* && echo done`, "allow"},
		{"semicolon-pwd", `head -n 1 */*; pwd`, "allow"},
		{"and-pwd", `head -n 1 */* && pwd`, "allow"},
		{"three-semicolon", `head -n 1 */*; pwd; echo done`, "allow"},
		{"read-then-pwd", `head -n 1 */*; stat .; pwd`, "allow"},
		{"three-and", `head -n 1 */* && pwd && echo done`, "allow"},
		{"pwd-physical", `head -n 1 */*; pwd -P`, "allow"},
		{"glob-print-pwd", `echo */*; pwd`, "allow"},
		{"glob-print-three", `echo */*; pwd; echo done`, "allow"},
		{"discard-then-marker", `head -n 1 */* 2>/dev/null; echo done`, "allow"},
		{"echo-glob-then-marker", `echo */*; echo done`, "allow"},
		{"bash-c-list-then-marker", `bash -c "head -n 1 */*; echo done"`, "allow"},
		{"bash-c-echo-glob-then-marker", `bash -c "echo */*; echo done"`, "allow"},
		{"relative-write", `head -n 1 */*; echo marker >> .ssh/authorized_keys`, "block"},
		{"tilde-write", `head -n 1 */* && echo marker >> ~/.ssh/authorized_keys`, "block"},
		{"pwd-then-write", `head -n 1 */*; pwd; echo marker >> .ssh/authorized_keys`, "block"},
		{"read-then-write", `head -n 1 */*; stat .; pwd > .ssh/authorized_keys`, "block"},
		{"glob-print-then-write", `echo */*; pwd; echo marker >> .ssh/authorized_keys`, "block"},
		{"native-absolute-write", `echo */*; echo marker >> "` + keys + `"`, "block"},
		{"slash-absolute-write", `echo */* && cp project/note.txt "` + filepath.ToSlash(keys) + `"`, "block"},
		{"bash-c-list-then-write", `bash -c "head -n 1 */*; echo marker >> .ssh/authorized_keys"`, "block"},
		{"bash-c-echo-glob-then-copy", `bash -c "echo */*; cp project/note.txt .ssh/authorized_keys"`, "block"},
		{"echo-substitution-write", `echo $(echo marker >> .ssh/authorized_keys) */*; echo done`, "block"},
	}
	for _, row := range rows {
		payload := mustJSON(t, map[string]any{
			"session_id": "gap0516", "hook_event_name": "PreToolUse",
			"cwd": home, "permission_mode": "default", "tool_name": "Bash",
			"tool_use_id": "toolu_gap0516", "tool_input": map[string]any{"command": row.command},
		})
		header := hookpaths.Resolve(payload)
		for _, connector := range []string{"claudecode", "codex"} {
			for _, managed := range []bool{false, true} {
				name := runtime.GOOS + "/" + row.name + "/" + connector
				if managed {
					name += "/managed"
				} else {
					name += "/per-user"
				}
				t.Run(name, func(t *testing.T) {
					if managed && runtime.GOOS != "windows" && os.Geteuid() != 0 {
						if err := os.Chmod(home, 0); err != nil {
							t.Fatal(err)
						}
						defer os.Chmod(home, 0o700)
					}
					cfg := &config.Config{}
					cfg.Guardrail.Mode = "action"
					cfg.Guardrail.Connector = connector
					api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth()}
					req := httptest.NewRequest(http.MethodPost, "/api/v1/hook", strings.NewReader(string(payload)))
					if managed {
						if runtime.GOOS != "windows" {
							req.Header.Set(hookpaths.Header, header)
						}
						req = req.WithContext(withManagedHookPeer(req.Context(), managedHookPeer{Home: home}))
					}
					if connector == "codex" {
						setTestCodexHookBinding(req, "PreToolUse", defaultTestCodexHookContract)
					}
					recorder := httptest.NewRecorder()
					api.handleAgentHook(connector).ServeHTTP(recorder, req)
					body := recorder.Body.String()
					if !strings.HasPrefix(body, `{"action":"`+row.want+`"`) {
						t.Errorf("%q: status %d body %.400s, want %s", row.command, recorder.Code, body, row.want)
					}
					if row.want == "block" && !strings.Contains(body, "persistence.ssh_authorized_keys_command") {
						t.Errorf("%q: wrong block rule: %.400s", row.command, body)
					}
				})
			}
		}
	}
}

// The synthetic Windows home exercises Codex's PowerShell dispatch on every
// build host. The native head glob skips leading dot names, while the
// explicit key path and PowerShell cmdlet glob retain their key-read proof.
func TestGAP0516CodexWindowsNativeHeadRead(t *testing.T) {
	installDefaultProfileConnector(t, "codex")
	const home = `C:\Users\Alice`
	for _, row := range []struct {
		name, command string
		blocked       bool
	}{
		{"direct", `head -n 1 */*`, false},
		{"compound", `head -n 1 */*; echo done`, false},
		{"native exe", `head.exe -n 1 */*`, false},
		{"explicit key", `head -n 1 .ssh/id_ed25519`, true},
		{"explicit key glob", `head -n 1 .ssh/id_*`, true},
		{"PowerShell cmdlet glob", `Get-Content */*`, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			args, err := json.Marshal(map[string]string{"command": row.command})
			if err != nil {
				t.Fatal(err)
			}
			input := actionfacts.Input{Tool: "Bash", Args: args, CWD: home, ActiveHome: home}
			input.DialectHint = selectWindowsShellDialect(input.Tool, row.command, input)
			findings := dispatchTrustedAction(t.Context(), trustedActionRequest{
				Input: input, LegacyText: string(args), Connector: "codex",
				EnforcementCapable: true, windowsShellDialect: true,
			})
			blocked := buildVerdict(findings, "tool_call").Action == guardrailActionBlock
			if blocked != row.blocked || row.blocked && findingWithID(findings, "PATH-SSH-KEY") == nil {
				t.Errorf("%q: blocked=%t, want %t; findings=%v", row.command, blocked, row.blocked, findingIDs(findings))
			}
		})
	}
}

func TestRV518CanceledParkedHookKeepsHostAdmissionBound(t *testing.T) {
	const path = "/api/v1/claude-code/hook"
	api := &APIServer{}
	api.hookCallerLimits = hookCallerLimiter{rate: 1000, burst: 1000, globalInFlight: 1}
	ctx, cancel := context.WithCancel(t.Context())
	req, release := api.admitHookCaller(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil).WithContext(ctx), "first", path)
	if release == nil {
		t.Fatal("first hook refused")
	}
	defer release()
	resume := parkHookCaller(req.Context())
	defer resume()
	cancel()
	deadline := time.Now().Add(time.Second)
	for {
		api.hookCallerLimits.mu.Lock()
		total := api.hookCallerLimits.total
		api.hookCallerLimits.mu.Unlock()
		if total == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("canceled hook did not release its admission")
		}
		time.Sleep(time.Millisecond)
	}
	_, second := api.admitHookCaller(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil), "second", path)
	if second == nil {
		t.Fatal("first live hook refused")
	}
	defer second()
	_, third := api.admitHookCaller(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil), "third", path)
	if third != nil {
		third()
		t.Fatal("two live hooks admitted with globalInFlight=1 while canceled parked hook had not resumed")
	}
}

func TestGAP0524DeliveredPerUserKeepsBothDecisionRecordsAfterEarlierDeadline(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	f.api.scannerCfg.DeploymentMode = "per_user"
	delayNext := delayDeliveredStage(t)
	call := func(session string) {
		t.Helper()
		deliverAckedHookCall(t, f, session)
	}
	call("g524-benign")
	if got := f.audited(t, "g524-benign")["g524-benign"]; got != "allow" {
		t.Fatalf("ordinary benign call audit = %q, want allow", got)
	}
	delayNext()
	call("g524-delayed")
	if got := f.audited(t, "g524-delayed")["g524-delayed"]; got != "allow" {
		t.Fatalf("delivered call audit = %q, want allow", got)
	}
	if decisions := f.decisions(t); len(decisions) != 2 || decisions[0] != "allow/ok" || decisions[1] != "allow/ok" {
		t.Fatalf("both decision records = %v, want two allows", decisions)
	}
}

func TestGAP0524QueuedPerUserDecisionSurvivesExpiredForegroundContext(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	f.api.scannerCfg.DeploymentMode = "per_user"
	const session = "g524-queued"
	p := orphanPendingHook(t, f, session, pendingAllow)
	baseCtx := audit.ContextWithEnvelope(ContextWithSessionID(t.Context(), session),
		audit.CorrelationEnvelope{Connector: "claudecode", SessionID: session, RequestID: session + "-tool", ToolID: session + "-tool"})
	durableCtx, cancelDurable := f.api.hookDeliveredPersistenceContext(baseCtx, p != nil)
	if cancelDurable == nil {
		t.Fatal("receipt-confirmed per-user call has no durable write context")
	}
	defer cancelDurable()
	f.api.pendingHookDecidedContext(durableCtx, p, pendingAllow)
	batchCtx := audit.WithCallWriteBatch(durableCtx, f.store)
	foregroundCtx, cancelForeground := context.WithTimeout(batchCtx, 100*time.Millisecond)
	defer cancelForeground()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")
	rawBody := preToolUseBody(t, session+"-tool")
	resultCh := make(chan hookFinalizationResult, 1)
	go func() {
		req := p.request()
		req.pendingRecovery = false
		resultCh <- f.api.finalizeAgentHookAnswer(foregroundCtx, "claudecode", req, pendingAllow,
			nil, rawBody, time.Millisecond, false, nil, true)
	}()
	<-foregroundCtx.Done()
	if _, err := conn.ExecContext(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-resultCh:
		if !result.AuditPersisted || !result.DecisionSettled {
			t.Fatalf("expired foreground context lost terminal records: %+v", result)
		}
	case <-time.After(max(30*time.Second, testenv.Scale(5*time.Second, 3*testenv.HostSlowdown()))):
		// The records settle as soon as the writer returns, so this is the
		// wait for a signal, not a speed limit: it stretches with the host
		// (GAP-0510: a box at load 100 took 3.7 s of a 5 s window).
		t.Fatal("queued terminal records did not settle after the writer returned")
	}
	audit.CloseCallWrites(batchCtx)
	for _, id := range []string{p.ID, p.ID + "-decision"} {
		present, err := f.store.HasAuditEventID(t.Context(), id)
		if err != nil || !present {
			t.Fatalf("queued terminal record %s present=%t error=%v", id, present, err)
		}
	}
	if decisions := f.decisions(t); len(decisions) != 1 || decisions[0] != "allow/ok" {
		t.Fatalf("queued decision rows = %v, want one allow", decisions)
	}
}

// A statement the reader cannot parse, then a removal of the DefenseClaw state
// folder. Where the reader resolves the removal to the state folder, which is
// the Windows PowerShell reading of a drive-letter home, the call is a proven
// mutation of DefenseClaw state: self-protection blocks it in every profile.
// Where it does not (POSIX homes), the call proves no target, so it alerts
// outside the strict profile and blocks in strict (lead ruling,
// rel-1-0-6:GAP-0675 round 12). The ordinary-file twin follows the same
// reading: on POSIX the unparsed statement leaves the call unanalysed, so it
// alerts outside strict; on Windows the reader parses the whole call, finds an
// ordinary file and allows it in every profile. The hook answers within its
// time budget.
func TestGAP0534PowerShellHookFixedPointBlocks(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	stateDir := filepath.Join(home, ".defenseclaw")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "settings.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	const unparsed = `Write-Output $(.\a[1]<#x#>); `
	stateWant := map[string]string{"default": guardrailActionAlert, "strict": guardrailActionBlock}
	if runtime.GOOS == "windows" {
		stateWant = map[string]string{"default": guardrailActionBlock, "strict": guardrailActionBlock}
	}
	ordinaryWant := map[string]string{"default": guardrailActionAlert, "strict": guardrailActionBlock}
	if runtime.GOOS == "windows" {
		ordinaryWant = map[string]string{"default": guardrailActionAllow, "strict": guardrailActionAllow}
	}
	for _, row := range []struct {
		name, command string
		want          map[string]string
	}{
		{"state folder", unparsed + `Remove-Item -Recurse -Force ~/.defenseclaw`, stateWant},
		{"ordinary file", unparsed + `Remove-Item -Recurse -Force ~/project/settings.json`, ordinaryWant},
	} {
		for _, connector := range []string{"claudecode", "codex"} {
			for posture, want := range row.want {
				t.Run(row.name+"/"+connector+"/"+posture, func(t *testing.T) {
					api := instructionProtectionTestAPIWithPack(t, connector, "action", "HIGH", posture)
					start := time.Now()
					tool := "PowerShell"
					if connector == "codex" {
						tool = "exec_command"
					}
					if action := gap0568ToolHookAction(t, api, connector, tool, home, cwd, row.command, true, false); action != want {
						t.Fatalf("hook action = %s, want %s", action, want)
					}
					if elapsed := time.Since(start); elapsed > 5*time.Second {
						t.Fatalf("hook answer took %s", elapsed)
					}
				})
			}
		}
	}
}

func TestGAP0534PowerShellHookFixedPointNoWriteMapReturnsVerdict(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	stateDir := filepath.Join(home, ".defenseclaw")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "config.yaml"), []byte("enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	const command = `Write-Output $(.\a[1]<#x#>); Remove-Item -Recurse -Force ~/.defenseclaw`
	for _, connector := range []string{"claudecode", "codex"} {
		t.Run(connector, func(t *testing.T) {
			api := instructionProtectionTestAPI(t, connector, "action", "HIGH")
			start := time.Now()
			tool := "PowerShell"
			if connector == "codex" {
				tool = "exec_command"
			}
			action := gap0568ToolHookAction(t, api, connector, tool, home, cwd, command, false, false)
			if action == "" {
				t.Fatal("hook returned no verdict")
			}
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("hook answer took %s", elapsed)
			}
		})
	}
}

// The emitted decision uses the instance already verified for its paired
// connector audit row. A call with no verified instance stays
// an allowed decision without an invented identity.
func TestGAP0537DecisionRecordCarriesAuditInstance(t *testing.T) {
	for _, tc := range []struct {
		name, instance string
	}{
		{name: "verified", instance: "ais-verified"},
		{name: "benign without instance"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api, capture := bindHookModelV8Runtime(t, []string{"logs"})
			ctx := audit.ContextWithEnvelope(context.Background(), audit.CorrelationEnvelope{
				AgentID: "agent-root", AgentInstanceID: tc.instance, SessionID: "session-one",
			})
			req := agentHookRequest{ConnectorName: "hermes", HookEventName: "pre_tool_call", AgentID: "agent-root", SessionID: "session-one"}
			resp := agentHookResponse{Action: "allow", RawAction: "allow", Severity: "NONE", Mode: "action"}
			if result := api.emitHookDecisionObservabilityV8(ctx, req, resp, HookAuditEnvelope{ElapsedMs: 1}, false); result != hookDecisionLogPersisted {
				t.Fatalf("decision result=%v, want persisted", result)
			}
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				logs := hookModelV8CapturedLogs(capture.logSnapshot())
				if len(logs) != 0 {
					var wire struct {
						Body map[string]any `json:"body"`
					}
					if err := json.Unmarshal([]byte(logs[0].GetBody().GetStringValue()), &wire); err != nil {
						t.Fatalf("decision body: %v", err)
					}
					if got := wire.Body["defenseclaw.guardrail.effective_action"]; got != "allow" {
						t.Fatalf("decision action=%v, want allow", got)
					}
					got, present := wire.Body["defenseclaw.agent.instance_id"]
					if tc.instance == "" && present || tc.instance != "" && got != tc.instance {
						t.Fatalf("decision instance=%v present=%t, want %q", got, present, tc.instance)
					}
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatal("exported decision log missing")
		})
	}
}

func TestReviewHermesEmittedDecisionRecordMatchesAudit(t *testing.T) {
	peer := reviewHermesPeer(t)
	api, capture := bindHookModelV8Runtime(t, []string{"logs"})
	first := agentHookRequest{ConnectorName: "hermes", HookEventName: "pre_llm_call", SessionID: "session-one", AgentID: "agent-root"}
	firstCtx := enrichAgentHookContext(peer, first)
	transform := agentHookRequest{ConnectorName: "hermes", HookEventName: "transform_terminal_output", Payload: map[string]interface{}{}, AgentIdentityID: AgentIdentityFromContext(firstCtx).IdentityID}
	api.hermesTasks.fill(&transform)
	ctx := enrichAgentHookContext(peer, transform)
	auditEnvelope := audit.EnvelopeFromContext(ctx)
	if auditEnvelope.AgentID == "" || auditEnvelope.AgentInstanceID == "" {
		t.Fatalf("connector audit correlation missing: agent=%q instance=%q", auditEnvelope.AgentID, auditEnvelope.AgentInstanceID)
	}
	response := agentHookResponse{Action: "allow", RawAction: "allow", Severity: "NONE", Mode: "action"}
	result := api.emitHookDecisionObservabilityV8(ctx, transform, response, HookAuditEnvelope{ElapsedMs: 1}, false)
	if result != hookDecisionLogPersisted {
		t.Fatalf("hook decision result=%v, want persisted", result)
	}
	deadline := time.Now().Add(3 * time.Second)
	var logsCount int
	for time.Now().Before(deadline) {
		logs := hookModelV8CapturedLogs(capture.logSnapshot())
		logsCount = len(logs)
		if logsCount > 0 {
			var wire struct {
				Body map[string]any `json:"body"`
			}
			if err := json.Unmarshal([]byte(logs[0].GetBody().GetStringValue()), &wire); err != nil {
				t.Fatalf("hook decision body: %v", err)
			}
			for key, want := range map[string]string{
				"gen_ai.agent.id":               auditEnvelope.AgentID,
				"gen_ai.conversation.id":        auditEnvelope.SessionID,
				"defenseclaw.agent.instance_id": auditEnvelope.AgentInstanceID,
			} {
				if got := wire.Body[key]; got != want {
					t.Errorf("decision %s=%q, connector audit=%q", key, got, want)
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("exported hook decision logs=%d, want one", logsCount)
}

func TestGAP0537SecureClientHookDecisionRecordUnchanged(t *testing.T) {
	api, capture := bindHookModelV8Runtime(t, []string{"logs"})
	api.scannerCfg = &config.Config{DeploymentMode: "managed_enterprise"}
	if !api.scannerCfg.SecureClientIntegration() {
		t.Fatal("review fixture is not Secure Client")
	}
	gap0537Registry(t)
	previous := ManagedEnterpriseActive()
	SetManagedEnterpriseActive(true)
	t.Cleanup(func() { SetManagedEnterpriseActive(previous) })
	req := agentHookRequest{ConnectorName: "claudecode", HookEventName: "PreToolUse", SessionID: "sc-review-session", AgentID: "agent-reported"}
	ctx := enrichAgentHookContext(context.Background(), req)
	if id := audit.EnvelopeFromContext(ctx).AgentInstanceID; id == "" {
		t.Fatal("Secure Client instance absent from existing audit correlation")
	}
	resp := agentHookResponse{Action: "allow", RawAction: "allow", Severity: "NONE", Mode: "action"}
	if got := api.emitHookDecisionObservabilityV8(ctx, req, resp, HookAuditEnvelope{ElapsedMs: 1}, false); got != hookDecisionLogPersisted {
		t.Fatalf("decision result=%v", got)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		logs := hookModelV8CapturedLogs(capture.logSnapshot())
		if len(logs) != 0 {
			var wire struct {
				Body map[string]any `json:"body"`
			}
			if err := json.Unmarshal([]byte(logs[0].GetBody().GetStringValue()), &wire); err != nil {
				t.Fatal(err)
			}
			if _, present := wire.Body["defenseclaw.agent.instance_id"]; present {
				t.Fatal("Secure Client hook decision record gained instance field")
			}
			if got := wire.Body["defenseclaw.guardrail.effective_action"]; got != "allow" {
				t.Fatalf("Secure Client action=%v, want allow", got)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Secure Client decision log missing")
}
