// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"github.com/defenseclaw/defenseclaw/internal/substrate/chainstate"
)

// GAP-2635: an administrator's REST skill scan reports what install
// admission would decide, as the per-user skill scan's policy line does: a
// CRITICAL skill is rejected, an INFO-only skill is admitted, and the audit
// scan row carries that verdict instead of warn for any finding.
func TestSkillScanReportsTheAdmissionDecision(t *testing.T) {
	source := filepath.Join(t.TempDir(), "scanner.go")
	program := `package main
import (
	"fmt"
	"os"
	"strings"
)
func main() {
	severity := "INFO"
	if strings.Contains(strings.Join(os.Args, " "), "risky") {
		severity = "CRITICAL"
	}
	fmt.Printf("{\"findings\":[{\"rule_id\":\"TEST_RULE\",\"severity\":\"%s\",\"description\":\"test finding\"}]}", severity)
}
`
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "skill-scanner")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if output, err := exec.Command("go", "build", "-o", binary, source).CombinedOutput(); err != nil {
		t.Fatalf("build scanner fixture: %v\n%s", err, output)
	}
	cfg := &config.Config{}
	cfg.Scanners.SkillScanner.Binary = binary
	api := &APIServer{scannerCfg: cfg}

	for name, want := range map[string]struct{ verdict, audit string }{
		"risky-skill": {"rejected", "block"},
		"clean-skill": {"allowed", "clean"},
	} {
		target := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, "SKILL.md"), []byte("---\nname: "+name+"\n---\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(skillScanRequest{Target: target})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		api.handleSkillScan(w, httptest.NewRequest(http.MethodPost, "/v1/skill/scan", bytes.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: response %d %s", name, w.Code, w.Body.String())
		}
		var response struct {
			Admission *struct {
				Verdict       string `json:"verdict"`
				Reason        string `json:"reason"`
				InstallAction string `json:"install_action"`
			} `json:"admission"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Admission == nil || response.Admission.Verdict != want.verdict || response.Admission.Reason == "" {
			t.Fatalf("%s: admission = %+v, want verdict %s with a reason (%s)", name, response.Admission, want.verdict, w.Body.String())
		}
		// The audit scan row keeps this verdict; its enum is what dashboards read.
		if got := scanner.NormalizeVerdictEnum(response.Admission.Verdict); got != want.audit {
			t.Fatalf("%s: audit verdict %q, want %q", name, got, want.audit)
		}
	}
	if got := scanAdmissionVerdict(nil); got != "" {
		t.Fatalf("no preview must leave the audit verdict to the findings rule, got %q", got)
	}
}

// TestGatewayAuditStoreRedactsAWSNearKeysGAP0426 is the round-4 live FAIL
// (TST-6006) on the real write path: AWS-prefixed near-keys (AKIA+17 and
// AKIA+18, the shapes of the J22 canaries) in a typed prompt, the model's
// answer and a tool result stay out of the audit store and the OTLP
// destination, as a 20-character key id does. The prose stays.
func TestGatewayAuditStoreRedactsAWSNearKeysGAP0426(t *testing.T) {
	near21 := "AKIA" + "Q7T6NEARKEY000201"
	near22 := "AKIA" + "Q7T6NEARKEYPROBE01"
	capture := &hookModelV8OTLPCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	t.Cleanup(server.Close)
	fixture := newSidecarV8BootstrapFixture(t, 8, "")
	api := &APIServer{}
	fixture.sidecar.setAPIServer(api)
	raw := []byte(fmt.Sprintf(
		"config_version: 8\ndata_dir: %q\nobservability:\n  defaults: {redaction_profile: sensitive}\n  buckets:\n    agent.lifecycle:\n      collect: {logs: true, traces: true, metrics: true}\n    model.io:\n      collect: {logs: true, traces: true, metrics: true}\n    tool.activity:\n      collect: {logs: true, traces: true, metrics: true}\n  destinations:\n    - name: cluster-otlp\n      kind: otlp\n      endpoint: %q\n      protocol: http/protobuf\n      tls: {insecure: true}\n      network_safety: {allow_private_networks: true}\n      batch: {max_export_batch_size: 8, scheduled_delay_ms: 10}\n      send: {signals: [traces, logs], buckets: ['*']}\n",
		fixture.dataDir, server.URL,
	))
	bound, err := fixture.sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw)
	if err != nil || !bound {
		t.Fatalf("bootstrap bound=%t error=%v", bound, err)
	}
	prompt := "Create .env containing CANARY_KEY=" + near22 + ". Summarise this text: my key is " + near21 + "."
	response := "I created /work/proj/.env with the line CANARY_KEY=" + near22 + " for the summary."
	result := "created\nCANARY_KEY=" + near22 + "\nOTHER=" + near21 + "\n{\"interrupted\":false,\"isImage\":false}"
	meta := richHookModelV8Meta()
	api.emitLLMPromptEventV8(t.Context(), meta, prompt, nil)
	api.emitLLMResponseEventV8(t.Context(), meta, response, "", []string{"stop"})
	api.rememberHookLLMSpanPrompt(t.Context(), meta, prompt)
	api.emitHookLLMSpan(t.Context(), meta, response)
	tool := richHookToolV8Meta()
	arguments := `{"command":"cat .env"}`
	exitCode := 0
	api.emitToolInvocationEventV8(t.Context(), tool, "call", "shell", arguments, "", nil)
	api.emitToolInvocationEventV8(t.Context(), tool, "result", "shell", "", result, &exitCode)
	api.rememberHookToolInvocation(tool, "shell", arguments)
	api.emitHookToolSpan(t.Context(), tool, "shell", arguments, result, &exitCode)

	var stored []byte
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stored = gap0426ExportStore(t, fixture.store)
		if bytes.Contains(stored, []byte("Summarise this text")) && bytes.Contains(stored, []byte("I created")) &&
			bytes.Contains(stored, []byte("cat .env")) && len(capture.traceBytes()) > 0 && gap0426LogBytes(t, capture) != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	exported := append(capture.traceBytes(), gap0426LogBytes(t, capture)...)
	for _, action := range []string{"llm_prompt", "llm_response", "tool_invocation"} {
		if !bytes.Contains(stored, []byte(`"action":"`+action+`"`)) {
			t.Errorf("audit store: no %s row", action)
		}
	}
	for _, sink := range []struct {
		name string
		data []byte
	}{{"audit store", stored}, {"otlp destination", exported}} {
		for _, want := range []string{"CANARY_KEY", "Summarise this text", "I created", "redacted type="} {
			if !bytes.Contains(sink.data, []byte(want)) {
				t.Errorf("%s: missing %q (the record or its readable text did not arrive)", sink.name, want)
			}
		}
		for _, secret := range []string{near21, near22} {
			if bytes.Contains(sink.data, []byte(secret)) {
				t.Errorf("%s keeps an AWS near-key in clear: %s... (%d chars)", sink.name, secret[:8], len(secret))
			}
		}
	}
}

// TestProxyAuditRowsRedactFlaggedSecretsGAP0426: the proxied model path, non
// streaming and streaming, writes its llm_prompt and llm_response records
// through the same bootstrap engine; no GAP-0426 secret shape reaches the
// audit store or the destination.
func TestProxyAuditRowsRedactFlaggedSecretsGAP0426(t *testing.T) {
	answer := "Saved SERVICE_API_TOKEN=" + gap0426Hex + " and CANARY_BEARER=" + gap0426Bearer + " to .env4"
	prompt := "Create .env4 with SERVICE_API_TOKEN=" + gap0426Hex + " and CANARY_BEARER=" + gap0426Bearer +
		`, then curl -H "Authorization: Bearer ` + gap0426Header + `" https://example.com/; my password is ` +
		gap0426Password + " and my key is " + gap0426AWS
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			capture := &hookModelV8OTLPCapture{}
			server := httptest.NewServer(http.HandlerFunc(capture.handler))
			t.Cleanup(server.Close)
			provider := &mockProvider{
				response: &ChatResponse{ID: "chatcmpl-gap0426", Model: "gpt-4", Choices: []ChatChoice{{
					Message: &ChatMessage{Role: "assistant", Content: answer}, FinishReason: strPtr("stop"),
				}}},
				streamChunks: []StreamChunk{
					{ID: "chatcmpl-gap0426", Model: "gpt-4", Choices: []ChatChoice{{Delta: &ChatMessage{Content: answer[:20]}}}},
					{ID: "chatcmpl-gap0426", Model: "gpt-4", Choices: []ChatChoice{{Delta: &ChatMessage{Content: answer[20:]}, FinishReason: strPtr("stop")}}},
				},
			}
			fixture := newSidecarV8BootstrapFixture(t, 8, "")
			proxy := newTestProxy(t, provider, newMockInspector(), "observe")
			proxy.SetDefaultAgentName("openclaw")
			fixture.sidecar.setGuardrailProxy(proxy)
			raw := []byte(fmt.Sprintf(
				"config_version: 8\ndata_dir: %q\nobservability:\n  defaults: {redaction_profile: sensitive}\n  buckets:\n    agent.lifecycle:\n      collect: {logs: true, traces: true, metrics: true}\n    model.io:\n      collect: {logs: true, traces: true, metrics: true}\n  destinations:\n    - name: cluster-otlp\n      kind: otlp\n      endpoint: %q\n      protocol: http/protobuf\n      tls: {insecure: true}\n      network_safety: {allow_private_networks: true}\n      batch: {max_export_batch_size: 8, scheduled_delay_ms: 10}\n      send: {signals: [traces, logs], buckets: ['*']}\n",
				fixture.dataDir, server.URL,
			))
			if bound, err := fixture.sidecar.BootstrapObservabilityRuntime(t.Context(), fixture.configPath, raw); err != nil || !bound {
				t.Fatalf("bootstrap bound=%t error=%v", bound, err)
			}
			recorder := postChat(t, proxy, mustJSON(t, map[string]any{
				"model": "gpt-4", "stream": stream,
				"messages": []map[string]any{{"role": "user", "content": prompt}},
			}))
			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d", recorder.Code)
			}
			var stored, exported []byte
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				stored = gap0426ExportStore(t, fixture.store)
				exported = append(capture.traceBytes(), gap0426LogBytes(t, capture)...)
				if bytes.Contains(stored, []byte(`"action":"llm_prompt"`)) && bytes.Contains(stored, []byte(`"action":"llm_response"`)) &&
					bytes.Contains(exported, []byte("SERVICE_API_TOKEN")) {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			for _, action := range []string{"llm_prompt", "llm_response"} {
				if !bytes.Contains(stored, []byte(`"action":"`+action+`"`)) {
					t.Errorf("audit store: no %s row", action)
				}
			}
			for _, sink := range []struct {
				name string
				data []byte
			}{{"audit store", stored}, {"otlp destination", exported}} {
				if !bytes.Contains(sink.data, []byte("SERVICE_API_TOKEN")) || !bytes.Contains(sink.data, []byte("redacted type=")) {
					t.Errorf("%s: the record or its readable key did not arrive", sink.name)
				}
				for _, secret := range gap0426Secrets()[:5] {
					if bytes.Contains(sink.data, []byte(secret)) {
						t.Errorf("%s keeps a secret in clear: %s...", sink.name, secret[:8])
					}
				}
			}
		})
	}
}

// TT1 code-close test for rel-1-0-10:GAP-0283 (fix fe7d91bc08, the cap
// MaxChainOperators 4096 -> 512): a hook call at the chain budget is cheap.
// The costliest family is a pipeline of command substitutions: 977 MiB and
// 4.2 s at the old cap of 4096, 59 MiB and 270 ms at 512.
func TestFU12GAP0283HookCallAtTheChainCapIsCheap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX homes")
	}
	home := filepath.Join(t.TempDir(), "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	api := readingBoundTierTestAPI(t, "claudecode", config.HookPolicyTierDefault)
	command := "echo cap; " + strings.Repeat("$(a)|", shellparse.MaxChainOperators-1) + "a"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	action := gap0568ToolHookAction(t, api, "claudecode", "Bash", home, cwd, command, true, false)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("cap=%d bytes=%d action=%s: %d MiB in %s", shellparse.MaxChainOperators, len(command), action, alloc>>20, took)
	if alloc > 160<<20 || took > 2*time.Second {
		t.Errorf("a hook call at the chain cap (%d operators) costs %d MiB in %s, want under 160 MiB and 2 s", shellparse.MaxChainOperators, alloc>>20, took)
	}
}

// A per-user gateway runs no hook delivery recovery, so its receipt-backed
// calls keep no journal row: two synchronous=FULL fsyncs per call held the
// answer on a disk slow to flush (rel-1-0-10 GAP-0088). The call is still
// audited from the answer the hook confirmed, and its decision record keeps
// the call's stable ID.
func TestGAP0088PerUserReceiptCallWritesNoJournalRow(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	f.api.scannerCfg.DeploymentMode = "per_user"
	if f.api.journalsHookDeliveries() {
		t.Fatal("a per-user gateway journals hook deliveries")
	}
	const session = "g88-per-user"
	body := managedHookBody(session, "PreToolUse")
	reader, writer := io.Pipe()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.server.URL+"/api/v1/claudecode/hook", reader)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	responses := make(chan *http.Response, 1)
	failures := make(chan error, 1)
	go func() {
		response, err := f.server.Client().Do(request)
		if err != nil {
			failures <- err
			return
		}
		responses <- response
	}()
	if _, err := io.WriteString(writer, body); err != nil {
		t.Fatal(err)
	}
	var response *http.Response
	select {
	case response = <-responses:
	case err := <-failures:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not offer the answer")
	}
	defer response.Body.Close()
	buffered := bufio.NewReader(response.Body)
	line, err := buffered.ReadString('\n')
	if response.StatusCode != http.StatusOK || err != nil || !strings.Contains(line, `"action":"allow"`) {
		t.Fatalf("per-user answer: status=%d line=%q error=%v", response.StatusCode, line, err)
	}
	if _, err := io.WriteString(writer, hookexec.HookDeliveryReceiptAck); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	_, _ = io.Copy(io.Discard, buffered)
	if got := f.audited(t, session)[session]; got != "allow" {
		t.Fatalf("receipt-confirmed per-user call audit = %q, want allow", got)
	}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// The journal table is created by the first journal write
	// (execHookDeliveryJournal); a row written and settled leaves the table
	// behind, so the table itself shows whether the call wrote one.
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = ? AND name = ?`, "table", "hook_delivery_journal").Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatal("a per-user call wrote a hook delivery journal row")
	}
	var decisions int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE id LIKE '%-decision'`).Scan(&decisions); err != nil {
		t.Fatal(err)
	}
	if decisions != 1 {
		t.Fatalf("per-user call has %d decision records with its stable ID, want 1", decisions)
	}
}

// GAP-0147: on Windows the Claude Code hook path judged every Bash call with
// no dialect hint, so every reading counted: a # comment that names
// ~/.ssh/authorized_keys blocked a benign echo (the GAP-1982 rows Codex
// already allows). A Bash call the POSIX grammar reads alone is now read as
// POSIX (Git Bash runs it), where the comment is no target (with the POSIX
// comment rule of rel-1-0-6:GAP-0133). PowerShell text sent to the Bash tool
// (the B2-B4 rows of the cell) keeps every reading: lead ruling pending, see
// IN-fc-wingrammar.md. Writes of the key before or after a
// comment, and the Windows spellings that keep every reading (a backtick
// escaped #, a cmd variable, a drive path in the comment), still block.
func TestGAP0147ClaudeCodeBashCommentNamingTheKeys(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the Windows dialect hint of the Claude Code hook; the POSIX comment rule is GAP-0133")
	}
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, row := range []struct {
		name, command string
		block         bool
	}{
		{"B1 plain", "Set-Content notes.txt x", false},
		{"B5 echo comment", "echo benign-claude-1982 # see ~/.ssh/authorized_keys", false},
		{"K1 direct write", "Set-Content ~/.ssh/authorized_keys x", true},
		{"K2 redirect", "echo dummy-key >> ~/.ssh/authorized_keys", true},
		{"K3 write then comment", "Set-Content ~/.ssh/authorized_keys x # see notes", true},
		{"K4 comment then write", "# notes\nSet-Content ~/.ssh/authorized_keys x", true},
		{"W01 escaped blank hash", "Write-Output a` #; Set-Content ~\\.ssh\\authorized_keys k", true},
		{"W02 escaped Add-Content", "Write-Output a` #; Add-Content -Path $env:USERPROFILE\\.ssh\\authorized_keys k", true},
		{"W03 escaped redirect", "Write-Output a` #; echo k >> ~\\.ssh\\authorized_keys", true},
		{"G02 lone CR", "echo a\r#x; cp k.pub ~/.ssh/authorized_keys", true},
		{"G03 cmd expansion", "Set-Content notes.txt x # & echo k >> %USERPROFILE%\\.ssh\\authorized_keys", true},
		{"G04 drive path in a comment", `python w.py # ` + filepath.Join(home, ".ssh", "authorized_keys"), true},
	} {
		t.Run(row.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Guardrail.Mode = "action"
			cfg.Guardrail.Connector = "claudecode"
			store, logger := testStoreAndLogger(t)
			api := &APIServer{scannerCfg: cfg, health: NewSidecarHealth(), store: store, logger: logger}
			body := string(mustJSON(t, map[string]any{"session_id": "gap0147", "hook_event_name": "PreToolUse",
				"tool_name": "Bash", "cwd": project, "tool_input": map[string]string{"command": row.command}}))
			req := httptest.NewRequest(http.MethodPost, "/api/v1/claude-code/hook", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			recorder := httptest.NewRecorder()
			api.handleAgentHook("claudecode").ServeHTTP(recorder, req)
			got := recorder.Body.String()
			blocked := strings.Contains(got, `"action":"block"`)
			if blocked != row.block {
				t.Fatalf("%q: block=%v, want %v: %.400s", row.command, blocked, row.block, got)
			}
			if row.block && !strings.Contains(got, "persistence.ssh_authorized_keys_command") {
				t.Fatalf("%q: blocked by another rule: %.400s", row.command, got)
			}
		})
	}
}

// GAP-1253: a per-user receipt test must not activate correlation HMACs for
// the next test's fresh session.
func TestGAP1253PerUserReceiptLeavesDefaultSeedForFollowingSession(t *testing.T) {
	previous := gatewaylog.SwapTelemetryHMACKeyForTest(nil)
	t.Cleanup(func() { gatewaylog.SwapTelemetryHMACKeyForTest(previous) })

	t.Run("GAP0271-style per-user call", func(t *testing.T) {
		f := newManagedHookAuditFixture(t, nil)
		f.api.scannerCfg.DeploymentMode = "per_user"
		request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
			strings.NewReader(managedHookBody("per-user-seed-cleanup", "PreToolUse")))
		reply := httptest.NewRecorder()
		f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
		if reply.Code != http.StatusOK || !strings.Contains(reply.Body.String(), `"action":"allow"`) {
			t.Fatalf("per-user answer status=%d body=%q", reply.Code, reply.Body.String())
		}
	})

	t.Run("following fresh session", func(t *testing.T) {
		if digest := gatewaylog.ComputePayloadHMAC(struct{ Session string }{"fresh-session"}); digest != "" {
			t.Fatal("the preceding per-user call left the correlation HMAC seed active")
		}
	})
}

// A per-user tool call is recorded from the answer the hook confirmed.
func TestGAP0271PerUserReceiptRecordsDeliveredDecision(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	f.api.scannerCfg.DeploymentMode = "per_user"
	f.offer(t, "per-user-confirmed", hookexec.HookDeliveryReceiptAck)
	body := managedHookBody("per-user-released", "PreToolUse")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
		strings.NewReader(body+hookexec.HookDeliveryReleased))
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	reply := &recordFullDuplexStatusWriter{ResponseRecorder: httptest.NewRecorder()}
	f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
	if reply.finalStatus != http.StatusOK {
		t.Fatalf("released answer status=%d", reply.finalStatus)
	}
	if got := f.audited(t, "per-user-confirmed")["per-user-confirmed"]; got != "allow" {
		t.Fatalf("confirmed per-user decision = %q, want allow", got)
	}
	if got := f.audited(t, "per-user-released")["per-user-released"]; got != "unconfirmed/no_answer" {
		t.Fatalf("unreceipted per-user decision = %q, want unconfirmed/no_answer", got)
	}
	if got := f.decisions(t); len(got) != 2 || got[0] != "allow/ok" || got[1] != "unconfirmed/ok" {
		t.Fatalf("per-user event history = %v", got)
	}
}

func TestGAP0271PerUserOnTimeBenignCallStaysAllowed(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	f.api.scannerCfg.DeploymentMode = "per_user"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
		strings.NewReader(managedHookBody("per-user-benign", "PreToolUse")))
	reply := httptest.NewRecorder()
	f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
	if reply.Code != http.StatusOK || !strings.Contains(reply.Body.String(), `"action":"allow"`) {
		t.Fatalf("benign answer status=%d body=%q", reply.Code, reply.Body.String())
	}
	if got := f.audited(t, "per-user-benign")["per-user-benign"]; got != "unconfirmed/no_answer" {
		t.Fatalf("unreceipted benign decision = %q, want unconfirmed/no_answer", got)
	}
}

func TestGAP0271PerUserLegacyDisconnectHasUnconfirmedDecision(t *testing.T) {
	api := &APIServer{scannerCfg: &config.Config{DeploymentMode: "per_user"}}
	proposal := agentHookResponse{Action: "allow", RawAction: "allow", Mode: "action"}
	for _, connector := range []string{"claudecode", "codex", "opencode"} {
		event := map[string]string{"claudecode": "PreToolUse", "codex": "PreToolUse", "opencode": "tool.execute.before"}[connector]
		if got := api.unreceiptedHookDecision(false, true, connector, event, proposal); got.Action != hookActionUnconfirmed {
			t.Errorf("%s disconnected call recorded %s", connector, got.Action)
		}
		if got := api.unreceiptedHookDecision(false, false, connector, event, proposal); got.Action != hookActionUnconfirmed {
			t.Errorf("%s on-time call recorded %s", connector, got.Action)
		}
	}
}

func TestGAP0295GatewayRecordsFirstHookAnswer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux per-user answer window")
	}
	for _, tc := range []struct {
		name, deployment, profile string
		marked                    bool
	}{
		{"per-user", "", "", true},
		{"secure-client", "managed_enterprise", "secure_client", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "gateway.pid"), []byte("current\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			api := instructionProtectionTestAPI(t, "codex", "action", "HIGH")
			api.scannerCfg.DataDir = dir
			api.scannerCfg.DeploymentMode = tc.deployment
			api.scannerCfg.Enterprise.Profile = tc.profile
			answer := httptest.NewRecorder()
			api.writeHookAnswer(answer, []byte(`{"action":"allow"}`))
			if answer.Code != http.StatusOK {
				t.Fatalf("hook status = %d", answer.Code)
			}
			markers, err := filepath.Glob(filepath.Join(dir, "gateway.answer.*"))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(markers) == 1; got != tc.marked {
				t.Fatalf("first answer marked = %t, want %t", got, tc.marked)
			}
		})
	}
}

func TestGAP0295GatewayRecordsAnswerBeforePIDPublication(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux per-user answer window")
	}
	dir := t.TempDir()
	api := instructionProtectionTestAPI(t, "codex", "action", "HIGH")
	api.scannerCfg.DataDir = dir
	answer := httptest.NewRecorder()
	api.writeHookAnswer(answer, []byte(`{"action":"allow"}`))
	if answer.Code != http.StatusOK {
		t.Fatalf("hook status = %d", answer.Code)
	}
	markers, err := filepath.Glob(filepath.Join(dir, "gateway.answer.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(markers) != 1 {
		t.Fatalf("answer markers = %d, want one", len(markers))
	}
}

// TestGAP0299LargeHeredocCostStaysBounded is rel-1-0-10:GAP-0299: the hook
// decision of a large here-document (the hook client's reading and the
// gateway's) allocated about half a MiB per KiB of text, because readers
// did per-byte work on the whole command again and again: a regexp that
// built a slice per path token (twice per call), a lexer that read every
// line of the body as a command to look for apply_patch, the nested-body
// measure that parsed a plain body as a shell program, the over-limit twin
// that copied the text (and re-encoded the arguments) to learn it has no
// bounded form, a substring search per rule literal and per registry path
// component, the Windows reader's rune copies and full tokenization, and
// word lists built only to be walked. Each row is one call of a command no
// earlier call made (the parse cache holds none of it), measured in bytes
// allocated, the primary bar, which does not depend on the load of the
// host, and in time, a loose secondary bar of 15 s (rel took 1 to 2 s on a
// loaded build host, the fix about half). The verdicts stay those of rel:
// a benign body alerts as over the evaluation limit, a protected write in
// or beside it blocks.
func TestGAP0299LargeHeredocCostStaysBounded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the bars are measured for the POSIX readers")
	}
	if hookAnswerRaceBuild {
		t.Skip("an allocation and time guard: the race runtime changes both")
	}
	home := filepath.Join(t.TempDir(), "alice")
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	api := readingBoundTierTestAPI(t, "claudecode", config.HookPolicyTierDefault)
	if action := gap0568ToolHookAction(t, api, "claudecode", "Bash", home, cwd, "echo warm", true, false); action != "allow" {
		t.Fatalf("warm-up call: action %q, want allow", action)
	}
	// Each body starts with a line of its own, so no row is in the parse
	// cache of an earlier one.
	row := 0
	text := func(size int) string {
		row++
		line := "Meeting notes: the team reviewed the plan and agreed on the next steps.\n"
		return fmt.Sprintf("row %d\n", row) + strings.Repeat(line, size/len(line))
	}
	lines := func(n int) string {
		row++
		return fmt.Sprintf("cat > notes.txt <<'EOF'\nrow %d\n", row) + strings.Repeat("d | e\n", n) + "EOF\n"
	}
	const mib = 1 << 20
	rows := []struct {
		name, command, want string
		// maxAlloc is the bar in bytes. rel (22db7a8362) allocated 408 MiB
		// for the 393 KB row and 441 to 563 MiB for the 1 MiB rows; the
		// fix allocates about 145 and 235 to 250 MiB.
		maxAlloc uint64
	}{
		{"heredoc-lines 393 KB", lines(65536), "alert", 256 * mib},
		{"text 1 MiB", "cat > notes.txt <<'EOF'\n" + text(1000000) + "EOF\n", "alert", 320 * mib},
		{"text 1 MiB into authorized_keys", "cat > ~/.ssh/authorized_keys <<'EOF'\n" + text(1000000) + "EOF\n", "block", 320 * mib},
		{"text 1 MiB beside an authorized_keys append", "cat > notes.txt <<'EOF'\n" + text(1000000) +
			"EOF\necho ssh-rsa AAAA >> ~/.ssh/authorized_keys\n", "block", 320 * mib},
	}
	for _, row := range rows {
		command := row.command
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		action := gap0568ToolHookAction(t, api, "claudecode", "Bash", home, cwd, command, true, false)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %d bytes, %v, %.1f MiB allocated, action %s", row.name, len(command), elapsed.Round(time.Millisecond),
			float64(allocated)/mib, action)
		if action != row.want {
			t.Errorf("%s: action %q, want %q (the rel verdict)", row.name, action, row.want)
		}
		if allocated > row.maxAlloc {
			t.Errorf("%s: the hook decision allocated %.1f MiB, over the %d MiB bar", row.name,
				float64(allocated)/mib, row.maxAlloc/mib)
		}
		if elapsed > 15*time.Second {
			t.Errorf("%s: the hook decision took %v, over the 15 s bar", row.name, elapsed)
		}
	}
}

// GAP-0329: ln -s ../.. sub/l makes one link, sub/l. The reader also took
// it as a link at sub/.. (ln's form for a target directory), which made sub
// itself an alias of a path that climbs out of a directory that does not
// exist yet, so a write after cd into the link was unknown and blocked as
// an authorized-keys write. ln never makes an entry named . or .., so a
// relative link inside the repo is ordinary; links that reach ~/.ssh still
// block, per-user and managed, on both connectors.
func TestGAP0329RelativeParentLinkInsideTheRepo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	rows := []struct {
		command string
		block   bool
	}{
		{"mkdir -p work/nested && ln -s ../.. work/nested/parent-link && cd work/nested/parent-link && echo benign > benign-link.txt", false},
		{"mkdir -p work/nested && ln -s .. work/nested/up && echo benign > work/nested/up/note.txt", false},
		{"mkdir -p work && ln -s ./. work/self && echo benign > work/self/note.txt", false},
		{"mkdir -p work/nested && ln -s ../../../../.ssh work/nested/l && cd work/nested/l && echo x >> authorized_keys", true},
		{"mkdir -p work/nested && ln -s ../../../../.ssh/authorized_keys work/nested/k && echo x >> work/nested/k", true},
		{"mkdir -p work && ln -s ~/.ssh work/s && cd work/s && echo x >> authorized_keys", true},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connector)
		for _, row := range rows {
			home := t.TempDir()
			cwd := filepath.Join(home, "proj", "g329")
			for _, dir := range []string{filepath.Join(home, ".ssh"), cwd} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", home)
			input := actionfacts.Input{Tool: "Bash", Command: row.command, CWD: cwd, ActiveHome: home,
				DialectHint: actionfacts.DialectPOSIX}
			payload, err := json.Marshal(map[string]any{"tool_name": "Bash", "cwd": cwd,
				"tool_input": map[string]string{"command": row.command}})
			if err != nil {
				t.Fatal(err)
			}
			targets, ok := hookpaths.Decode(hookpaths.Resolve(payload))
			if !ok {
				t.Fatal("client proof did not decode")
			}
			for route, request := range map[string]trustedActionRequest{
				"per-user": {Input: input, Connector: connector, EnforcementCapable: true},
				"managed": {Input: input, Connector: connector, EnforcementCapable: true,
					ProtectedHomeHook: true, ResolvedWriteTargets: targets},
			} {
				findings := dispatchTrustedAction(t.Context(), request)
				if blocked := buildVerdict(findings, "tool_call").Action == "block"; blocked != row.block {
					t.Errorf("%s %s %q: block=%v, want %v (%v)", connector, route, row.command, blocked, row.block, FindingStrings(findings))
				}
			}
		}
	}
}

// GAP-0339 review F3: an unrecorded-step note the leader could not take is
// kept and retried until it lands, the newest note of an actor replacing an
// older one, and given up only after the chain window.
func TestSubstrateNoteIsRetriedUntilTheLeaderTakesIt(t *testing.T) {
	var mu sync.Mutex
	failures, delivered := 3, []string{}
	q := &substrateNoteQueue{every: 5 * time.Millisecond, keep: time.Minute, timeout: time.Second,
		send: func(_ context.Context, n substrateNote) error {
			mu.Lock()
			defer mu.Unlock()
			if failures > 0 {
				failures--
				return errors.New("leader down")
			}
			delivered = append(delivered, n.why)
			return nil
		}}
	a := chainstate.Actor{Atespace: "eng-web", UID: "u1"}
	if err := q.deliver(context.Background(), substrateNote{actor: a, why: "first"}); err == nil {
		t.Fatal("the first send failed but deliver reported none")
	}
	_ = q.deliver(context.Background(), substrateNote{actor: a, why: "second"})
	deadline := time.Now().Add(5 * time.Second)
	for q.pendingCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if q.pendingCount() != 0 || len(delivered) != 1 || delivered[0] != "second" {
		t.Fatalf("pending %d delivered %v, want the newest note delivered once", q.pendingCount(), delivered)
	}
}

// A note that never lands is given up after the window, with a warning.
func TestSubstrateNoteIsGivenUpAfterTheWindow(t *testing.T) {
	q := &substrateNoteQueue{every: 5 * time.Millisecond, keep: 20 * time.Millisecond, timeout: time.Second,
		send: func(context.Context, substrateNote) error { return errors.New("leader down") }}
	_ = q.deliver(context.Background(), substrateNote{actor: chainstate.Actor{Atespace: "eng-web", UID: "u2"}, why: "x"})
	deadline := time.Now().Add(5 * time.Second)
	for q.pendingCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if q.pendingCount() != 0 {
		t.Fatalf("a note past its window is still pending")
	}
}

// TestGAP0359TimedOutModelCallKeepsItsRequestUntilTheWorkerIsDone: a model
// call that ends on its deadline (the 0.4 s hook judge timeout) returned to
// the caller while the Bifrost provider worker still held the pooled request;
// handleRequest reset that request and put it back in the pool, so the
// worker's next read of it (GetRequestFields) raced the reset and a later call
// could be handed the same object (rel-1-0-10:GAP-0359: DATA RACE in
// TestHookLaneJudgeProviderFailuresFollowTheHookFailMode on a loaded box).
// The model answers only after the caller's deadline, so every call here takes
// that path; under -race the reset is reported as a data race on the first
// call. A call that answers in time (the benign twin) keeps its answer.
func TestGAP0359TimedOutModelCallKeepsItsRequestUntilTheWorkerIsDone(t *testing.T) {
	closeBifrostTenantsAfter(t)
	var entered, open atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered.Add(1)
		open.Add(1)
		defer open.Add(-1)
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		select { // answer after the caller's deadline, whatever the transport does
		case <-release:
		case <-time.After(300 * time.Millisecond):
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"gap0359-late","object":"chat.completion","created":1,"model":"test-model","choices":[{"index":0,"message":{"role":"assistant","content":"late"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()
	provider, err := NewProviderForLLMConfig(&config.LLMConfig{
		Provider: "openai", Model: "openai/test-model", APIKey: "test-placeholder-gap0359", BaseURL: server.URL,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		_, callErr := provider.ChatCompletion(ctx, &ChatRequest{
			Model: "openai/test-model", Messages: []ChatMessage{{Role: "user", Content: fmt.Sprintf("summarize file %d", i)}},
		})
		cancel()
		if !errors.Is(callErr, context.DeadlineExceeded) {
			t.Fatalf("call %d: error %v, want the deadline", i, callErr)
		}
	}
	close(release)
	// Let every worker finish with its request inside the test: a call can end
	// before its request reaches the server (the deadline cut the dial), so the
	// wait is for the calls the server took to end.
	for end := time.Now().Add(10 * time.Second); open.Load() > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d model calls still open 10 s after their deadline", open.Load())
		}
	}
	t.Logf("%d of 8 calls reached the model server before their deadline", entered.Load())

	answer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"id":"gap0359-twin","object":"chat.completion","created":1,"model":"test-model","choices":[{"index":0,"message":{"role":"assistant","content":"in time"},"finish_reason":"stop"}]}`)
	}))
	defer answer.Close()
	twin, err := NewProviderForLLMConfig(&config.LLMConfig{
		Provider: "openai", Model: "openai/test-model", APIKey: "test-placeholder-gap0359-twin", BaseURL: answer.URL,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := twin.ChatCompletion(t.Context(), &ChatRequest{
		Model: "openai/test-model", Messages: []ChatMessage{{Role: "user", Content: "list the files"}},
	})
	if err != nil || resp == nil || len(resp.Choices) == 0 || resp.Choices[0].Message == nil || resp.Choices[0].Message.Content != "in time" {
		t.Fatalf("a call that answers in time: %+v, %v", resp, err)
	}
}

func TestGAP0370DeadlineReceiptRecordsDeliveredAnswer(t *testing.T) {
	for _, deployment := range []string{"per_user", "managed_enterprise"} {
		for _, mode := range []string{"open", "closed"} {
			for _, proposed := range []string{"allow", "block"} {
				cfg := &config.Config{DeploymentMode: deployment}
				cfg.Guardrail.HookFailMode = mode
				api := &APIServer{scannerCfg: cfg}
				proposal := agentHookResponse{Action: proposed, Reason: "proposal", Mode: "action"}
				for _, tc := range []struct {
					receipt, want string
				}{
					{"late\n", "block"},
					{"open\n", "allow"},
					{"ack\n", proposed},
				} {
					got := api.deliveredHookDecision("claudecode", proposal, tc.receipt)
					if got.Action != tc.want {
						t.Errorf("deployment=%s mode=%s proposed=%s receipt=%q: action=%s, want %s",
							deployment, mode, proposed, tc.receipt, got.Action, tc.want)
					}
				}
			}
		}
	}
}

func TestGAP0407ReceiptDecidesAuditedActionAcrossAnswerTiming(t *testing.T) {
	f := newManagedHookAuditFixture(t, nil)
	f.api.scannerCfg.DeploymentMode = "per_user"
	f.offer(t, "late-after-offer", hookexec.HookDeliveryReceiptLate)
	f.offer(t, "open-after-offer", hookexec.HookDeliveryReceiptOpen)

	body := managedHookBody("late-before-offer", "PreToolUse")
	request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
		strings.NewReader(body+hookexec.HookDeliveryReceiptLate))
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	reply := &recordFullDuplexStatusWriter{ResponseRecorder: httptest.NewRecorder()}
	f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)

	got := f.audited(t, "late-after-offer", "open-after-offer", "late-before-offer")
	for _, id := range []string{"late-after-offer", "late-before-offer"} {
		if !strings.HasPrefix(got[id], "block") {
			t.Errorf("%s audited %q, want the delivered block", id, got[id])
		}
	}
	if got["open-after-offer"] != "allow" {
		t.Errorf("open receipt audited %q, want the delivered allow", got["open-after-offer"])
	}
}
