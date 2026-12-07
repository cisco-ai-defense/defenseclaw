// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	observabilityredaction "github.com/defenseclaw/defenseclaw/internal/observability/redaction"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// TestInstalledClaudeBurstAnswersAndRecovers exercises the rendered entry
// point and its native POST helper, including process startup and admission.
// It uses the four calls per each of 32 sessions made by dcperf's burst32.
// Run the test binary with taskset on two CPUs and GOMAXPROCS=2.
//
// Every call is counted on its own: a call is unanswered when its hook printed
// the outage notice or wrote a hook-failures.jsonl line for its tool call id.
// The notice alone undercounts: the hook shows it once per session
// (defenseclaw_first_outage_warning), so a run whose every call missed the
// window printed exactly one per session, 32.
//
// The answer window is the installed hook's fixed wall-clock cap, met by the
// gateway as it ships. Two runs cannot judge it, and say so instead: a race
// build, whose gateway handler runs several times slower than the shipped one
// (as in TestHookAnswersStayInsideTheBudgetUnderCPULoad), and a host that
// already keeps a spinning thread of the process off its two CPUs for
// testenv.StarvedShare of every reading before or after the burst, so the CPUs
// are not the two the burst is shaped for. Both still fail a deny, a hook
// that exits with an error and a failure line that is not an outage of one of
// the test's calls. The three warm-up and four recovery calls are counted as
// the burst's are.
func TestInstalledClaudeBurstAnswersAndRecovers(t *testing.T) {
	if runtime.GOMAXPROCS(0) != 2 {
		t.Skip("run with GOMAXPROCS=2")
	}
	installCorrelationHMACForTest(t)
	installDefaultProfileConnector(t, "claudecode")
	fixture := newSidecarRuntimeFixture(t, true)
	logger := audit.NewLogger(fixture.store)
	fingerprints, err := observabilityredaction.NewEngine(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	logger.SetRuntimeV8Emitter(&sidecarOwnedObservabilityV8Runtime{runtime: fixture.runtime, redactionEngine: fingerprints})
	cfg := &config.Config{}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.Connector = "claudecode"
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, fixture.store, logger, cfg)
	bindHookLifecycleV8(t, api, fixture.runtime)
	var handled atomic.Int64
	hook := api.handleAgentHook("claudecode")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, release := api.admitHookCaller(w, r, "installed-burst-user", r.URL.Path)
		if release == nil {
			return
		}
		defer release()
		// Model the short store wait observed on the two-processor host.
		// Holding a run slot across it serializes 32 otherwise independent
		// calls beyond the installed hook's fixed four-second cap.
		time.Sleep(75 * time.Millisecond)
		hook.ServeHTTP(w, r)
		handled.Add(1)
	}))
	defer server.Close()

	home := t.TempDir()
	data := filepath.Join(home, ".defenseclaw")
	hookDir := filepath.Join(data, "hooks")
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := connector.WriteHookScriptsForConnectorObjectWithOpts(hookDir, connector.SetupOpts{
		DataDir: data, APIAddr: strings.TrimPrefix(server.URL, "http://"), APIToken: "scoped-test-token", HookFailMode: "open",
	}, connector.NewClaudeCodeConnector()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "config.yaml"), []byte("config_version: 9\nobservability: {}\nguardrail:\n  mode: action\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "gateway.pid"), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, binary := range []struct{ name, pkg string }{
		{"defenseclaw-hook-post", "./cmd/defenseclaw-hook-post"},
		{"defenseclaw-gateway", "./cmd/defenseclaw"},
	} {
		build := exec.Command("go", "build", "-o", filepath.Join(binDir, binary.name), binary.pkg)
		build.Dir = filepath.Join("..", "..")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v: %s", binary.name, err, output)
		}
	}
	if err := os.WriteFile(filepath.Join(hookDir, ".gateway-helper"), []byte(filepath.Join(binDir, "defenseclaw-gateway")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(session string, index int) (time.Duration, string, error) {
		body, err := json.Marshal(map[string]any{
			"session_id": session, "hook_event_name": "PreToolUse", "cwd": work,
			"permission_mode": "default", "tool_name": "Read", "tool_use_id": fmt.Sprintf("toolu_%s_%d", session, index),
			"tool_input": map[string]any{"file_path": filepath.Join(work, "hello.txt")},
		})
		if err != nil {
			return 0, "", err
		}
		cmd := exec.Command("bash", filepath.Join(hookDir, "claude-code-hook.sh"))
		cmd.Dir = work
		cmd.Stdin = bytes.NewReader(body)
		cmd.Env = []string{"HOME=" + home, "DEFENSECLAW_HOME=" + data, "DEFENSECLAW_GATEWAY_AUTOSTART=0", "PATH=/usr/local/bin:/usr/bin:/bin", "GOMAXPROCS=2"}
		began := time.Now()
		out, err := cmd.CombinedOutput()
		return time.Since(began), string(out), err
	}
	for i := range 3 {
		if _, out, err := call("warm", i); err != nil || strings.Contains(out, "deny") {
			t.Fatalf("warm hook %d: %v %q", i, err, out)
		}
	}
	type result struct {
		took time.Duration
		out  string
		err  error
	}
	results := make([]result, 128)
	deniedBefore := burstCPUsDenied()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for lane := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for n := range 4 {
				index := lane*4 + n
				results[index].took, results[index].out, results[index].err = call(fmt.Sprintf("burst-%d", lane), n)
			}
		}()
	}
	close(start)
	wg.Wait()
	deniedAfter := burstCPUsDenied()
	burstToolID := func(index int) string { return fmt.Sprintf("toolu_burst-%d_%d", index/4, index%4) }
	unanswered := map[string]bool{}
	var verdicts, examples []string
	worst := time.Duration(0)
	for index, got := range results {
		worst = max(worst, got.took)
		switch {
		case got.err != nil || strings.Contains(got.out, `"permissionDecision":"deny"`):
			verdicts = append(verdicts, fmt.Sprintf("%s %s err=%v out=%q", burstToolID(index), got.took, got.err, got.out))
		case strings.Contains(got.out, "not checking this session"):
			unanswered[burstToolID(index)] = true
			if len(examples) < 4 {
				examples = append(examples, fmt.Sprintf("%s %s out=%q", burstToolID(index), got.took, got.out))
			}
		}
	}
	for i := range 4 {
		id := fmt.Sprintf("toolu_recovery_%d", i)
		switch _, out, err := call("recovery", i); {
		case err != nil || strings.Contains(out, "deny"):
			verdicts = append(verdicts, fmt.Sprintf("%s err=%v out=%q", id, err, out))
		case strings.Contains(out, "not checking this session"):
			unanswered[id] = true
		}
	}
	const calls = 3 + 128 + 4
	failures, _ := os.ReadFile(filepath.Join(data, "logs", "hook-failures.jsonl"))
	lines := 0
	for _, line := range bytes.Split(bytes.TrimSpace(failures), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		lines++
		var record struct {
			Category string `json:"category"`
			ToolID   string `json:"tool_id"`
		}
		if err := json.Unmarshal(line, &record); err != nil || record.Category != "transport" || !strings.HasPrefix(record.ToolID, "toolu_") {
			verdicts = append(verdicts, fmt.Sprintf("failure line %q", line))
			continue
		}
		unanswered[record.ToolID] = true
	}
	t.Logf("burst 128/32: unanswered=%d of %d failure_lines=%d worst=%s handled=%d cpu_denied before=%.0f%% after=%.0f%% examples=%v",
		len(unanswered), calls, lines, worst, handled.Load(), deniedBefore*100, deniedAfter*100, examples)
	if len(verdicts) > 0 {
		t.Errorf("installed hooks must not deny, fail or log a failure other than an outage: %d calls: %v", len(verdicts), verdicts)
	}
	if len(unanswered) == 0 {
		return
	}
	switch {
	case hookAnswerRaceBuild:
		t.Logf("answer window not judged under the race detector: %d of %d calls unanswered", len(unanswered), calls)
	case max(deniedBefore, deniedAfter) >= testenv.StarvedShare:
		t.Skipf("host kept a spinning thread off the two CPUs for at least %.0f%% of every reading (before %.0f%%, after %.0f%%): %d of %d calls unanswered. The answer window was not judged",
			max(deniedBefore, deniedAfter)*100, deniedBefore*100, deniedAfter*100, len(unanswered), calls)
	default:
		t.Errorf("healthy installed hooks must receive gateway answers: %d of %d calls unanswered on two free CPUs (worst burst call %s)", len(unanswered), calls, worst)
	}
}

// burstCPUsDenied spins one thread per processor of the burst (two) for five
// readings of 30 ms each and returns, for the thread the host kept off the CPU
// the most, the smallest share of a reading it was kept off (testenv.Measure).
// The smallest reading of each thread, not the sum: the kernel can put both
// spinners on one CPU for a moment before it spreads them, and that moment
// says nothing of the host. A host whose other work takes the two CPUs keeps
// every reading high.
func burstCPUsDenied() float64 {
	var mu sync.Mutex
	var wg sync.WaitGroup
	worst := 0.0
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			least := 1.0
			for range 5 {
				started := time.Now()
				reading := testenv.Measure(func() {
					for time.Since(started) < 30*time.Millisecond {
					}
				})
				least = min(least, float64(reading.Denied())/float64(time.Since(started)))
			}
			mu.Lock()
			worst = max(worst, least)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return worst
}
