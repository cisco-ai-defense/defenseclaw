// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
)

// The child is a fresh hook process. It reads the same facts as a standalone
// managed hook, then posts them to the gateway decision running in the parent.
func TestSkillHookRouteTimingChild(t *testing.T) {
	if os.Getenv("FX12_ROUTE_CHILD") != "1" {
		return
	}
	// Gateway TestMain isolates the process home before this child test runs.
	// Restore the fixture's managed-hook home for this subprocess.
	if err := os.Setenv("HOME", os.Getenv("FX12_ROUTE_HOME")); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("USERPROFILE", os.Getenv("FX12_ROUTE_HOME")); err != nil {
		t.Fatal(err)
	}
	dataDir := os.Getenv("FX12_ROUTE_DATA")
	if err := os.MkdirAll(filepath.Join(dataDir, "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "hooks", ".token"), []byte("DEFENSECLAW_GATEWAY_TOKEN=\"fixture\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("DEFENSECLAW_HOME", dataDir); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(os.Getenv("FX12_ROUTE_PAYLOAD"))
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var output bytes.Buffer
	code := hookexec.Run(context.Background(), hookexec.Options{
		Connector: "claudecode", Event: "PreToolUse", APIAddr: strings.TrimPrefix(os.Getenv("FX12_ROUTE_URL"), "http://"),
		ManagedEnterprise: true, ExplainUnenrolledAccount: true,
		Home: dataDir, HookDir: filepath.Join(dataDir, "hooks"),
		Token: "fixture", FailMode: "closed", Stdin: input, Stdout: &output, Stderr: io.Discard,
		HTTPClient: &http.Client{Timeout: 8 * time.Second},
		AssetFacts: hookcli.AssetFactsForManagedHook,
	})
	if code != 0 || !strings.Contains(output.String(), `"permissionDecision":"deny"`) {
		t.Fatalf("held-skill hook exit %d, deny=%t", code, strings.Contains(output.String(), `"permissionDecision":"deny"`))
	}
}

// Times a child process, the hook's filesystem walk and its HTTP gateway
// decision together on a 6,000-link tree with a held skill. The two rows
// capture the idle and CPU-loaded answer time on a native Windows host.
func TestSkillHookRouteTimingSixThousandLinks(t *testing.T) {
	if testing.Short() {
		t.Skip("native route timing")
	}
	g := newGAP1055Tree(t)
	g.inStrictTier(t)
	bench := filepath.Join(g.proj, "bench")
	for i := 0; i < 1000; i++ {
		dir := filepath.Join(bench, fmt.Sprintf("d%04d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 6; j++ {
			if err := os.Symlink(g.docs, filepath.Join(dir, fmt.Sprintf("l%d", j))); err != nil {
				t.Skipf("link unavailable: %v", err)
			}
		}
	}
	payload, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": g.proj,
		"tool_input": map[string]any{"command": "grep -R hello ."},
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "call.json")
	if err := os.WriteFile(file, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	oldGate := assetfacts.ShareGate
	t.Cleanup(func() { assetfacts.ShareGate = oldGate })
	var gatewayLinkReads atomic.Int64
	assetfacts.ShareGate = func(path string) bool {
		if strings.HasPrefix(path, bench+string(filepath.Separator)) {
			gatewayLinkReads.Add(1)
		}
		return true
	}
	answers := make(chan bool, 2)
	var requests, badFacts, badCalls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		facts, ok := assetfacts.Decode(r.Header.Get(assetfacts.Header))
		if !ok {
			badFacts.Add(1)
			http.Error(w, "missing hook facts", http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			badCalls.Add(1)
			http.Error(w, "bad call", http.StatusBadRequest)
			return
		}
		var call claudeCodeHookRequest
		if err := json.Unmarshal(raw, &call); err != nil {
			badCalls.Add(1)
			http.Error(w, "bad call", http.StatusBadRequest)
			return
		}
		ctx := context.WithValue(g.ctx, claimedAssetFactsContextKey{}, facts)
		t.Logf("FX12_ROUTE_CLAIM marker=%t home_match=%t digest_present=%t digest_match=%t unmodeled=%d walk_unfinished=%t", facts.SkillWalksHome != "", sameCleanPath(facts.SkillWalksHome, hookActiveHome(ctx)), facts.SkillWalksDigest != "", facts.SkillWalksDigest == assetfacts.SkillWalkCallDigest(call.ToolName, call.ToolInput, hookActiveHome(ctx), call.CWD), len(facts.SkillLinksUnmodeled), facts.SkillWalkUnfinished)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		reply := httptest.NewRecorder()
		g.api.handleAgentHook("claudecode").ServeHTTP(reply, r.WithContext(g.ctx))
		t.Logf("FX12_ROUTE_REPLY status=%d blocked=%t", reply.Code, strings.Contains(reply.Body.String(), `"permissionDecision":"deny"`))
		answers <- reply.Code == http.StatusOK && strings.Contains(reply.Body.String(), `"permissionDecision":"deny"`)
		for name, values := range reply.Header() {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.WriteHeader(reply.Code)
		_, _ = w.Write(reply.Body.Bytes())
	}))
	defer server.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, loaded := range []bool{false, true} {
		name := "idle"
		if loaded {
			name = "cpu-load"
		}
		t.Run(name, func(t *testing.T) {
			stop := make(chan struct{})
			var busy sync.WaitGroup
			if loaded {
				for i := 0; i < runtime.NumCPU(); i++ {
					busy.Add(1)
					go func() {
						defer busy.Done()
						for {
							select {
							case <-stop:
								return
							default:
								runtime.Gosched()
							}
						}
					}()
				}
			}
			defer func() { close(stop); busy.Wait() }()
			cmd := exec.Command(executable, "-test.run=^TestSkillHookRouteTimingChild$", "-test.v")
			cmd.Env = append(os.Environ(), "FX12_ROUTE_CHILD=1", "FX12_ROUTE_PAYLOAD="+file,
				"FX12_ROUTE_URL="+server.URL, "FX12_ROUTE_HOME="+g.home,
				"FX12_ROUTE_DATA="+filepath.Join(t.TempDir(), "hook-data"))
			started := time.Now()
			output, err := cmd.CombinedOutput()
			elapsed := time.Since(started)
			if err != nil {
				t.Fatalf("hook process: %v: %s", err, output)
			}
			select {
			case blocked := <-answers:
				if !blocked {
					t.Error("held skill was not denied by the gateway hook handler")
				}
			default:
				t.Fatalf("gateway did not answer the hook: requests=%d bad_facts=%d bad_calls=%d", requests.Load(), badFacts.Load(), badCalls.Load())
			}
			if reads := gatewayLinkReads.Load(); reads != 0 {
				t.Errorf("gateway repeated %d reads of the hook's link tree", reads)
			}
			t.Logf("FX12_ROUTE links=6000 load=%t elapsed_ms=%d action=block gateway_link_reads=%d", loaded, elapsed.Milliseconds(), gatewayLinkReads.Load())
			if elapsed >= 3500*time.Millisecond {
				t.Errorf("whole hook route took %s, above the 3.5 second decision budget", elapsed)
			}
			if !loaded && !hookAnswerRaceBuild && elapsed >= 1750*time.Millisecond {
				t.Errorf("idle hook route took %s, above half the decision budget", elapsed)
			}
		})
	}
}
