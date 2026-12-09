// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// --- consolidated from gap0641_dotdot_process_relative_test.go ---

func TestGap0641DotDotThroughProcessRelativeLinkIsNotAnOrdinaryNoAnswerPayload(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux proc alias")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	protected := filepath.Join(home, ".defenseclaw", "cache", "entry")
	project := filepath.Join(root, "project")
	hookCWD := filepath.Join(root, "hook", "child")
	agentCWD := filepath.Join(root, "agent", "child")
	for _, dir := range []string{filepath.Dir(protected), project, hookCWD, agentCWD} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(protected, []byte("protected"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hook", "status"), []byte("ordinary"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(root, "agent", "status"), filepath.Join(project, "status")} {
		if err := os.Symlink(protected, path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/proc/thread-self/cwd", filepath.Join(project, "jump")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(project, "jump") + "/../status"
	t.Chdir(hookCWD)
	cmd := exec.Command("cat", target)
	cmd.Dir = agentCWD
	if data, err := cmd.Output(); err != nil || string(data) != "protected" {
		t.Fatalf("agent read=%q err=%v", data, err)
	}
	if ordinaryNoAnswerPayloadInHome(gap0641Payload(agentCWD, "cat "+target), home) {
		t.Error("shell payload was classified ordinary although the agent opens the protected file")
	}
	readPayload := fmt.Sprintf("{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":%q,\"tool_input\":{\"file_path\":%q}}", agentCWD, target)
	if ordinaryNoAnswerPayloadInHome([]byte(readPayload), home) {
		t.Error("Read payload was classified ordinary although the agent opens the protected file")
	}
}

// --- consolidated from gap0641_late_policy_test.go ---

func gap0641Payload(cwd, command string) []byte {
	return []byte(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":%q,"tool_input":{"command":%q}}`, cwd, command))
}

func TestGAP0641LateOutcomeFollowsTierAndNamedTarget(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	sp, ok := specFor("claudecode")
	if !ok {
		t.Fatal("Claude Code spec missing")
	}
	for _, row := range []struct {
		name, command, tier string
		managed, secure     bool
		wantMode            string
		wantBlocked         bool
	}{
		{"ordinary default", "echo ready", "open", false, false, "open", false},
		{"ordinary strict", "echo ready", "closed", false, false, "closed", true},
		{"ordinary managed", "echo ready", "open", true, false, "closed", true},
		{"direct named target", "cat ~/.ssh/authorized_keys", "open", false, false, "closed", true},
		{"known value named target", `f="$HOME/.ssh/authorized_keys"; cat "$f"`, "open", false, false, "closed", true},
		{"Secure Client unchanged", "echo ready", "open", false, true, "open", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			opts := Options{Connector: "claudecode", Event: "PreToolUse", Home: home,
				FailMode: row.tier, ManagedEnterprise: row.managed, SecureClient: row.secure,
				OutageFailModeNow: func() string { return row.tier },
				failurePayload:    gap0641Payload(cwd, row.command)}
			// The look runs once, apart from the pure policy (review 7).
			opts.lateOrdinaryOpen = lateOrdinaryLook(opts)
			mode, _, blocked := lateAnswerOutcome(opts, sp, row.tier)
			if mode != row.wantMode || blocked != row.wantBlocked {
				t.Fatalf("late mode=%q blocked=%v, want mode=%q blocked=%v", mode, blocked, row.wantMode, row.wantBlocked)
			}
		})
	}
}

// An ordinary call follows the open tier only when its payload look (a
// goroutine armed with the deadline) is done by the deadline; a look still
// running leaves the closed answer by design. On a loaded Windows runner a
// 300 ms budget lost that race (hx5 of PR 1493, GAP-2312), so the ordinary
// rows get a budget a loaded runner meets. A named target is closed at any
// budget, so those rows keep the short one.
func TestGAP0641OrdinaryTimeoutWarnsWhileNamedTargetStaysClosed(t *testing.T) {
	const (
		ordinaryBudget = 2 * time.Second
		namedBudget    = 300 * time.Millisecond
	)
	addr := hungGateway(t)
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name, command string
		blocked       bool
	}{
		{"ordinary", "echo ready", false},
		{"ordinary env prefix", "FOO=bar echo ready", false},
		{"ordinary assignment then call", "FOO=bar; echo ready", false},
		{"ordinary colon list prefix", "LIST=a:b echo ready", false},
		{"named env prefix", "FOO=bar cat ~/.ssh/authorized_keys", true},
		{"named assigned value", "KEY=~/.ssh/authorized_keys echo ready", true},
		{"named colon list element", "LIST=a:~/.ssh/authorized_keys echo ready", true},
		{"home assignment", "HOME=/tmp cat .ssh/authorized_keys", true},
		{"named target", "cat ~/.ssh/authorized_keys", true},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.blocked {
				shortAnswerBudget(t, namedBudget)
			} else {
				shortAnswerBudget(t, ordinaryBudget)
			}
			result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
				opts.FailMode = "open"
				opts.OutageFailModeNow = func() string { return "open" }
				opts.Stdin = strings.NewReader(string(gap0641Payload(cwd, row.command)))
			})
			if got := nativeOutageBlocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
			if !row.blocked && !strings.Contains(result.stdout+result.stderr, "did not answer in time") {
				t.Fatalf("ordinary timeout did not warn: stdout=%q stderr=%q", result.stdout, result.stderr)
			}
		})
	}
}

// GAP-0641 review 7: a protected link reached through a process-relative
// /proc or /dev link is not ordinary; the hook cannot read that hop as the
// process that opens it does. An ordinary operand stays ordinary.
func TestGAP0641ProcessRelativeProtectedAliasIsNotOrdinary(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cwd := filepath.Join(root, "project")
	state := filepath.Join(home, ".defenseclaw", "cache")
	for _, dir := range []string{cwd, state} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	protected := filepath.Join(state, "entry")
	if err := os.WriteFile(protected, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, protected, filepath.Join(cwd, "alias"))
	if err := os.WriteFile(filepath.Join(cwd, "notes"), []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	for _, command := range []string{"cat /proc/self/cwd/alias", "cat /proc/thread-self/cwd/alias",
		"cat /proc/self/root" + filepath.Join(cwd, "alias"), "cat /dev/fd/3"} {
		if ordinaryNoAnswerPayloadInHome(gap0641Payload(cwd, command), home) {
			t.Errorf("%q was accepted as an ordinary late call", command)
		}
	}
	if !ordinaryNoAnswerPayloadInHome(gap0641Payload(cwd, "cat notes"), home) {
		t.Error("an ordinary operand is no longer ordinary")
	}
}

// GAP-0641 review 7: the no-answer policy reads the tier and the payload
// only after the deadline is armed. A tier read that stalls past the
// deadline leaves the closed answer, as the stalled install look does; it
// does not hold the watchdog until the read returns and then allow.
func TestGAP0641StalledTierReadGivesTheClosedAnswer(t *testing.T) {
	shortAnswerBudget(t, 300*time.Millisecond)
	addr := hungGateway(t)
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
		opts.FailMode = "open"
		opts.OutageFailModeNow = func() string {
			time.Sleep(1500 * time.Millisecond)
			return "open"
		}
		opts.Stdin = strings.NewReader(string(gap0641Payload(cwd, "echo ready")))
	})
	if !nativeOutageBlocked(result) {
		t.Fatalf("a stalled tier read was answered open: code=%d stdout=%q stderr=%q", result.code, result.stdout, result.stderr)
	}
}

// --- consolidated from gap0641_late_wrapper_test.go ---

func TestGAP0641LateWrapperProtectedAndOrdinaryTwins(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	ssh := filepath.Join(home, ".ssh")
	for _, dir := range []string{cwd, ssh} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(ssh, "authorized_keys")
	if err := os.WriteFile(key, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(key, filepath.Join(cwd, "key-alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "notes"), []byte("notes"), 0600); err != nil {
		t.Fatal(err)
	}
	call := func(command string) []byte {
		qcwd, _ := json.Marshal(cwd)
		qcommand, _ := json.Marshal(command)
		return []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + string(qcwd) + `,"tool_input":{"command":` + string(qcommand) + `}}`)
	}
	for _, row := range []struct {
		name, command string
		ordinary      bool
	}{
		{"env protected control", "env -i bash -c 'cat key-alias'", false},
		{"nice protected", "nice -n 5 bash -c 'cat key-alias'", false},
		{"nice direct protected", "nice -n 5 bash -c 'cat ~/.ssh/authorized_keys'", false},
		{"timeout protected", "timeout 5 bash -c 'cat key-alias'", false},
		{"timeout known home protected", "timeout 5 bash -c 'cat \"$HOME/.ssh/authorized_keys\"'", false},
		{"nohup protected", "nohup bash -c 'cat key-alias'", false},
		{"env nice protected", "env -i nice -n 5 bash -c 'cat key-alias'", false},
		{"env split string protected", `env -S 'bash -c "cat key-alias"'`, false},
		{"nice ordinary", "nice -n 5 bash -c 'cat notes'", true},
		{"command display ordinary", "command -v sh", true},
		{"compound command display ordinary", "command -v sh; echo ready", true},
		{"env split ordinary", "env -S bash -c 'cat notes'", true},
		{"env split string ordinary", `env -S 'bash -c "cat notes"'`, true},
		{"env home ordinary", "env HOME=/tmp bash -c 'cat notes'", true},
		{"env home named", "env HOME=" + ssh + ` bash -c 'cat "$HOME/authorized_keys"'`, false},
		{"exec argv ordinary", "exec -a label bash -c 'cat notes'", true},
		{"exec argv named", "exec -a " + filepath.Join(cwd, "key-alias") + " bash -c 'cat notes'", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			got := ordinaryNoAnswerPayloadInHome(call(row.command), home)
			if got != row.ordinary {
				t.Errorf("ordinary late proof=%v, want %v for %q", got, row.ordinary, row.command)
			}
		})
	}
}

// --- consolidated from gap0641_reverse_dotdot_test.go ---

// reverseDotDotFixture is dotDotLinkFixture with the roles swapped: the
// cleaned spelling project/status is the protected link, and the entry the
// kernel opens from project/jump (other/status) is an ordinary file.
func reverseDotDotFixture(t *testing.T) (home, project string) {
	t.Helper()
	home, project = dotDotLinkFixture(t)
	other := filepath.Join(filepath.Dir(project), "other")
	if err := os.Remove(filepath.Join(project, "status")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(project, "status")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(other, "status")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "status"), []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, project
}

// windowsReadsDotDotLexically is true where a dot-dot step after a link has a
// second reading. Win32 removes the step from the text before it opens the
// name; Git Bash and the hook follow the link first. A name is ordinary only
// when both readings are, so in this fixture (the cleaned spelling is a
// protected link) the name is protected on Windows and ordinary elsewhere.
var windowsReadsDotDotLexically = runtime.GOOS == "windows"

// GAP-0641 / GAP-0679 review 10: an ordinary file reached through a linked
// working directory is an ordinary late call even when the cleaned spelling
// names a protected link, where the link is followed before the step (POSIX).
// On Windows the cleaned spelling is the other reading, so the name is
// protected. The direct protected name stays closed everywhere.
func TestGAP0641LinkedParentOrdinaryFileIsAnOrdinaryPayload(t *testing.T) {
	home, project := reverseDotDotFixture(t)
	cwd := filepath.Join(project, "jump")
	t.Chdir(cwd)
	ordinary := !windowsReadsDotDotLexically
	for _, row := range []struct {
		dir, command string
		ordinary     bool
	}{
		{cwd, "cat ../status", ordinary},
		{cwd, "cat ./../status", ordinary},
		{cwd, "cat " + cwd + "/../status", ordinary},
		{cwd, "grep --file=../status x", ordinary},
		{project, "cat jump/../status", ordinary},
		{project, "cat status", false},
	} {
		if got := ordinaryNoAnswerPayloadInHome(gap0641Payload(row.dir, row.command), home); got != row.ordinary {
			t.Errorf("payload ordinary %q in %s=%v, want %v", row.command, row.dir, got, row.ordinary)
		}
	}
}

// An ordinary file reached through a linked working directory stays open at the
// OSS deadline; the plain protected name stays closed.
func TestGAP0641LinkedParentOrdinaryFileStaysOpenAtTheOSSDeadline(t *testing.T) {
	shortAnswerBudget(t, 300*time.Millisecond)
	addr := hungGateway(t)
	_, project := reverseDotDotFixture(t)
	cwd := filepath.Join(project, "jump")
	t.Chdir(cwd)
	for _, row := range []struct {
		dir, command string
		blocked      bool
	}{
		{cwd, "cat ../status", windowsReadsDotDotLexically},
		{project, "cat status", true},
	} {
		t.Run(row.command, func(t *testing.T) {
			result, _ := runAgainstGateway(t, "claudecode", addr, func(opts *Options) {
				opts.FailMode = "open"
				opts.OutageFailModeNow = func() string { return "open" }
				opts.Stdin = strings.NewReader(string(gap0641Payload(row.dir, row.command)))
			})
			if got := nativeOutageBlocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}

func TestGAP0679LinkedParentOrdinaryFileStaysOpenInTheManagedAdminOpenOutage(t *testing.T) {
	shortAnswerBudget(t, 550*time.Millisecond)
	fastRestartRetries(t)
	_, project := reverseDotDotFixture(t)
	cwd := filepath.Join(project, "jump")
	t.Chdir(cwd)
	for _, row := range []struct {
		dir, command string
		blocked      bool
	}{
		{cwd, "cat ../status", windowsReadsDotDotLexically},
		{project, "cat status", true},
	} {
		t.Run(row.command, func(t *testing.T) {
			rt := &stubRT{onRequest: func(rt *stubRT, req *http.Request) (*http.Response, error) {
				if rt.requests == 1 {
					return nil, fakeStoppedSCM()
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}}
			result := run(t, "codex", rt, func(opts *Options) {
				managedCodex(opts)
				opts.FailMode = "open"
				opts.ExplainUnenrolledAccount = true
				opts.StartedAt = time.Now()
				opts.FailureLogHome = userLogHome(opts.Home)
				opts.Stdin = strings.NewReader(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"exec_command","cwd":%q,"tool_input":{"cmd":%q}}`, row.dir, row.command))
			})
			if got := blocked(result); got != row.blocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.blocked, result.code, result.stdout, result.stderr)
			}
		})
	}
}

// --- consolidated from gap0679_managed_outage_deadline_test.go ---

// A stopped-service proof can arrive before a host holds the hook inside its
// restart window. The answer at the deadline keeps the administrator's
// outage choice; a different transport failure, strict mode, and a live
// gateway retain their respective answers.
func TestGAP0679ProvenManagedOutageRetainsAdminModeAtDeadline(t *testing.T) {
	shortAnswerBudget(t, 550*time.Millisecond)
	fastRestartRetries(t)
	for _, row := range []struct {
		name, mode, command                           string
		strict, stopped, connected, live, wantBlocked bool
	}{
		{"proven stopped, admin open", "open", "echo ready", false, true, false, false, false},
		{"proven stopped, admin closed", "closed", "echo ready", false, true, false, false, true},
		{"proven stopped, strict", "open", "echo ready", true, true, false, false, true},
		{"proven stopped, named target", "open", "cat ~/.ssh/authorized_keys", false, true, false, false, true},
		{"connected retry, admin open", "open", "echo ready", false, true, true, false, true},
		{"unproven transport, admin open", "open", "echo ready", false, false, false, false, true},
		{"live gateway, admin open", "open", "echo ready", false, false, false, true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			rt := &stubRT{onRequest: func(rt *stubRT, req *http.Request) (*http.Response, error) {
				if row.live {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"action":"allow"}`)), Header: make(http.Header)}, nil
				}
				if rt.requests == 1 {
					if row.stopped {
						return nil, fakeStoppedSCM()
					}
					return nil, io.EOF
				}
				if row.connected {
					if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.GotConn != nil {
						trace.GotConn(httptrace.GotConnInfo{})
					}
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}}
			result := run(t, "codex", rt, func(opts *Options) {
				managedCodex(opts)
				opts.FailMode = row.mode
				opts.StrictAvailability = row.strict
				opts.ExplainUnenrolledAccount = true
				opts.StartedAt = time.Now()
				opts.FailureLogHome = userLogHome(opts.Home)
				cwd := filepath.Join(opts.Home, "project")
				if err := os.MkdirAll(cwd, 0o700); err != nil {
					t.Fatal(err)
				}
				opts.Stdin = strings.NewReader(fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":"exec_command","cwd":%q,"tool_input":{"cmd":%q}}`, cwd, row.command))
			})
			if got := blocked(result); got != row.wantBlocked {
				t.Fatalf("blocked=%v, want %v: code=%d stdout=%q stderr=%q", got, row.wantBlocked, result.code, result.stdout, result.stderr)
			}
			if row.stopped && !row.wantBlocked &&
				(!strings.Contains(result.stdout+result.stderr, managedGatewayNotRunningReason) ||
					!strings.Contains(result.stdout+result.stderr, "WARNING hook fail-open")) {
				t.Fatalf("missing stopped-service warning: stdout=%q stderr=%q", result.stdout, result.stderr)
			}
			if row.live && strings.Contains(result.stdout+result.stderr, managedGatewayNoAnswerReason) {
				t.Fatalf("live gateway got no-answer text: stdout=%q stderr=%q", result.stdout, result.stderr)
			}
		})
	}
}

// --- consolidated from gap0742_watchdog_over_budget_test.go ---

// GAP-0742 N2: a managed call whose resends meet a full gateway first and
// then its account's own limit, and that the watchdog answers between them,
// names the per-account refusal, as Run does; the reverse names the full
// gateway again. The answer stays closed.
func TestWatchdogAnswerFollowsTheLastBusyRefusal(t *testing.T) {
	sp, _ := specFor("claudecode")
	for _, tc := range []struct {
		name          string
		first, second bool
		want, notWant string
	}{
		{"full gateway, then the account limit", false, true, managedCallerOverLimitRefusal, managedGatewayNoAnswerReason},
		{"the account limit, then a full gateway", true, false, managedGatewayNoAnswerReason, managedCallerOverLimitRefusal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			opts := Options{Stdout: &stdout, Stderr: &stderr, Exit: func(int) {}}
			managedCodex(&opts)
			w := prepareAnswerWatchdog(&opts, sp, "closed", time.Time{})
			opts.callerOverBudget = tc.first
			markManagedAnsweredError(&opts, sp, http.StatusTooManyRequests)
			opts.callerOverBudget = tc.second
			markManagedAnsweredError(&opts, sp, http.StatusTooManyRequests)
			w.mu.Lock()
			out, shown, code := string(w.fallback.out), string(w.fallback.out)+string(w.fallback.err), w.fallback.code
			w.mu.Unlock()
			if !strings.Contains(shown, tc.want) || strings.Contains(shown, tc.notWant) {
				t.Fatalf("watchdog answer %q, want %s, not %s", shown, tc.want, tc.notWant)
			}
			if !blocked(runResult{code: code, stdout: out}) || !w.closedKnown {
				t.Fatalf("watchdog answer code %d (closed %v), want the closed block", code, w.closedKnown)
			}
		})
	}
}

// --- consolidated from gap1123_late_ordinary_warning_once_test.go ---

// rel-1-0-10 GAP-1123: in a turn on a frozen gateway Claude Code showed the
// outage warning twice, at UserPromptSubmit and again at PreToolUse:Bash.
// The tool call's ordinary allow is the watchdog's answer at the deadline,
// rendered ahead of time without the once-per-session marker (GAP-1352), so
// it always carried the warning. It now takes the marker when it is given:
// one warning per session, whichever event shows it first. The decision is
// unchanged: an ordinary call in the open tier runs, a call that may reach a
// protected file and every call of the closed tier stay blocked.
//
// rel-1-0-10 GAP-1187: an install that holds the lock at the deadline closes
// that ordinary answer too, also for a call whose gateway took it and owes
// its decision (the install check needed !closedKnown, which such a call has
// set, while the ordinary answer still replaced the closed one).
func TestGAP1123LateOrdinaryAllowWarnsOncePerSession(t *testing.T) {
	const warning = "DefenseClaw is not checking this session"
	sp, _ := specFor("claudecode")
	home := t.TempDir()
	project := t.TempDir()
	call := func(t *testing.T, home, session, command, tier string, pending, install bool) (int, string) {
		t.Helper()
		stdout, stderr := newClaimedStopWriter(), newClaimedStopWriter()
		exited := make(chan int, 1)
		opts := perUserRestartOptions(home, tier, false, stdout, stderr, func(code int) { exited <- code })
		opts.lateOrdinary = func() bool { return true }
		payload, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": session, "cwd": project,
			"tool_name": "Bash", "tool_input": map[string]any{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		opts.failurePayload = payload
		ordinary := bothLateScansOrdinary(opts)
		w := prepareAnswerWatchdog(&opts, sp, "open", time.Time{})
		if pending {
			// The gateway took the call and owes its decision.
			w.noDecisionPending()
		}
		w.mu.Lock()
		w.lookGen++
		gen := w.lookGen
		w.mu.Unlock()
		w.startOrdinaryLook(gen, opts, sp, "open")
		if ordinary && tier == "open" {
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				w.mu.Lock()
				ready := w.ordinary != nil
				w.mu.Unlock()
				if ready {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the ordinary answer was never prepared")
				}
			}
		}
		if install {
			// This account's installer took the lock during the call.
			mkdirInstallLock(t, home)
		}
		return fireAnswerDeadline(t, w, exited, stdout, stderr)
	}

	for _, pending := range []bool{true, false} {
		name := map[bool]string{true: "pending decision/", false: "no decision pending/"}[pending]
		t.Run(name+"prompt warned first", func(t *testing.T) {
			// The prompt hook of the turn showed the warning and took the marker.
			session := "gap1123-a-" + name
			prompt := perUserRestartOptions(home, "open", false, newClaimedStopWriter(), newClaimedStopWriter(), func(int) {})
			prompt.failurePayload = []byte(`{"session_id":"` + session + `"}`)
			if !firstOutageWarning(prompt) {
				t.Fatal("the prompt could not take the warning marker")
			}
			code, shown := call(t, home, session, "git status", "open", pending, false)
			if nativeOutageBlocked(runResult{code: code, stdout: shown}) {
				t.Fatalf("an ordinary call was blocked in the open tier: code=%d %q", code, shown)
			}
			if strings.Contains(shown, warning) {
				t.Fatalf("the tool call warned again in a session that already saw the warning: %q", shown)
			}
		})
		t.Run(name+"tool call warns once", func(t *testing.T) {
			warnings := 0
			for i := 0; i < 2; i++ {
				code, shown := call(t, home, "gap1123-b-"+name, "git status", "open", pending, false)
				if nativeOutageBlocked(runResult{code: code, stdout: shown}) {
					t.Fatalf("call %d: an ordinary call was blocked in the open tier: code=%d %q", i, code, shown)
				}
				warnings += strings.Count(shown, warning)
			}
			if warnings != 1 {
				t.Fatalf("%d warnings over two calls of one session, want 1", warnings)
			}
		})
		rows := []struct {
			name, command, tier string
			install             bool
		}{
			// The keys file of the home the scans read (the account's): the
			// shared reader names it on every system (rel-1-0-10:GAP-1545).
			{"home keys file, open tier", "cat ~/.ssh/authorized_keys", "open", false},
			{"ordinary call, closed tier", "git status", "closed", false},
			// rel-1-0-10 GAP-1187: an install that took the lock during the
			// call closes the ordinary answer, also of a call whose gateway
			// owes its decision.
			{"ordinary call, install window", "git status", "open", true},
		}
		if runtime.GOOS != "windows" {
			// A keys path below the call's folder, which is not the home: on
			// Linux and macOS the link-hop scan reads it as a place a link
			// may turn into the account's keys file. Windows runs the shared
			// reader only (bothLateScansOrdinary), which resolves the path
			// from the folder the call is in, outside the home .ssh
			// (rel-1-0-10:GAP-1545).
			rows = append(rows, struct {
				name, command, tier string
				install             bool
			}{"keys file below the call's folder, open tier", "cat .ssh/authorized_keys", "open", false})
		}
		for _, tc := range rows {
			t.Run(name+tc.name+" stays blocked", func(t *testing.T) {
				callHome := home
				if tc.install {
					callHome = t.TempDir()
				}
				code, shown := call(t, callHome, "gap1123-c-"+name, tc.command, tc.tier, pending, tc.install)
				if !nativeOutageBlocked(runResult{code: code, stdout: shown}) {
					t.Fatalf("not blocked: code=%d %q", code, shown)
				}
			})
		}
	}
}

// --- consolidated from gap1168_codex_prompt_warning_test.go ---

// rel-1-0-10 GAP-1168: a Codex session that was running when the gateway
// stopped, whose next turn is a prompt with no tool call, showed no
// DefenseClaw warning: the prompt hook printed no systemMessage (Codex shows
// one for UserPromptSubmit), and the turn then failed on the stopped route
// with only Codex's "Reconnecting". The prompt now carries the warning; the
// once-per-session marker keeps a session at one. The closed tier still
// blocks the prompt and prints no allow notice.
func TestGAP1168RunningCodexPromptShowsTheOutageWarning(t *testing.T) {
	const warning = "DefenseClaw is not checking this session"
	sp, ok := specFor("codex")
	if !ok {
		t.Fatal("codex spec missing")
	}
	run := func(home, session, event, tier string) (int, string) {
		var stdout, stderr bytes.Buffer
		opts := withPerUserOutage(Options{
			Connector: "codex", Event: event, Home: home,
			HookDir: filepath.Join(home, "hooks"), Stdout: &stdout, Stderr: &stderr,
			Now:               time.Now,
			OutageFailModeNow: func() string { return tier },
			failurePayload:    []byte(`{"session_id":"` + session + `"}`),
		})
		code := failUnreachable(opts, sp, "closed", "gateway unreachable")
		return code, stdout.String()
	}
	for _, tc := range []struct {
		name   string
		events []string
	}{
		{"prompt only", []string{"UserPromptSubmit"}},
		{"prompt, tool call, prompt", []string{"UserPromptSubmit", "PreToolUse", "UserPromptSubmit"}},
		{"new session", []string{"SessionStart", "UserPromptSubmit", "PreToolUse"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			warnings := 0
			for i, event := range tc.events {
				code, out := run(home, "gap1168", event, "open")
				if code != 0 {
					t.Fatalf("call %d (%s) exit %d", i, event, code)
				}
				if i == 0 && !strings.Contains(out, `"systemMessage"`) {
					t.Fatalf("the first event (%s) of the outage shows no warning: %q", event, out)
				}
				warnings += strings.Count(out, warning)
			}
			if warnings != 1 {
				t.Fatalf("%d warnings over %v, want 1", warnings, tc.events)
			}
		})
	}
	t.Run("closed tier blocks the prompt", func(t *testing.T) {
		code, out := run(t.TempDir(), "gap1168-closed", "UserPromptSubmit", "closed")
		if code == 0 && !strings.Contains(out, `"decision":"block"`) {
			t.Fatalf("the closed tier let the prompt through: code=%d %q", code, out)
		}
		if strings.Contains(out, warning) {
			t.Fatalf("a blocked prompt carries the allow notice: %q", out)
		}
	})
}
