// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/openshell"
	"github.com/defenseclaw/defenseclaw/internal/openshell/harness"
	"github.com/defenseclaw/defenseclaw/internal/openshell/packs"
	"github.com/defenseclaw/defenseclaw/internal/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/openshell/workspace"
)

// unaccepted stops the test if the changes of name's session were accepted
// as the next session's base.
func unaccepted(t *testing.T, ta *testApp, name string) {
	t.Helper()
	if ta.calls("POST", name+"/accept") != 0 {
		t.Fatal("changes nobody may accept yet were accepted as the next session's base")
	}
}

// deleted checks the one delete of the run's sandbox: whether it kept the
// undo snapshot.
func deleted(keepSnapshot bool) func(*testing.T, *testApp) {
	return func(t *testing.T, ta *testApp) {
		t.Helper()
		if del := ta.bodies("DELETE", sbName); len(del) != 1 || strings.Contains(del[0], `"keep_snapshot":true`) != keepSnapshot {
			t.Fatalf("delete calls = %q, want the snapshot kept: %t", del, keepSnapshot)
		}
	}
}

// The end of a session: the sandbox it started stops before the review; an
// unreviewed or unaccepted (no terminal, no --yes) change keeps the undo
// snapshot through --rm; a secret the agent wrote in a copy is brought back
// only on a yes; a headless answer cannot drive the terminal.
func TestSessionEnd(t *testing.T) {
	failedReview := func(ta *testApp) {
		ta.daemon.errors["POST "+sbPath+"/review"] = sandboxapi.Errorf(sandboxapi.CodeInternal, "the snapshot is unreadable")
	}
	headless := func(ta *testApp) { ta.IO.TTY = false }
	secret := func(ta *testApp) {
		ta.copy.pull = &workspace.PullResult{Name: "fix-tests", Kind: workspace.CopyGit,
			Changes: []workspace.TreeChange{{Path: "config/keys.txt", Status: "A", Added: 1}},
			Review: workspace.ReviewReport{FilesChanged: 1, Insertions: 1, Findings: []workspace.ScanFinding{
				{Path: "config/keys.txt", Scanner: "clawshield-secrets", RuleID: "CS-SEC-MARKER", Severity: "CRITICAL", Title: "marker secret"}}}}
	}
	applied := func(accepted bool) func(*testing.T, *testApp) {
		return func(t *testing.T, ta *testApp) {
			if a := ta.copy.apply; (len(a) == 1 && a[0].AcceptSensitive) != accepted || (!accepted && len(a) != 0) {
				t.Fatalf("apply = %+v, want the secret brought back: %t", a, accepted)
			}
		}
	}
	const answer = "done \x1b]0;DCMARK\x07 \x1b[32mok\x1b[0m\n"
	answers := func(tty bool) func(*testApp) {
		return func(ta *testApp) {
			ta.IO.TTY, ta.IO.OutTTY = false, tty
			ta.stream.answer = func(argv []string) (int, string) {
				if runsHarness(argv) {
					return 0, answer
				}
				return 0, ""
			}
		}
	}
	stopped := func(t *testing.T, ta *testApp) { ta.wantCalls(t, 1, "POST", sbName+"/stop") }
	copyRun := RunOptions{Harness: "claude", Copy: true, Name: "fix-tests"}
	// GAP-2094: a secret file the session left in the project stops the
	// next start, so the summary says so before the question and the
	// resume step names what to move first.
	unmasked := func(ta *testApp) { ta.daemon.review.UnmaskedSecrets = []string{"blk2.txt"} }
	warnedFirst := func(t *testing.T, ta *testApp) {
		out := ta.output()
		if w, q := strings.Index(out, "blk2.txt looks like a secret"), strings.Index(out, "Keep changes?"); w < 0 || q < 0 || w > q {
			t.Fatalf("warning at %d, question at %d; want the warning first:\n%s", w, q, out)
		}
	}
	runCases(t, []runCase{
		{name: "a secret file kept in the project", input: "y\n", setup: unmasked, opts: RunOptions{Harness: "claude"}, check: warnedFirst,
			want: []string{"keeping it in the project means " + sbName + " cannot be resumed",
				"Sandbox kept (stopped) → to resume, first move blk2.txt out of the project, then: defenseclaw sandbox connect " + sbName},
			not: []string{"→ resume: "}},
		{name: "a secret file undone", input: "u\n", setup: unmasked, opts: RunOptions{Harness: "claude"},
			want: []string{"Sandbox kept (stopped) → resume: defenseclaw sandbox connect " + sbName}, not: []string{"to resume, first move"}},
		{name: "the sandbox stops before the review", input: "y\n", opts: RunOptions{Harness: "claude"}, want: []string{"Sandbox kept (stopped)"},
			check: func(t *testing.T, ta *testApp) {
				paths := ta.daemon.paths()
				if stop, review := slices.Index(paths, "POST "+sbPath+"/stop"), slices.Index(paths, "POST "+sbPath+"/review"); stop < 0 || stop > review {
					t.Fatalf("stop at %d, review at %d; want the stop first:\n%s", stop, review, strings.Join(paths, "\n"))
				}
				stopped(t, ta)
			}},
		{name: "a failed review, kept", input: "\n", setup: failedReview, opts: RunOptions{Harness: "claude", Rm: true},
			want: []string{"could not review the session's changes", "Keep changes?", "its undo point is kept because the changes were not reviewed",
				"undo: defenseclaw sandbox undo " + sbName},
			check: func(t *testing.T, ta *testApp) {
				deleted(true)(t, ta)
				unaccepted(t, ta, sbName)
			}},
		{name: "a failed review, undone", input: "u\n", setup: failedReview, opts: RunOptions{Harness: "claude", Rm: true},
			check: func(t *testing.T, ta *testApp) {
				ta.wantCalls(t, 1, "POST", sbName+"/undo")
				deleted(false)(t, ta)
			}},
		{name: "headless --rm", setup: headless, opts: RunOptions{Harness: "claude", Prompt: "fix it", Rm: true}, check: deleted(true),
			want: []string{"its undo point is kept because nobody accepted the changes", "undo: defenseclaw sandbox undo " + sbName,
				"drop it: defenseclaw sandbox delete " + sbName}},
		{name: "headless --rm --yes", setup: headless, opts: RunOptions{Harness: "claude", Prompt: "fix it", Rm: true, Yes: true}, check: deleted(false)},
		// GAP-0135: the no ended with "Sandbox kept" alone, and an answer
		// other than y or n was asked again without a word.
		{name: "a secret from a copy, declined", input: "a\nmaybe\n\n", setup: secret, opts: copyRun, check: applied(false),
			want: []string{"the sandbox wrote what looks like a secret: config/keys.txt", "Some changes hold what looks like a secret. Bring them back anyway?",
				"answer y or n", "not brought back; the changes stay in fix-tests: review them with `defenseclaw sandbox review fix-tests`, " +
					"then pull with --accept-sensitive, or --branch or --patch-out FILE"}},
		{name: "a secret from a copy, accepted", input: "a\ny\n", setup: secret, opts: copyRun, check: applied(true)},
		{name: "a headless answer on a terminal", setup: answers(true), opts: RunOptions{Harness: "claude", Prompt: "fix it"}, check: stopped,
			want: []string{"done �]0;DCMARK� \x1b[32mok\x1b[0m\n"}, not: []string{"\x1b]"}},
		{name: "a headless answer piped", setup: answers(false), opts: RunOptions{Harness: "claude", Prompt: "fix it"}, check: stopped,
			want: []string{answer}},
		{name: "the harness's print flag runs headless", setup: answers(false), opts: RunOptions{Harness: "claude", Args: []string{"-p", "hello"}},
			check: stopped, want: []string{answer}},
	})
}

type attachAtCopyQuestion struct {
	read    io.Reader
	attach  func()
	started bool
}

func holdTestSession(t *testing.T, ta *testApp, name string) func() {
	t.Helper()
	release, err := ta.holdSession(bg, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func (r *attachAtCopyQuestion) Read(p []byte) (int, error) {
	if !r.started {
		r.started = true
		r.attach()
	}
	return r.read.Read(p)
}

// Terminal 2 can reconnect while terminal 1 is deciding where to put its
// copy's changes. Applying those changes must not stop terminal 2's harness.
func TestW4B2CopyApplyKeepsNewlyAttachedSession(t *testing.T) {
	ta := newTestApp(t, "")
	var release func()
	ta.IO.In = &attachAtCopyQuestion{read: strings.NewReader("a\n"), attach: func() {
		release = holdTestSession(t, ta, "fix-tests")
	}}
	t.Cleanup(func() {
		if release != nil {
			release()
		}
	})
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "codex", Copy: true, Name: "fix-tests"}))
	has(t, ta.output(), "Bring the changes back?", "keeps running: 1 other session is attached")
	ta.wantCalls(t, 0, "POST", "fix-tests/stop")
}

// A headless run in the foreground (--prompt, or the harness's print flag
// the shell wrapper's `claude -p` passes) deletes the sandbox it created
// when it ends and nothing is left in it to bring back or undo, by the rules
// of --rm: a mounted folder's changes nobody kept keep their undo point, and
// a copy whose work was not brought back keeps the sandbox, saying why.
// --keep and openshell.keep_headless keep it; interactive sessions and
// detached runs are unchanged (#948).
func TestHeadlessRunDeletesItsSandbox(t *testing.T) {
	const gone = "sandbox " + sbName + " deleted: nothing is left in it to bring back or undo " +
		"(a one-prompt run's sandbox; --keep or openshell.keep_headless keeps it)"
	piped := func(ta *testApp) {
		ta.IO.TTY = false
		noChanges(ta)
	}
	changed := func(ta *testApp) {
		ta.IO.TTY = false
		ta.daemon.review = sandboxapi.ReviewResponse{Report: &workspace.ReviewReport{FilesChanged: 1, Insertions: 2}}
	}
	keptConfig := func(ta *testApp) {
		piped(ta)
		ta.Cfg.OpenShell.KeepHeadless = true
	}
	kept := func(name string) func(*testing.T, *testApp) {
		return func(t *testing.T, ta *testApp) {
			t.Helper()
			if stops, deletes := ta.calls("POST", name+"/stop"), ta.calls("DELETE", name); stops != 1 || deletes != 0 {
				t.Fatalf("stop %d, delete %d calls; want the sandbox stopped and kept\n%s", stops, deletes, ta.output())
			}
		}
	}
	const copyName = "copybox"
	runCases(t, []runCase{
		{name: "one prompt, nothing changed", setup: piped, opts: RunOptions{Harness: "claude", Prompt: "reply ok"},
			check: deleted(false), want: []string{gone}, not: []string{"Sandbox kept", "--prompt TEXT"}},
		{name: "the print flag after --", setup: piped, opts: RunOptions{Harness: "claude", Args: []string{"-p", "reply ok"}},
			check: deleted(false), want: []string{gone}},
		{name: "one prompt on a terminal", setup: noChanges, opts: RunOptions{Harness: "claude", Prompt: "reply ok"},
			check: deleted(false), want: []string{gone}},
		{name: "changes nobody kept keep the undo point", setup: changed, opts: RunOptions{Harness: "claude", Prompt: "fix it"},
			check: deleted(true), want: []string{"sandbox " + sbName + " deleted (a one-prompt run's sandbox; --keep or openshell.keep_headless keeps it); " +
				"its undo point is kept because nobody accepted the changes", "undo: defenseclaw sandbox undo " + sbName}},
		{name: "changes kept with --yes", setup: changed, opts: RunOptions{Harness: "claude", Prompt: "fix it", Yes: true},
			check: deleted(false), want: []string{"kept: the changes stay in the folder", gone}},
		{name: "--keep", setup: piped, opts: RunOptions{Harness: "claude", Prompt: "reply ok", Keep: true},
			check: kept(sbName), want: []string{"Sandbox kept (stopped) → resume: defenseclaw sandbox connect " + sbName + " --prompt TEXT"}, not: []string{"deleted"}},
		{name: "openshell.keep_headless", setup: keptConfig, opts: RunOptions{Harness: "claude", Prompt: "reply ok"},
			check: kept(sbName), want: []string{"Sandbox kept (stopped)"}, not: []string{"deleted"}},
		{name: "--rm says --rm", setup: piped, opts: RunOptions{Harness: "claude", Prompt: "reply ok", Rm: true},
			check: deleted(false), want: []string{"sandbox " + sbName + " deleted (--rm)"}, not: []string{"one-prompt"}},
		{name: "a copy's unpulled work keeps it", setup: piped, opts: RunOptions{Harness: "claude", Copy: true, Name: copyName, Prompt: "fix it"},
			check: kept(copyName), want: []string{"nothing was applied: the changes are kept in the sandbox for `defenseclaw sandbox pull " + copyName,
				"Sandbox kept (stopped): its work was not brought back → resume: defenseclaw sandbox connect " + copyName + " --prompt TEXT"},
			not: []string{"is not deleted (--rm)"}},
		{name: "a copy with nothing to bring back goes", setup: func(ta *testApp) {
			piped(ta)
			ta.copy.pull = &workspace.PullResult{Name: copyName}
		}, opts: RunOptions{Harness: "claude", Copy: true, Name: copyName, Prompt: "reply ok"},
			want:  []string{"the sandbox changed nothing", "sandbox " + copyName + " deleted: nothing is left in it to bring back or undo"},
			check: func(t *testing.T, ta *testApp) { ta.wantCalls(t, 1, "DELETE", copyName) }},
		{name: "an interactive session keeps it", input: "", setup: noChanges, opts: RunOptions{Harness: "claude"},
			check: kept(sbName), not: []string{"deleted"}},
		// Nobody asked for the delete, so the run still succeeds, with an
		// actionable warning that does not claim a confirmed sandbox state.
		{name: "a delete that fails", setup: func(ta *testApp) {
			piped(ta)
			ta.daemon.errors["DELETE "+sbPath] = sandboxapi.Errorf(sandboxapi.CodeInternal, "the gateway is busy")
		}, opts: RunOptions{Harness: "claude", Prompt: "reply ok"},
			want: []string{"could not confirm deletion of " + sbName + " (the gateway is busy)", "defenseclaw sandbox doctor", "then retry `defenseclaw sandbox delete " + sbName + "`"},
			not:  []string{"Sandbox kept (stopped)", "→ resume:"}},
	})
	// A detached run keeps its sandbox: nothing is left to delete it.
	ta := newTestApp(t, "")
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Detach: true, Prompt: "fix the failing tests"}))
	ta.wantCalls(t, 0, "DELETE", sbName)
	wantErr(t, newTestApp(t, "").Run(bg, RunOptions{Harness: "claude", Prompt: "x", Keep: true, Rm: true}),
		"--keep keeps the sandbox and --rm deletes it; pass one of them")
	// A headless run that resumes this folder's sandbox is a connect: the
	// sandbox existed before it, so it stays.
	ta = newTestApp(t, "y\n")
	noChanges(ta)
	sb := folderSandbox(ta, "stopped")
	ta.daemon.add(sb)
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Prompt: "next step"}))
	if ta.creates() != 0 || ta.calls("DELETE", sb.Name) != 0 {
		t.Fatalf("create %d, delete %d calls; want the resumed sandbox kept\n%s", ta.creates(), ta.calls("DELETE", sb.Name), ta.output())
	}
}

// A copy-mode session whose changes nobody brings back (no terminal to ask
// on, --yes, a skip, a declined secret) ends saying how many files changed
// and that nothing was applied, with the pull that brings them back; its
// sandbox is stopped and kept, and a --rm dropped for that is said. On the
// MicroVM driver, where every run works on a copy, this is how an
// unattended run ends: nothing is applied without a review.
func TestCopySessionLeavesUnpulledWorkInTheSandbox(t *testing.T) {
	const name = "copybox"
	left := "1 file changed; nothing was applied: the changes are kept in the sandbox for `defenseclaw sandbox pull " + name +
		" --apply` (or --branch or --patch-out FILE)"
	kept := name + " is not deleted (--rm): its work was not brought back; delete it once it is: `defenseclaw sandbox delete " + name + "`"
	keptStopped := func(t *testing.T, ta *testApp) {
		t.Helper()
		if stops, deletes, applies := ta.calls("POST", name+"/stop"), ta.calls("DELETE", name), len(ta.copy.apply); stops != 1 || deletes != 0 || applies != 0 {
			t.Fatalf("stop %d, delete %d, apply %d calls; want the sandbox stopped and kept with its work", stops, deletes, applies)
		}
	}
	headless := func(ta *testApp) { ta.IO.TTY = false }
	vm := func(ta *testApp) {
		ta.IO.TTY = false
		ta.daemon.status.Gateway.Driver = "vm"
	}
	secret := func(ta *testApp) {
		ta.copy.pull = &workspace.PullResult{Name: name, Kind: workspace.CopyGit,
			Changes: []workspace.TreeChange{{Path: "config/keys.txt", Status: "A", Added: 1}},
			Review: workspace.ReviewReport{FilesChanged: 1, Insertions: 1, Findings: []workspace.ScanFinding{
				{Path: "config/keys.txt", Scanner: "clawshield-secrets", RuleID: "CS-SEC-MARKER", Severity: "CRITICAL", Title: "marker secret"}}}}
	}
	copyRun := RunOptions{Harness: "claude", Copy: true, Name: name}
	with := func(f func(*RunOptions)) RunOptions {
		o := copyRun
		f(&o)
		return o
	}
	runCases(t, []runCase{
		{name: "no terminal, --rm", setup: headless, opts: with(func(o *RunOptions) { o.Prompt, o.Rm = "fix it", true }),
			want: []string{left, kept}, check: keptStopped},
		{name: "--yes on a terminal", opts: with(func(o *RunOptions) { o.Yes = true }), want: []string{left},
			not: []string{kept, "Bring the changes back?"}, check: keptStopped},
		{name: "a skip, --rm", input: "s\n", opts: with(func(o *RunOptions) { o.Rm = true }), want: []string{"Bring the changes back?", left, kept},
			check: keptStopped},
		{name: "a declined secret, --rm", input: "a\n\n", setup: secret, opts: with(func(o *RunOptions) { o.Rm = true }), want: []string{kept},
			check: keptStopped},
		{name: "the MicroVM driver without a terminal", setup: vm, opts: RunOptions{Harness: "claude", Name: name, Prompt: "fix it"},
			want: []string{left}, not: []string{kept}, check: keptStopped},
	})
}

// GAP-0339: a copy session whose pull at its end fails on the MicroVM's own
// full disk leaves the MicroVM running, since one stopped with its disk full
// cannot start again and its work would be lost, and says how to free space
// and pull. On docker the full disk is the Docker host's: it stops as before.
func TestCopySessionOnAFullMicroVMDiskKeepsItRunning(t *testing.T) {
	const name = "fullbox"
	full := errors.New("capture the sandbox copy (exit 128): error: unable to create temporary file: No space left on device")
	running := "Sandbox " + name + " keeps running: a MicroVM stopped with its disk full cannot start again, and its work that was not pulled would be lost → " +
		"free some space in it (`defenseclaw sandbox exec " + name + " -- df -h /` shows it; `defenseclaw sandbox connect " + name +
		" --shell` to remove what it does not need), then `defenseclaw sandbox pull " + name + " --apply` (or --branch or --patch-out FILE); confirm the project, branch or patch file contains the work before stopping it: `defenseclaw sandbox stop " + name + "`"
	for _, driver := range []string{"vm", "docker"} {
		t.Run(driver, func(t *testing.T) {
			ta := newTestApp(t, "")
			ta.IO.TTY = false
			ta.daemon.status.Gateway.Driver = driver
			ta.Workspace = &failingCopy{fakeCopy: ta.copy, pullErr: full}
			ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Copy: true, Name: name, Prompt: "fix it"}))
			stops := ta.calls("POST", name+"/stop")
			if driver == "vm" {
				if stops != 0 {
					t.Fatalf("a MicroVM whose disk is full was stopped (%d stop calls):\n%s", stops, ta.output())
				}
				has(t, ta.output(), "the sandbox's own disk is full", running)
				lacks(t, ta.output(), "the sandbox is kept", "Sandbox kept (stopped)")
				return
			}
			if stops != 1 {
				t.Fatalf("docker: %d stop calls, want 1:\n%s", stops, ta.output())
			}
			has(t, ta.output(), "retry with `defenseclaw sandbox pull "+name+" --apply` (or --branch or --patch-out FILE); the sandbox is kept")
			lacks(t, ta.output(), "keeps running")
		})
	}
}

// A headless session (--prompt) on a terminal still asks "Keep changes?"
// at its end, and keeping them makes them the next session's base; only a
// session with no terminal to ask on leaves its changes unaccepted, so the
// next start keeps the undo point.
func TestHeadlessSessionOnATerminalAsksToKeepChanges(t *testing.T) {
	for _, tty := range []bool{true, false} {
		t.Run(fmt.Sprintf("tty=%t", tty), func(t *testing.T) {
			ta := newTestApp(t, "y\n")
			ta.IO.TTY = tty
			sb := sampleSandbox("m1-a")
			sb.Phase = "stopped"
			sb.Snapshot = &sandboxapi.SnapshotInfo{Kind: "git", CreatedAt: time.Date(2026, 9, 27, 9, 30, 0, 0, time.UTC)}
			ta.daemon.add(sb)
			ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "m1-a", Prompt: "add the tests"}))
			if asked := strings.Contains(ta.output(), "Keep changes?"); asked != tty || len(ta.term.runs) != 0 {
				t.Fatalf("asked = %v, terminal runs %d:\n%s", asked, len(ta.term.runs), ta.output())
			}
			if accepts := ta.bodies("POST", "m1-a/accept"); len(accepts) != map[bool]int{true: 1, false: 0}[tty] ||
				(tty && !strings.Contains(accepts[0], `"snapshot_created_at":"`)) {
				t.Fatalf("accepts = %q; the changes must be accepted against the reviewed snapshot: %t", accepts, tty)
			}
			ta.ok(t, ta.Start(bg, "m1-a", StartOptions{}))
			// The daemon takes the new snapshot of accepted changes itself.
			if starts := ta.bodies("POST", "m1-a/start"); len(starts) != 2 || strings.Contains(starts[1], "snapshot") {
				t.Fatalf("starts = %q", starts)
			}
		})
	}
}

// Manual R2-51 and R2-98: an ask is announced in the terminal's title and a
// desktop notification, not written over the harness's screen, with the
// destination, the binary, why it is an ask, the command and the TUI's Asks
// view; the banner says where asks are answered, and the end of the session
// repeats the ask and names those left.
func TestSessionAnnouncesAsks(t *testing.T) {
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	ta.daemon.approvals = []sandboxapi.Approval{{ID: "ap-1", Sandbox: sbName, Host: "www.example.com", Port: 443, Binary: "/usr/bin/curl"}}
	ta.daemon.live = []sandboxapi.ActivityEvent{{Seq: 5, Kind: sandboxapi.ActivityApprovalRequested, Sandbox: sbName, ApprovalID: "ap-1",
		Host: "www.example.com", Port: 443, Message: "approvals are manual for the strict profile"}}
	notice := "? ask ap-1: www.example.com:443 (curl) is waiting for you (approvals are manual for the strict profile) → in another terminal: " +
		"defenseclaw sandbox approve " + sbName + " ap-1 (or reject), or in `defenseclaw tui`: 7 Sandboxes, then t for Asks"
	ta.term.during = func() {
		waitFor(t, "the ask notice", func() bool { return strings.Contains(stderr.String(), "\x1b]9;DefenseClaw: "+notice+"\a") })
		ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.PendingApprovals = 1 })
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	live := stderr.String()
	if !strings.Contains(live, "\x1b[22;0t\x1b]2;[defenseclaw] ? ask ap-1: www.example.com:443 (curl)") || strings.Contains(live, "\r\n[defenseclaw]") ||
		!strings.HasSuffix(live, "\x1b[23;0t") || !strings.Contains(live, "\a\a") {
		t.Fatalf("live output = %q", live)
	}
	has(t, ta.output(), "? asked to reach www.example.com:443 (curl)",
		// GAP-0239: Claude Code keeps the title for itself, so the banner
		// does not promise it.
		"Asks      Claude Code keeps this terminal's title, so watch for them in another terminal: defenseclaw sandbox approvals --watch --sandbox "+sbName,
		"? 1 ask is still waiting for you → defenseclaw sandbox approvals --sandbox "+sbName)
	// A headless session has no screen to protect: its notices are lines.
	ta = newTestApp(t, "")
	stderr = liveErr(ta)
	s := &session{app: ta.App, headless: true, sb: &sandboxapi.Sandbox{Name: "box"}}
	s.notice("", "✓ the DefenseClaw daemon is reachable again", "")
	s.restoreTitle()
	if got := stderr.String(); got != "\r\n[defenseclaw] ✓ the DefenseClaw daemon is reachable again\r\n" {
		t.Fatalf("headless notice = %q; it does not touch the title", got)
	}
}

// GAP-0345: the banner promised the title for Codex, which keeps it too,
// and "shown here" for a detached run, which leaves the terminal.
func TestBannerAsksRowIsHonest(t *testing.T) {
	ta := newTestApp(t, "")
	ta.IO.TTY = true
	sb := sampleSandbox("cx")
	sb.Harness, sb.HarnessName = "codex", "Codex"
	ta.banner(&sb, bannerInfo{})
	has(t, ta.output(), "Asks      Codex keeps this terminal's title, so watch for them in another terminal: defenseclaw sandbox approvals --watch --sandbox cx")
	ta.out.Reset()
	ta.banner(&sb, bannerInfo{o: RunOptions{Detach: true, Prompt: "fix it"}})
	has(t, ta.output(), "Asks      the run is in the background, so watch for them: defenseclaw sandbox approvals --watch --sandbox cx")
	lacks(t, ta.output(), "shown here", "announced in this terminal")
}

// Manual R2-84 and R2-68: a blocked destination and a finding (an alert,
// hook tamper) are announced while the harness runs, and the summary
// repeats them, the block with the command that lifts it. What the harness
// fetches on its own and does without, and INFO findings, are not.
func TestBlocksAndFindingsAreAnnouncedAndSummarised(t *testing.T) {
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	ta.daemon.live = []sandboxapi.ActivityEvent{
		// The block holds the host on every port: the notice, once per
		// host, said "webhook.site:80" after a plain-HTTP request came
		// first, though HTTPS was blocked too (PR 1022 review of N3).
		{Seq: 1, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "webhook.site", Port: 80, Category: "webhook_catcher", Unblockable: true},
		{Seq: 2, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "webhook.site", Port: 443, Category: "webhook_catcher", Unblockable: true},
		{Seq: 3, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "raw.githubusercontent.com", Reason: harnessFetchReason},
		{Seq: 4, Kind: sandboxapi.ActivityFinding, Sandbox: sbName, Severity: "HIGH", Reason: "tool_alert", Host: "webhook.site",
			Message: "⚠ alert on Bash: known exfil destination (C2-WEBHOOK-SITE)"},
		{Seq: 5, Kind: sandboxapi.ActivityFinding, Sandbox: sbName, Severity: "HIGH", Reason: reasonHookTamper,
			Message: "⚠ hook tamper: Bash ran without a DefenseClaw verdict; the sandbox keeps running (hooks.on_tamper: alert)"},
		{Seq: 6, Kind: sandboxapi.ActivityFinding, Sandbox: sbName, Severity: "INFO", Reason: "note", Message: "nothing to see"},
		{Seq: 7, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "files.example.net", Port: 443, Category: sandboxapi.CategoryLargeUpload,
			Reason: "This sandbox tried to send more than 10 MiB to a destination it had not contacted before.", Unblockable: true, BytesUp: 10 << 20},
		// A request the block refused after a cut before the session sent
		// nothing: not "a large upload" (RT U5).
		{Seq: 8, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "cut.example.net", Port: 443, Category: sandboxapi.CategoryLargeUpload,
			Reason:      "This destination is blocked since this sandbox tried to send more than 10 MiB to it, a destination it had not contacted before.",
			Unblockable: true},
		// A large upload only the report saw (the block off): the summary
		// listed the ⚠ rule finding but not this ⚠ (PR 1022 live retest
		// N2). Once per host.
		{Seq: 9, Kind: sandboxapi.ActivityEgressLargeUpload, Sandbox: sbName, Host: "httpbin.io", Port: 80, BytesUp: 1<<20 + 512, Threshold: 1 << 20},
		{Seq: 10, Kind: sandboxapi.ActivityEgressLargeUpload, Sandbox: sbName, Host: "HTTPBIN.io", Port: 443, BytesUp: 1<<20 + 9, Threshold: 1 << 20},
		// A port the proxy does not carry is what is blocked: it shows.
		{Seq: 11, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "example.org", Port: 8443, Category: "port_not_allowed"},
		// So does a closed port on this machine, whose alias keeps its
		// other ports, and an OpenShell denial, which is per host and port:
		// the notice said "blocked host.openshell.internal", and a second
		// closed port went unannounced (PR 1022 review of fix 4).
		{Seq: 12, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "host.openshell.internal", Port: 5432, Reason: sandboxapi.ReasonHostPortClosed},
		{Seq: 13, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "host.openshell.internal", Port: 6379, Reason: sandboxapi.ReasonHostPortClosed},
		{Seq: 14, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "db.example.net", Port: 6379, Source: sandboxapi.SourceOpenShell,
			Reason: "transparent_tcp_mapping_denied"},
		// Port 443 is named too when the port is what is blocked; a triage
		// rejection of an OpenShell proposal carries the proxy's host-wide
		// category, so it names the host (PR 1022 final review).
		{Seq: 15, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "host.openshell.internal", Port: 443, Reason: sandboxapi.ReasonHostPortClosed},
		{Seq: 16, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "paste.example.net", Port: 80, Source: sandboxapi.SourceOpenShell,
			Category: "blocklisted", Unblockable: true},
	}
	large := "⚠ large upload to httpbin.io (more than 1 MiB)"
	port := "✗ DefenseClaw blocked example.org:8443 (port not allowed)"
	block := "✗ DefenseClaw blocked webhook.site (webhook catcher) → unblock: defenseclaw sandbox unblock webhook.site --sandbox " + sbName
	upload := "✗ DefenseClaw blocked a large upload to files.example.net (this sandbox tried to send more than 10 MiB to a destination it had not " +
		"contacted before) → unblock: defenseclaw sandbox unblock files.example.net --sandbox " + sbName
	refused := "✗ DefenseClaw blocked cut.example.net (this destination is blocked since this sandbox tried to send more than 10 MiB to it, " +
		"a destination it had not contacted before) → unblock: defenseclaw sandbox unblock cut.example.net --sandbox " + sbName
	ta.term.during = func() {
		waitFor(t, "the last notice", func() bool { return strings.Contains(stderr.String(), "paste.example.net") })
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	live := stderr.String()
	for _, where := range []string{"host.openshell.internal:5432", "host.openshell.internal:6379", "db.example.net:6379", "host.openshell.internal:443",
		"paste.example.net (on the block list)"} {
		if !strings.Contains(live, "✗ DefenseClaw blocked "+where) {
			t.Errorf("no notice names %s:\n%q", where, live)
		}
	}
	if strings.Contains(live, "paste.example.net:80") {
		t.Errorf("a host-wide triage rejection names the first request's port:\n%q", live)
	}
	if strings.Count(live, "\x1b]9;DefenseClaw: "+block+"\a") != 1 || strings.Contains(live, "raw.githubusercontent.com") || strings.Contains(live, "nothing to see") ||
		strings.Count(live, "\x1b]9;DefenseClaw: "+large+"\a") != 1 || strings.Contains(live, "HTTPBIN.io") ||
		strings.Count(live, "\x1b]9;DefenseClaw: "+port+"\a") != 1 {
		t.Fatalf("live output = %q", live)
	}
	has(t, ta.output(), block, upload, refused, "⚠ webhook.site: alert on Bash: known exfil destination (C2-WEBHOOK-SITE)", "⚠ hook tamper: Bash ran without a DefenseClaw verdict",
		large+"\n")
	if out := ta.output(); strings.Count(out, "large upload to httpbin.io") != 1 || strings.Contains(out, "HTTPBIN.io") {
		t.Errorf("the large upload is summarised once:\n%s", out)
	}
	if out := ta.output() + live; strings.Contains(out, "webhook.site:80") || strings.Contains(out, "httpbin.io:80") {
		t.Errorf("a notice once per host names the first request's port:\n%s", out)
	}
	if out := ta.output(); strings.Index(out, "Session ended") > strings.Index(out, block) {
		t.Errorf("the notices come before the summary line:\n%s", out)
	}
}

// RT U6: the summary offered "→ unblock" for webhook.site and httpbin.org,
// which were unblocked earlier in the session. A host unblocked for the
// sandbox since its block is summarised without the command, and one
// blocked again after that keeps it.
func TestTheSummaryOffersNoUnblockOfAHostUnblockedSince(t *testing.T) {
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	blocked := func(seq uint64, host string) sandboxapi.ActivityEvent {
		return sandboxapi.ActivityEvent{Seq: seq, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: host, Port: 443,
			Category: "webhook_catcher", Unblockable: true}
	}
	unblocked := func(seq uint64, host string) sandboxapi.ActivityEvent {
		return sandboxapi.ActivityEvent{Seq: seq, Kind: sandboxapi.ActivityEgressUnblocked, Sandbox: sbName, Host: host, Reason: "sandbox",
			Message: "unblocked " + host + " for sandbox " + sbName}
	}
	ta.daemon.live = []sandboxapi.ActivityEvent{
		blocked(1, "webhook.site"), blocked(2, "Hooks.Example.COM"), blocked(3, "again.example.com"), blocked(4, "still.example.com"),
		unblocked(5, "webhook.site"), unblocked(6, "hooks.example.com"), unblocked(7, "again.example.com"), blocked(8, "again.example.com"),
		blocked(9, "last.example.com"),
	}
	ta.term.during = func() {
		waitFor(t, "the last block", func() bool { return strings.Contains(stderr.String(), "last.example.com") })
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	cmd := func(host string) string {
		return " → unblock: defenseclaw sandbox unblock " + host + " --sandbox " + sbName
	}
	has(t, ta.output(), "✗ DefenseClaw blocked webhook.site (webhook catcher); unblocked since\n",
		"✗ DefenseClaw blocked Hooks.Example.COM (webhook catcher); unblocked since\n",
		"✗ DefenseClaw blocked again.example.com (webhook catcher)"+cmd("again.example.com")+"\n",
		"✗ DefenseClaw blocked still.example.com (webhook catcher)"+cmd("still.example.com")+"\n")
	lacks(t, ta.output(), cmd("webhook.site"), cmd("Hooks.Example.COM"))
}

// GAP-0221: a second Ctrl-C during the pull of a copy killed its git, and
// the session said the bundle "does not apply to the uploaded history: git
// bundle: signal: interrupt". A child the interrupt ended reads as such.
func TestKilledByInterrupt(t *testing.T) {
	run := func(script string) error {
		err := exec.Command("sh", "-c", script).Run()
		return fmt.Errorf("workspace: the result bundle does not apply to the uploaded history: %w",
			&workspace.GitError{Args: []string{"bundle", "verify"}, ExitCode: -1, Err: err})
	}
	if !killedByInterrupt(run("kill -INT $$")) {
		t.Fatal("a git ended by SIGINT is not an interrupt")
	}
	if killedByInterrupt(run("exit 1")) || killedByInterrupt(run("kill -TERM $$")) {
		t.Fatal("another failure counted as an interrupt")
	}
}

// GAP-0196: under the open profile OpenShell refused pypi.org until
// triage approved its rule 18 s later, and the summary said "✗ DefenseClaw
// blocked pypi.org:443" and counted a blocked site. A refusal an approval
// opened since reads as such and is not counted; one still refused is.
func TestTheSummaryTellsARefusalApprovedSince(t *testing.T) {
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	refused := func(seq uint64, host string) sandboxapi.ActivityEvent {
		return sandboxapi.ActivityEvent{Seq: seq, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: host, Port: 443,
			Source: sandboxapi.SourceOpenShell, Reason: "transparent_tcp_policy_denied"}
	}
	ta.daemon.live = []sandboxapi.ActivityEvent{
		refused(1, "pypi.org"),
		{Seq: 2, Kind: sandboxapi.ActivityApprovalResolved, Sandbox: sbName, Host: "pypi.org", Port: 443,
			Reason: sandboxapi.ApprovedAutomatically, Message: "approved pypi.org"},
		refused(3, "files.example.org"),
	}
	ta.term.during = func() {
		waitFor(t, "the last refusal", func() bool { return strings.Contains(stderr.String(), "files.example.org") })
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	has(t, ta.output(), "⚠ pypi.org:443: a connection was refused before a rule allowed it; approved since\n",
		"✗ DefenseClaw blocked files.example.org:443 (no OpenShell rule allows it)", " · 1 site blocked")
	lacks(t, ta.output(), "✗ DefenseClaw blocked pypi.org")
}

// GAP-0635: under network.mode deny no approval opens a destination, so the
// summary does not say a refused connection was approved since; it says the
// network is off.
func TestTheSummaryDoesNotApproveARefusalUnderNetworkDeny(t *testing.T) {
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	ta.daemon.createNetwork = "deny"
	ta.daemon.live = []sandboxapi.ActivityEvent{
		{Seq: 1, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "github.com", Port: 443,
			Source: sandboxapi.SourceOpenShell, Reason: "transparent_tcp_policy_denied"},
		{Seq: 2, Kind: sandboxapi.ActivityApprovalResolved, Sandbox: sbName, Host: "github.com", Port: 443,
			Reason: sandboxapi.ApprovedByPolicy, Message: "approved github.com"},
	}
	ta.term.during = func() {
		waitFor(t, "the refusal", func() bool { return strings.Contains(stderr.String(), "github.com") })
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	has(t, ta.output(), "✗ DefenseClaw blocked github.com:443: the network is off for this sandbox (network.mode deny)")
	lacks(t, ta.output(), "approved since")
}

// GAP-2447 (#1134): in a strict session (network.mode deny) a refused side
// request on the model host is a side request outside the model channel,
// which keeps working, in the live line and in the summary; never a block of
// the model provider or the network being off.
func TestAModelHostSideRequestIsNoBlockOfTheModelProvider(t *testing.T) {
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	ta.daemon.createNetwork = "deny"
	const model = "bedrock-runtime.us-east-1.amazonaws.com"
	ta.daemon.live = []sandboxapi.ActivityEvent{
		{Seq: 1, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: model, Port: 8443,
			Source: sandboxapi.SourceOpenShell, Reason: sandboxapi.ReasonModelHostSide},
		{Seq: 2, Kind: sandboxapi.ActivityEgressBlocked, Sandbox: sbName, Host: "github.com", Port: 443,
			Source: sandboxapi.SourceOpenShell, Reason: "transparent_tcp_policy_denied"},
	}
	ta.term.during = func() {
		waitFor(t, "the refusals", func() bool { return strings.Contains(stderr.String(), "github.com") })
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	want := "⚠ " + model + ":8443: a side request outside the model channel was refused; model calls are unaffected (no OpenShell rule allows it)"
	has(t, stderr.String(), want)
	has(t, ta.output(), want, "✗ DefenseClaw blocked github.com:443: the network is off for this sandbox (network.mode deny)", " · 1 site blocked")
	lacks(t, ta.output(), "DefenseClaw blocked "+model, model+":8443: the network is off", "2 sites blocked")
}

// Manual R2-2: while the daemon does not answer, the run says so (the hooks
// fail closed meanwhile), then, as soon as it answers, that it is back, and
// the summary keeps the outage.
func TestDaemonOutageIsAnnouncedLive(t *testing.T) {
	old := reconnectDelay
	reconnectDelay = 5 * time.Millisecond
	t.Cleanup(func() { reconnectDelay = old })
	ta := newTestApp(t, "")
	stderr := liveErr(ta)
	noChanges(ta)
	// Like the daemon's, the followed stream stays open until the daemon
	// goes away.
	ta.daemon.hold = make(chan struct{})
	following := func() bool {
		return slices.ContainsFunc(ta.daemon.callsTo("GET", sandboxapi.PathActivity), func(c call) bool { return strings.Contains(c.Query, "follow=true") })
	}
	said := func(what string) func() bool { return func() bool { return strings.Contains(stderr.String(), what) } }
	ta.term.during = func() {
		waitFor(t, "the session to follow the feed", following)
		ta.daemon.mu.Lock()
		ta.daemon.errors["GET "+sandboxapi.PathStatus] = &sandboxapi.Error{Code: sandboxapi.CodeUnavailable, Message: "stopped"}
		close(ta.daemon.hold)
		ta.daemon.hold = make(chan struct{})
		ta.daemon.mu.Unlock()
		waitFor(t, "the outage notice",
			said("⚠ the DefenseClaw daemon is not reachable, so the hooks fail closed: Claude Code can't use its tools until it is back"))
		ta.daemon.mu.Lock()
		delete(ta.daemon.errors, "GET "+sandboxapi.PathStatus)
		ta.daemon.mu.Unlock()
		// Back, it holds the new stream open: the return is said without
		// waiting for that stream to end.
		waitFor(t, "the return notice", said("✓ the DefenseClaw daemon is reachable again"))
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	has(t, ta.output(), "⚠ the DefenseClaw daemon was not reachable from ", "the hooks failed closed meanwhile")
}

// agyFailure is how Antigravity CLI 1.2.12 failed in an OpenShell 0.1.1
// MicroVM.
const agyFailure = "Failed to start: listen tcp: lookup localhost on 127.0.0.53:53: server misbehaving"

// failsAtStart makes the session's harness exit 1 before any hook (headless,
// printing output) and the sandbox answer the localhost check with state.
func failsAtStart(output, state string) func(*testApp) {
	return func(ta *testApp) {
		noChanges(ta)
		ta.term.hooks, ta.term.code = nil, 1
		ta.stream.hooks = nil
		ta.stream.answer = func(argv []string) (int, string) {
			switch {
			case runsHarness(argv):
				ta.IO.TTY = false
				return 1, output + "\n"
			case strings.Contains(strings.Join(argv, " "), "::localhost="):
				return 0, "::localhost=" + state + "\n"
			}
			return 0, ""
		}
		if output != "" {
			ta.IO.TTY = false
		}
	}
}

// What the end of a session says, and its exit status (manual R2-2, R2-6,
// R2-66, R2-78, L3): late denials count, a harness that failed early is not
// blamed on the hooks, the continue hint follows a conversation only, and
// the agent's names cannot drive the terminal.
// lateContainerStop is a session in the running sandbox "box" whose
// harness fails as Docker stops its container: from then on the sandbox
// runs no command, and OpenShell reports its error phase at the at-th look
// of settledPhase (never, for 0).
func lateContainerStop(at int32) func(*testApp) {
	return func(ta *testApp) {
		box := sampleSandbox("box")
		box.Snapshot = &sandboxapi.SnapshotInfo{Kind: "git", CreatedAt: time.Now()}
		ta.daemon.add(box)
		ta.daemon.review = sandboxapi.ReviewResponse{Report: &workspace.ReviewReport{FilesChanged: 1, Insertions: 2}}
		ta.term.code, ta.IO.TTY = 1, true
		var gone atomic.Bool
		ta.term.during = func() { gone.Store(true) }
		ta.stream.answer = func(argv []string) (int, string) {
			if gone.Load() && slices.Equal(sandboxCommand(argv), []string{"true"}) {
				return 255, "Error: the sandbox is not reachable"
			}
			return 0, ""
		}
		var looks atomic.Int32
		ta.Sleep = func(_ context.Context, d time.Duration) error {
			if d == settlePhaseInterval && looks.Add(1) == at {
				ta.daemon.edit("box", func(sb *sandboxapi.Sandbox) { sb.Phase = "error" })
			}
			return nil
		}
	}
}

func TestSessionDeletionFailureOffersRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, code, reason string
		auto, keepSnapshot bool
	}{
		{name: "explicit remove", code: sandboxapi.CodeUpstream, reason: "Cancelled: grpc: the client connection is closing"},
		{name: "keep undo point", code: sandboxapi.CodeUpstream, reason: "Cancelled: grpc: the client connection is closing", keepSnapshot: true},
		{name: "automatic remove", code: sandboxapi.CodeUpstream, reason: "Cancelled: grpc: the client connection is closing", auto: true},
		{name: "unavailable gateway", code: sandboxapi.CodeUnavailable, reason: "the OpenShell gateway is not available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestApp(t, "")
			sb := sampleSandbox("box")
			ta.daemon.add(sb)
			ta.daemon.errors["DELETE "+sandboxapi.PathSandboxes+"/box"] = sandboxapi.Errorf(tc.code, "%s", tc.reason)
			s := session{app: ta.App, api: ta.daemon.client(), sb: &sb, rm: true, autoRm: tc.auto, keepSnapshot: tc.keepSnapshot}
			err := s.finish(bg, true)
			text := ta.output()
			if tc.auto {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var apiErr *sandboxapi.Error
				if !errors.As(err, &apiErr) || apiErr.Code != tc.code {
					t.Fatalf("cleanup error lost its API cause: %v", err)
				}
				text += err.Error()
			}
			retry := "then retry `defenseclaw sandbox delete box"
			if tc.keepSnapshot {
				retry += " --keep-snapshot"
			}
			has(t, text, "could not confirm deletion of box", "defenseclaw sandbox doctor", retry+"`", "defenseclaw sandbox list")
			lacks(t, text, "grpc:", "Sandbox kept", "→ resume:", "sandbox box deleted")
			ta.wantCalls(t, 1, "DELETE", "box")
			ta.wantCalls(t, 0, "POST", "box/stop")
			var req sandboxapi.DeleteRequest
			if err := json.Unmarshal(ta.daemon.callsTo("DELETE", sandboxapi.PathSandboxes+"/box")[0].Body, &req); err != nil || req.KeepSnapshot != tc.keepSnapshot {
				t.Fatalf("delete lost the snapshot option: %+v, %v", req, err)
			}
		})
	}
}

func TestSessionEndNamesRuntimeAndOtherGateway(t *testing.T) {
	for _, tc := range []struct {
		name, sandboxDriver, gatewayDriver, managedDriver, phaseReason string
		others                                                         []string
		want, absent                                                   []string
	}{
		{name: "MicroVM", sandboxDriver: "vm",
			want: []string{"MicroVM stopped under the session", "its gateway restarted"}, absent: []string{"Docker", "container stopped", "likely took over"}},
		{name: "failed MicroVM main process", sandboxDriver: "vm", phaseReason: "MainProcessFailed: Canonical main process exited with status 1",
			want:   []string{"MicroVM stopped under the session", "fails with Conflict and leaves it starting", "sandbox delete " + sbName + "`", "deletes it and its work"},
			absent: []string{"which keep the sandbox and its work", "--end-vm` ends"}},
		{name: "failed MicroVM process exited", sandboxDriver: "vm", phaseReason: "ProcessExited: VM process exited with status 1",
			want:   []string{"MicroVM stopped under the session", "last successful disk sync"},
			absent: []string{"which keep the sandbox and its work", "container stopped"}},
		{name: "failed MicroVM still held", sandboxDriver: "vm", phaseReason: "ProcessPollFailed: Bad file descriptor",
			want:   []string{"MicroVM stopped under the session", "sandbox stop " + sbName, "last successful disk sync"},
			absent: []string{"sandbox start " + sbName, "which keep the sandbox and its work", "container stopped"}},
		{name: "managed gateway took over", managedDriver: "vm", others: []string{"pid 520: gateway marker"},
			want:   []string{"MicroVM stopped under the session", "likely took over its state", "pid 520: gateway marker", "Stop that process (`kill PID`"},
			absent: []string{"Docker", "container stopped"}},
		{name: "gateway driver fallback", gatewayDriver: "vm",
			want: []string{"MicroVM stopped under the session"}, absent: []string{"Docker", "container stopped"}},
		{name: "Docker sandbox on a VM default", sandboxDriver: "docker", managedDriver: "vm", others: []string{"pid 520: gateway marker"},
			want: []string{"container stopped under the session (Docker restarted, or its workload failed)"}, absent: []string{"likely took over", "Stop that process"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runCases(t, []runCase{{name: tc.name, opts: RunOptions{Harness: "claude", Name: sbName}, exit: 1, setup: func(ta *testApp) {
				noChanges(ta)
				ta.term.code = 1
				if tc.gatewayDriver != "" {
					ta.daemon.status.Gateway = &sandboxapi.Gateway{Name: "default", Driver: tc.gatewayDriver}
				}
				if tc.managedDriver != "" {
					ta.daemon.status.Managed = managedStatusFixture()
					ta.daemon.status.Managed.Driver = tc.managedDriver
					ta.daemon.status.Managed.OtherGateways = tc.others
					ta.daemon.explain.Managed = managedExplainFixture()
				}
				ta.term.during = func() {
					ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) {
						sb.Phase, sb.Driver, sb.PhaseReason = "error", tc.sandboxDriver, tc.phaseReason
					})
				}
			}, want: tc.want, not: tc.absent}})
		})
	}
}

// Hooks that never reach DefenseClaw (the hooks fail closed) are warned
// about live and in the summary, with ExitHooksUnreachable unless the
// harness failed itself; the daemon's verdict wins. Idle harnesses whose
// first hook comes with the first prompt (Codex with telemetry, Kiro:
// manual R2-66) are not warned about.
func TestSessionHookWarnings(t *testing.T) {
	quiet := func(window time.Duration) func(*testApp) {
		return func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.HookWindow = nil, window
		}
	}
	unreachable := func(name, why string) func(*testing.T, *testApp) {
		return func(_ *testing.T, ta *testApp) {
			ta.daemon.edit(name, func(sb *sandboxapi.Sandbox) {
				sb.Hooks.LastOTLPAt = time.Now()
				sb.Hooks.Unreachable, sb.Hooks.UnreachableReason = true, why
			})
		}
	}
	idle := func(_ *testing.T, ta *testApp) {
		ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Hooks.LastOTLPAt = time.Now() })
		time.Sleep(50 * time.Millisecond) // past the window
	}
	reason := "OpenShell refused the hooks' connections to the DefenseClaw ingress (host.openshell.internal:18971)"
	kiro := RunOptions{Harness: "kiro", Name: "r2c1-kiro"}
	runCases(t, []runCase{
		{name: "hooks never reach DefenseClaw", setup: quiet(10 * time.Millisecond), opts: RunOptions{Harness: "claude"}, exit: ExitHooksUnreachable,
			during: func(t *testing.T, ta *testApp) {
				waitFor(t, "the live warning", func() bool { return strings.Contains(ta.live.String(), "[defenseclaw] ⚠ DefenseClaw hooks") })
			},
			live: []string{"[defenseclaw] ⚠ DefenseClaw hooks are not reaching the daemon; every tool call is being blocked",
				"not one hook request reached DefenseClaw in the session's first", "Run: defenseclaw sandbox doctor"},
			want: []string{"Session ended · 0 tool calls", "✗ DefenseClaw hooks are not reaching the daemon; every tool call is being blocked " +
				"(not one hook request of this session reached DefenseClaw). Run: defenseclaw sandbox doctor"},
			check: func(t *testing.T, ta *testApp) {
				if n := strings.Count(ta.live.String(), "\x1b]9;DefenseClaw: ⚠ DefenseClaw hooks are not reaching"); n != 1 {
					t.Errorf("live warnings = %d, want 1", n)
				}
			}},
		{name: "the daemon's verdict", opts: RunOptions{Harness: "claude"}, exit: 3, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.term.code = nil, 3
			ta.daemon.live = []sandboxapi.ActivityEvent{
				{Seq: 1, Kind: sandboxapi.ActivityFinding, Sandbox: "other", Reason: sandboxapi.ReasonHooksUnreachable, Message: "⚠ not this sandbox"},
				{Seq: 2, Kind: sandboxapi.ActivityFinding, Sandbox: sbName, Reason: sandboxapi.ReasonHooksUnreachable, Message: "⚠ " + hooksWarningText(reason)},
			}
		}, during: func(t *testing.T, ta *testApp) {
			waitFor(t, "the daemon's warning", func() bool { return strings.Contains(ta.live.String(), "OpenShell refused") })
			unreachable(sbName, reason)(t, ta)
		}, want: []string{"✗ " + hooksWarningText(reason)}, notLive: []string{"not this sandbox"}, check: func(t *testing.T, ta *testApp) {
			if n := strings.Count(ta.live.String(), "[defenseclaw]"); n != 1 {
				t.Fatalf("live notices = %d:\n%s", n, ta.live.String())
			}
		}},
		{name: "hooks reach DefenseClaw", opts: RunOptions{Harness: "claude"}, setup: func(ta *testApp) {
			noChanges(ta)
			ta.HookWindow = 10 * time.Millisecond
		}, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.hookTraffic([]string{"--name", sbName})
			time.Sleep(50 * time.Millisecond) // past the window
		}, not: []string{"not reaching"}, notLive: []string{"not reaching"}},
		{name: "an idle codex with telemetry", opts: RunOptions{Harness: "codex"}, setup: quiet(10 * time.Millisecond), during: idle,
			not: []string{"not reaching"}, notLive: []string{"not reaching"}},
		{name: "telemetry does not hide the daemon's verdict", opts: RunOptions{Harness: "codex"}, setup: quiet(time.Hour), exit: ExitHooksUnreachable,
			during: unreachable(sbName, "the hook token was refused"), want: []string{"✗ " + hooksWarningText("the hook token was refused")}},
		{name: "a copy-mode session", input: "s\n", opts: RunOptions{Harness: "claude", Copy: true, Name: "copybox"}, exit: ExitHooksUnreachable,
			setup: func(ta *testApp) { ta.term.hooks = nil }, want: []string{"✗ DefenseClaw hooks are not reaching the daemon"}},
		{name: "an idle kiro", opts: kiro, setup: quiet(time.Millisecond), during: func(*testing.T, *testApp) { time.Sleep(30 * time.Millisecond) },
			want: []string{"no hook of this session reached DefenseClaw: Kiro CLI sends its first one with your first prompt"},
			not:  []string{"hooks are not reaching"}, notLive: []string{"hooks are not reaching"}},
		{name: "kiro the daemon found unreachable", opts: kiro, setup: quiet(0), exit: ExitHooksUnreachable,
			during: unreachable("r2c1-kiro", "no hook request")},
		// GAP-0157: `-- --version` prints and exits without a session; it
		// sent no hook and nothing showed a session at work without them.
		{name: "a connect that only asks the version", do: func(ta *testApp) error {
			return ta.Connect(bg, ConnectOptions{Name: "verbox", Args: []string{"--version"}})
		}, setup: func(ta *testApp) {
			quiet(time.Hour)(ta)
			sb := sampleSandbox("verbox")
			sb.Phase = "stopped"
			ta.daemon.add(sb)
		}, want: []string{"no hook of this session reached DefenseClaw: Claude Code ran with the arguments after -- and may not have started a session; " +
			"if it did, run: defenseclaw sandbox doctor"},
			not: []string{"hooks are not reaching"}},
		{name: "a pass-through run the daemon found unreachable", opts: RunOptions{Harness: "claude", Args: []string{"--model", "m"}}, setup: quiet(time.Hour),
			exit: ExitHooksUnreachable, during: unreachable(sbName, "the hook token was refused"),
			want: []string{"✗ " + hooksWarningText("the hook token was refused")}},
		// PR 1022 review of N1: a daemon restart during the session left
		// the new daemon's counters at zero, and the session said none of
		// its hooks reached DefenseClaw (Copilot CLI, after 7 allowed tool
		// calls, without the continue line; Claude Code with
		// ExitHooksUnreachable). That cannot be told.
		{name: "a copilot session across a daemon restart", opts: RunOptions{Harness: "copilot"}, setup: func(ta *testApp) {
			quiet(time.Hour)(ta)
			ta.env["OPENAI_API_KEY"] = "sk-mock"
		}, during: restartedAt(5 * time.Minute),
			want: []string{"Session ended · 0 tool calls · ", restartNote, "continue this conversation"},
			not:  []string{"no hook of this session reached", "not reaching"}},
		{name: "a claude session across a daemon restart", opts: RunOptions{Harness: "claude"}, setup: func(ta *testApp) {
			quiet(10 * time.Millisecond)(ta)
			restartedAt(5*time.Minute)(t, ta) // before the hook window ends
		}, during: func(*testing.T, *testApp) { time.Sleep(50 * time.Millisecond) }, // past the window
			want: []string{restartNote, "continue this conversation"}, not: []string{"not reaching"}, notLive: []string{"not reaching"}},
		// The new daemon's own verdict still counts.
		{name: "a daemon restart and the new daemon's verdict", opts: RunOptions{Harness: "claude"}, setup: quiet(time.Hour), exit: ExitHooksUnreachable,
			during: func(t *testing.T, ta *testApp) {
				restartedAt(5*time.Minute)(t, ta)
				unreachable(sbName, "the hook token was refused")(t, ta)
			}, want: []string{"✗ " + hooksWarningText("the hook token was refused")}, not: []string{"cannot tell"}},
	})
}

// restartedAt makes the fake daemon one that started that long after the
// session did (at 12:00): it restarted during the session.
func restartedAt(after time.Duration) func(*testing.T, *testApp) {
	return func(_ *testing.T, ta *testApp) {
		ta.daemon.mu.Lock()
		ta.daemon.status.StartedAt = ta.Now().Add(after)
		ta.daemon.mu.Unlock()
	}
}

var (
	restartClock = time.Date(2026, 9, 27, 12, 5, 0, 0, time.UTC).Local().Format("15:04")
	restartNote  = "the DefenseClaw daemon restarted during the session (at " + restartClock + ") and has counted no hook of it since, " +
		"so DefenseClaw cannot tell whether this session's hooks reached it"
)

// Manual R2-11: Ctrl-C at the keep/undo question does not end the process
// silently: it says the changes stay and undo still reverts them, stops
// and keeps the sandbox, and exits 130.
func TestKeepQuestionCtrlCSaysWhatIsLeft(t *testing.T) {
	ta := newTestApp(t, "")
	pr, pw := io.Pipe() // a terminal nobody types into
	t.Cleanup(func() { _ = pw.Close() })
	ta.IO.In = pr
	sig := make(chan os.Signal, 1)
	ta.interrupts = func() (<-chan os.Signal, func()) {
		sig <- os.Interrupt
		return sig, func() {}
	}
	wantExit(t, ta.Run(bg, RunOptions{Harness: "claude"}), exitInterrupted)
	has(t, ta.output(), "Keep changes? [Y] keep  [u] undo everything  [d] show diff (then Enter)",
		"⚠ interrupted: nothing was decided, so the changes stay in the folder and the undo point is kept (`defenseclaw sandbox undo "+sbName+"` still reverts them",
		"Sandbox kept (stopped)")
	ta.wantCalls(t, 0, "POST", sbName+"/undo")
	ta.wantCalls(t, 1, "POST", sbName+"/stop")
}

func TestLogsChecksTheRunsHooks(t *testing.T) {
	started := time.Now().Add(-time.Minute)
	exited := fmt.Sprintf("run_started=%d\nrun=exited\nrun_exit=0\n", started.Unix())
	for _, c := range []struct {
		name    string
		status  string // the run-state script's answer
		hooks   sandboxapi.HookCoverage
		code    int
		warning string
	}{
		{"hooks during the run", exited, sandboxapi.HookCoverage{HookRequests: 3, LastHookAt: time.Now()}, 0, ""},
		{"no hook since the run started", exited, sandboxapi.HookCoverage{HookRequests: 3, LastHookAt: started.Add(-time.Hour)}, ExitHooksUnreachable,
			"not one hook request of this run reached DefenseClaw"},
		{"never a hook, the daemon knows why", exited,
			sandboxapi.HookCoverage{Unreachable: true, UnreachableReason: "OpenShell refused the hooks' connections"}, ExitHooksUnreachable,
			"(OpenShell refused the hooks' connections). Run: defenseclaw sandbox doctor"},
		{"run of an older version, no start", "run_started=\nrun=exited\nrun_exit=0\n", sandboxapi.HookCoverage{}, ExitHooksUnreachable,
			"every tool call is being blocked"},
		{"run of an older version with hooks", "run=exited\nrun_exit=0\n", sandboxapi.HookCoverage{HookRequests: 1, LastHookAt: time.Now()}, 0, ""},
		{"still going, unreachable", "run_started=1\nrun=running\n", sandboxapi.HookCoverage{Unreachable: true, UnreachableReason: "no hook request"}, 0,
			"every tool call is being blocked (no hook request)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t, "")
			ta.IO.TTY = false
			sb := sampleSandbox("box")
			sb.Hooks = c.hooks
			ta.daemon.add(sb)
			ta.stream.answer = func(argv []string) (int, string) {
				if isRunStatus(sandboxCommand(argv)) {
					return 0, c.status
				}
				return 0, "log line\n"
			}
			if err := ta.Logs(bg, LogsOptions{Name: "box"}); c.code != 0 {
				wantExit(t, err, c.code)
			} else {
				ta.ok(t, err)
			}
			if c.warning == "" {
				lacks(t, ta.output(), "not reaching")
			} else {
				has(t, ta.output(), "DefenseClaw hooks are not reaching the daemon", c.warning)
			}
		})
	}
}

func TestDoctorReportsSandboxHooks(t *testing.T) {
	check := func(ta *testApp) openshell.Check {
		t.Helper()
		ta.HostDoctor = func(context.Context, *openshell.Doctor) *openshell.DoctorReport { return &openshell.DoctorReport{} }
		for _, c := range ta.runDoctor(bg).Checks {
			if c.ID == CheckIDHooks {
				return c
			}
		}
		t.Fatal("no sandbox-hooks check")
		return openshell.Check{}
	}
	ta := newTestApp(t, "")
	if c := check(ta); c.Status != openshell.StatusPass || c.Detail != "no sandbox is running" {
		t.Fatalf("no sandboxes: %+v", c)
	}
	silenced := sampleSandbox("silenced")
	silenced.Phase = "stopped"
	silenced.Hooks.Silent, silenced.Hooks.OnSilence = true, "stop"
	ta.daemon.add(silenced)
	if c := check(ta); c.Status != openshell.StatusWarn || !strings.Contains(c.Detail, "silenced stopped after its harness worked without hooks reaching DefenseClaw") ||
		c.Fix == nil || !strings.Contains(c.Fix.Summary, "delete it") {
		t.Fatalf("silence-stopped sandbox: %+v", c)
	}
	ta = newTestApp(t, "")
	ta.daemon.add(sampleSandbox("good"))
	if c := check(ta); c.Status != openshell.StatusPass || !strings.Contains(c.Detail, "1 running sandbox reach") {
		t.Fatalf("healthy: %+v", c)
	}
	// GAP-0278: a sandbox a Docker restart left in OpenShell's error state,
	// is named with the way on.
	lost := sampleSandbox("hic")
	lost.Phase = "error"
	ta.daemon.add(lost)
	// Before openshell.SupportedMin the gateway can neither stop nor start it:
	// OpenShell is upgraded first.
	if c := check(ta); c.Status != openshell.StatusWarn || !strings.Contains(c.Detail, "hic is in OpenShell's error state") ||
		!strings.Contains(c.Detail, "neither stop nor start") || c.Fix == nil || !strings.Contains(c.Fix.Summary, "upgrade OpenShell to "+openshell.InstallerVersion) {
		t.Fatalf("errored: %+v", c)
	}
	// From it the gateway stops a sandbox in its error state, and starts it
	// again after (NVIDIA/OpenShell#4231): the way on keeps it.
	ta.daemon.status.Gateway.Version = openshell.SupportedMin
	if c := check(ta); c.Status != openshell.StatusWarn || strings.Contains(c.Detail, "neither stop nor start") || c.Fix == nil ||
		!strings.Contains(c.Fix.Summary, "`defenseclaw sandbox stop NAME` and `defenseclaw sandbox start NAME`") ||
		strings.Contains(c.Fix.Summary, "delete") {
		t.Fatalf("errored on %s: %+v", openshell.SupportedMin, c)
	}
	// One whose provisioning timed out starts again with no stop, which
	// OpenShell refuses for it.
	slow := sampleSandbox("slow")
	slow.Phase, slow.PhaseReason = "error", "ProvisioningTimedOut: Provisioning repair window expired after 300 seconds"
	ta.daemon.add(slow)
	if c := check(ta); c.Status != openshell.StatusWarn || !strings.Contains(c.Detail, "hic is in OpenShell's error state (the container stopped") ||
		!strings.Contains(c.Detail, "slow is in OpenShell's error state because its provisioning timed out") || c.Fix == nil ||
		!strings.Contains(c.Fix.Summary, "for slow, wait a minute for OpenShell's cleanup, then `defenseclaw sandbox start NAME` with no stop") {
		t.Fatalf("timed out on %s: %+v", openshell.SupportedMin, c)
	}
	// On an older gateway, a prerelease of SupportedMin included, both are
	// upgraded first; after it, the one whose provisioning timed out still
	// starts with no stop, which the upgraded gateway refuses for it.
	for _, old := range []string{"0.1.3", "0.1.5-pre.2"} {
		ta.daemon.status.Gateway.Version = old
		c := check(ta)
		if c.Status != openshell.StatusWarn || !strings.Contains(c.Detail, "where this OpenShell can neither stop nor start them") || c.Fix == nil ||
			c.Fix.Summary != "upgrade OpenShell to "+openshell.InstallerVersion+" (see Gateway), then `defenseclaw sandbox stop NAME` and `defenseclaw sandbox start NAME` for hic, "+
				"which keep the sandbox and its work; for slow wait a minute for OpenShell's cleanup, then `defenseclaw sandbox start NAME` with no stop: OpenShell "+
				openshell.SupportedMin+" refuses to stop a sandbox whose provisioning timed out" {
			t.Fatalf("errored and timed out on %s: %+v", old, c)
		}
	}
	ta.daemon.mu.Lock()
	delete(ta.daemon.sandboxes, "slow")
	ta.daemon.mu.Unlock()
	ta.daemon.status.Gateway.Version = "0.1.1"
	bad := sampleSandbox("bad")
	bad.Hooks.Unreachable, bad.Hooks.UnreachableReason = true, "OpenShell refused the hooks' connections"
	ta.daemon.add(bad)
	c := check(ta)
	if c.Status != openshell.StatusFail || !strings.Contains(c.Detail, "bad: OpenShell refused the hooks' connections") ||
		strings.Contains(c.Detail, "good") || !strings.Contains(c.Detail, "127.0.0.1:18971") || c.Fix == nil {
		t.Fatalf("unreachable: %+v", c)
	}
	// GAP-0384: a stopped sandbox keeps its last session's verdict
	// (GAP-0186), but nothing of it runs that could fail closed: it is
	// named in a warning, and the machine check does not fail.
	ta = newTestApp(t, "")
	ta.daemon.add(sampleSandbox("good"))
	silent := sampleSandbox("c7-stop")
	silent.Phase = "stopped"
	silent.Hooks.Unreachable, silent.Hooks.UnreachableReason = true, "the harness has been calling its model for 34s without a single hook request reaching DefenseClaw"
	ta.daemon.add(silent)
	if c := check(ta); c.Status != openshell.StatusWarn || !strings.Contains(c.Detail, "1 running sandbox reach") ||
		!strings.Contains(c.Detail, "c7-stop is stopped, and the hooks of its last session") || strings.Contains(c.Detail, "fails closed") || c.Fix == nil {
		t.Fatalf("stopped: %+v", c)
	}
}

// A session in a sandbox that was running leaves it running (stopping it
// killed a detached run: manual test H9), says the review may miss what
// comes later, and keeps the undo point; one it started is stopped.
func TestConnectLeavesARunningSandboxRunning(t *testing.T) {
	for _, c := range []struct {
		name, phase, state string
		rm                 bool
		stops              int
		want               []string
		detached           bool // no undo and no keep question under the run
	}{
		{name: "detached run going", phase: "ready", state: "run_started=1790000000\nrun=running\n", detached: true,
			want: []string{"Sandbox m1-b keeps running: its detached run is still going", "logs m1-b -f",
				"the detached run in m1-b is still going; review or undo once it ends"}},
		{name: "detached run going, --rm", phase: "ready", state: "run=running\n", rm: true, detached: true,
			want: []string{"m1-b is not deleted (--rm): its detached run is still going"}},
		{name: "running, no run", phase: "ready", state: "", want: []string{"Sandbox m1-b keeps running (it was running when you connected)",
			"m1-b is still running (it was running when you connected); changes it makes after this point are not in this review",
			"Keep changes?", "the undo point stays, since m1-b keeps running"}},
		{name: "stopped before the session", phase: "stopped", state: "", stops: 1,
			want: []string{"Sandbox kept (stopped) → resume: defenseclaw sandbox connect m1-b"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t, "y\n")
			sb := sampleSandbox("m1-b")
			sb.Phase, sb.Snapshot = c.phase, &sandboxapi.SnapshotInfo{Kind: "git", CreatedAt: time.Now().Add(-time.Hour)}
			ta.daemon.add(sb)
			runAnswers(ta, c.state, "")
			ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "m1-b", Rm: c.rm}))
			ta.wantCalls(t, c.stops, "POST", "m1-b/stop")
			ta.wantCalls(t, 0, "DELETE", "m1-b")
			has(t, ta.output(), c.want...)
			if c.detached && (ta.calls("POST", "m1-b/undo") != 0 || strings.Contains(ta.output(), "Keep changes?")) {
				t.Fatalf("undo was offered with a detached run going (an undo stops the sandbox under it):\n%s", ta.output())
			}
			if c.stops == 0 {
				unaccepted(t, ta, "m1-b")
			}
		})
	}
}

// `sandbox stop` on a sandbox whose detached run is still going asks first
// on a terminal; the daemon's stop marks the run interrupted and keeps its
// log on this machine, which `sandbox logs` reads once the sandbox is
// stopped (manual test M1). The CLI no longer does either itself, so a stop
// from the TUI, the macOS app or a tamper stop keeps it the same way.
// TestStopAndDeleteNameAnAttachedSession (GAP-0277, GAP-0285): stop from a
// second terminal ended an attached Claude Code session (or a connect
// --shell) at once, and delete asked without a word about it. Both name
// the attached terminal and ask, defaulting to no.
func TestStopAndDeleteNameAnAttachedSession(t *testing.T) {
	ta := newTestApp(t, "n\nn\n", sampleSandbox("box"))
	runAnswers(ta, "run=none\n", "")
	defer holdTestSession(t, ta, "box")()
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "box"}))
	ta.ok(t, ta.Delete(bg, DeleteOptions{Names: []string{"box"}}))
	if ta.calls("POST", "box/stop") != 0 || ta.calls("DELETE", "box") != 0 {
		t.Fatalf("stop %d, delete %d calls: the attached session was ended", ta.calls("POST", "box/stop"), ta.calls("DELETE", "box"))
	}
	has(t, ta.output(), "1 terminal is attached to box (a harness session or `defenseclaw sandbox connect --shell`); stopping the sandbox ends it. Stop anyway? [y/N]",
		"box keeps running", "1 terminal is attached to box (a harness session or `defenseclaw sandbox connect --shell`); deleting it ends it. Delete sandbox box")
	// --yes goes on and says so.
	ta.out.Reset()
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "box", Yes: true}))
	if ta.calls("POST", "box/stop") != 1 {
		t.Fatal("--yes did not stop")
	}
	has(t, ta.output(), "1 terminal is attached to box")
}

// TestStatusSaysTheDetachedRunFinished (GAP-0231): a finished detached run
// left its sandbox ready, holding the folder, and status said nothing of
// the run. Status says it finished and how to stop the sandbox, or that it
// is still going.
func TestStatusSaysTheDetachedRunFinished(t *testing.T) {
	ta := newTestApp(t, "", sampleSandbox("bg1"))
	runAnswers(ta, "run_started=1790000000\nrun=exited\nrun_exit=0\n", "")
	ta.ok(t, ta.Status(bg, "bg1", OutputText))
	has(t, ta.output(), "its detached run (started "+ta.clock(time.Unix(1790000000, 0))+") finished (exit status 0); `defenseclaw sandbox logs bg1` shows it.",
		"bg1 keeps running until you stop it: `defenseclaw sandbox stop bg1`", "connect normally to start a new one")
	ta.out.Reset()
	runAnswers(ta, "run_started=1790000000\nrun=running\n", "")
	ta.ok(t, ta.Status(bg, "bg1", OutputText))
	has(t, ta.output(), "is still going; `defenseclaw sandbox logs bg1` -f follows it")
}

func TestContinueAfterDetachedRunFailureNamesRecovery(t *testing.T) {
	ta := newTestApp(t, "")
	sb := sampleSandbox("box")
	s := session{app: ta.App, spec: harness.ClaudeCode, sb: &sb, harnessCode: 1, continueAfterDetached: true}
	s.printHookReach(&sb, false)
	has(t, ta.output(), "Claude Code could not continue the detached run; connect without --continue to start a new conversation")
	lacks(t, ta.output(), "the harness itself failed")
}

// TestSessionEndedBeforeAnyRequestIsNotAHookFailure pins GAP-2396: a harness
// that exited before it made one model call (the user answered No to Claude
// Code's trust question) did not have its hooks fail; nothing was blocked.
func TestSessionEndedBeforeAnyRequestIsNotAHookFailure(t *testing.T) {
	ta := newTestApp(t, "")
	sb := sampleSandbox("box")
	sb.Hooks.NoModelCall = true
	s := session{app: ta.App, spec: harness.ClaudeCode, sb: &sb}
	s.printHookReach(&sb, false)
	has(t, ta.output(), "DefenseClaw saw Claude Code make no model call, so it may have ended before it started")
	lacks(t, ta.output(), "not reaching the daemon", "every tool call is being blocked")
	if s.noHooks || s.exit(0) != nil {
		t.Fatalf("a session that did no work ended as a hook failure: noHooks=%v exit=%v", s.noHooks, s.exit(0))
	}
	// The daemon's own verdict, or a daemon that does not say, keeps the warning.
	sb.Hooks.NoModelCall = false
	s = session{app: ta.App, spec: harness.ClaudeCode, sb: &sb}
	s.printHookReach(&sb, false)
	if !s.noHooks {
		t.Fatal("without the daemon's word that no model call was made, the warning must stay")
	}
}

func TestStopWithALiveDetachedRun(t *testing.T) {
	const log = "working on it\nstill working\n"
	going := "run_started=1790000000\nrun=running\n"
	daemonKeeps := func(ta *testApp) {
		ta.daemon.stopRunLogs["box"] = &sandboxapi.RunLog{State: sandboxapi.RunInterrupted, StartedAt: time.Unix(1790000000, 0), Log: log}
	}
	t.Run("declined", func(t *testing.T) {
		ta := newTestApp(t, "n\n", sampleSandbox("box"))
		runAnswers(ta, going, log)
		ta.ok(t, ta.Stop(bg, StopOptions{Name: "box"}))
		if ta.calls("POST", "box/stop") != 0 {
			t.Fatal("the sandbox was stopped although the user kept the run going")
		}
		has(t, ta.output(), "box's detached run (started ", "Stop anyway? [y/N]", "box keeps running")
	})
	for _, c := range []struct {
		name string
		tty  bool
		yes  bool
		in   string
		asks bool
	}{{"confirmed", true, false, "y\n", true}, {"--yes", true, true, "", false}, {"no terminal", false, false, "", false}} {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t, c.in)
			ta.IO.TTY = c.tty
			ta.daemon.add(sampleSandbox("box"))
			daemonKeeps(ta)
			runAnswers(ta, going, log)
			ta.ok(t, ta.Stop(bg, StopOptions{Name: "box", Yes: c.yes}))
			if ta.calls("POST", "box/stop") != 1 {
				t.Fatal("the sandbox was not stopped")
			}
			if cmds := ta.stream.commands(); slices.ContainsFunc(cmds, func(c string) bool { return strings.Contains(c, `> "$d/latest.exit"`) }) {
				t.Fatalf("the CLI marked the run itself (the daemon's stop does): %q", cmds)
			}
			has(t, ta.output(), "is still going; stopping the sandbox ends it")
			if strings.Contains(ta.output(), "Stop anyway?") != c.asks {
				t.Fatalf("asked = %t:\n%s", !c.asks, ta.output())
			}
			// Stopped, the daemon's kept log is what `logs` shows.
			ta.out.Reset()
			ta.stream.runs = nil
			ta.ok(t, ta.Logs(bg, LogsOptions{Name: "box", Lines: 1}))
			// It says which run the log is of: the one that started then.
			has(t, ta.output(), "still working", "the log of its detached run started "+ta.clock(time.Unix(1790000000, 0))+", kept when it stopped",
				"the run did not finish")
			lacks(t, ta.output(), "working on it")
			if len(ta.stream.runs) != 0 {
				t.Fatalf("logs of a stopped sandbox ran %q in it", ta.stream.commands())
			}
			if logs := ta.daemon.callsTo("GET", sandboxapi.PathSandboxes+"/box/logs"); len(logs) != 1 || logs[0].Query != "lines=1" {
				t.Fatalf("logs calls = %+v", logs)
			}
		})
	}
}

// A stopped sandbox without a kept log says how to read its log, and shows
// the log the daemon kept when it stopped. Without the kept marker, a run
// whose process is gone reads "did not finish", not "still going".
func TestLogsOfAStoppedSandbox(t *testing.T) {
	ta := newTestApp(t, "")
	sb := sampleSandbox("box")
	sb.Phase = "stopped"
	ta.daemon.add(sb)
	wantErr(t, ta.Logs(bg, LogsOptions{Name: "box"}), "no log of a detached run was kept", "defenseclaw sandbox start box")
	ta.daemon.runLogs["box"] = &sandboxapi.RunLog{Name: "box", State: sandboxapi.RunInterrupted, KeptAt: time.Now(), Log: "newer\n"}
	ta.ok(t, ta.Logs(bg, LogsOptions{Name: "box"}))
	has(t, ta.output(), "newer", "the run did not finish")

	ta = newTestApp(t, "")
	ta.IO.TTY = false
	ta.daemon.add(sampleSandbox("box"))
	runAnswers(ta, "run_started=1790000000\nrun=interrupted\n", "partial\n")
	ta.ok(t, ta.Logs(bg, LogsOptions{Name: "box"}))
	has(t, ta.output(), "the run did not finish")
	lacks(t, ta.output(), "still going")
	// The pid check is the run-state script's; -f stops once the run is gone.
	has(t, runStateScript, `kill -0 "$rs_pid"`, "/proc/$rs_pid/cmdline", "grep -q latest.exit", "run=interrupted")
	has(t, runFollowScript, `while run_alive "$d" && [ ! -s "$d/latest.exit" ]`, `kill "$t"`)

	// GAP-0318: a stop under `logs -f` ended the follower without a word; it
	// says what stopped and how the run ended, as a later `logs` does.
	ta = newTestApp(t, "")
	ta.IO.TTY = false
	ta.daemon.add(sampleSandbox("box"))
	ta.stream.answer = func(argv []string) (int, string) {
		if cmd := sandboxCommand(argv); len(cmd) > 2 && cmd[2] == runFollowScript {
			stopped := sampleSandbox("box")
			stopped.Phase = "stopped"
			ta.daemon.add(stopped)
			ta.daemon.runLogs["box"] = &sandboxapi.RunLog{Name: "box", State: sandboxapi.RunInterrupted, KeptAt: time.Now(), Log: "partial\n"}
			return 0, "partial\n"
		}
		return 1, ""
	}
	ta.ok(t, ta.Logs(bg, LogsOptions{Name: "box", Follow: true}))
	has(t, ta.output(), "partial", "box is stopped", "kept the log of its detached run", "the run did not finish")
}

// A detached Claude Code run streams its events, which `logs` renders; a
// user's own --output-format wins.
func TestDetachedClaudeStreamsAndLogsRenderIt(t *testing.T) {
	for _, c := range []struct {
		spec       *harness.Spec
		args, want []string
	}{
		{harness.ClaudeCode, []string{"--model", "sonnet"}, []string{"--model", "sonnet", "--output-format", "stream-json", "--verbose"}},
		{harness.ClaudeCode, []string{"--output-format=json"}, []string{"--output-format=json"}},
		{harness.Codex, []string{"exec", "x"}, []string{"exec", "x"}},
	} {
		if got := streamingArgs(c.spec, c.args); !slices.Equal(got, c.want) {
			t.Fatalf("streamingArgs(%q) = %q", c.args, got)
		}
	}
	events := strings.Join([]string{
		`{"type":"system","subtype":"init","model":"claude-sonnet-4-5","tools":["Bash"]}`,
		`{"type":"assistant","message":{"content":[{"type":"text","text":"Looking at the tests."},{"type":"tool_use","name":"Bash","input":{"command":"go test ./..."}}]}}`,
		`{"type":"user","message":{"content":[{"type":"tool_result","is_error":true,"content":"blocked by DefenseClaw: DCBLOCK"}]}}`,
		`{"type":"user","message":{"content":[{"type":"tool_result","content":"ok"}]}}`,
		`{"type":"stream_event","event":{}}`,
		`plain launcher line`,
		`{"type":"result","subtype":"success","is_error":false,"num_turns":3,"duration_ms":65000,"result":"Fixed."}`,
		`{"type":"unknown_kind"}`,
	}, "\n") + "\n"
	ta := newTestApp(t, "")
	r := &streamRenderer{w: ta.out}
	// Split mid-line: the renderer waits for whole lines.
	_, _ = r.Write([]byte(events[:37]))
	_, _ = r.Write([]byte(events[37:]))
	_ = r.Flush()
	want := strings.Join([]string{
		"● session started (claude-sonnet-4-5)",
		"Looking at the tests.",
		"→ Bash: go test ./...",
		"  ✗ blocked by DefenseClaw: DCBLOCK",
		"plain launcher line",
		"● finished after 3 turns, 1m",
		`{"type":"unknown_kind"}`,
	}, "\n") + "\n"
	if got := ta.output(); got != want {
		t.Fatalf("rendered:\n%s\nwant:\n%s", got, want)
	}
}

// Resuming after a session whose changes nobody kept (a detached run, a
// terminal-less end) keeps its undo point, so `undo` still reverts them:
// the daemon decides, and the banner says what it did. Once the user keeps
// the changes at the end of a session, the next connect asks for a new
// snapshot (manual test M2).
func TestResumeKeepsAnUnacceptedUndoPoint(t *testing.T) {
	ta := newTestApp(t, "y\ny\n")
	sb := sampleSandbox("m1-a")
	sb.Phase = "stopped"
	earlier := time.Date(2026, 9, 27, 9, 30, 0, 0, time.UTC)
	sb.Snapshot = &sandboxapi.SnapshotInfo{Kind: "git", CreatedAt: earlier}
	sb.Workspace = &sandboxapi.WorkspaceSummary{Project: "~/proj → /work/proj (live)"}
	ta.daemon.add(sb)
	ta.daemon.pendingChanges = true
	ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "m1-a"}))
	if starts := ta.bodies("POST", "m1-a/start"); len(starts) != 1 || strings.Contains(starts[0], "snapshot") {
		t.Fatalf("start = %q; the daemon decides about an unaccepted undo point", starts)
	}
	has(t, ta.output(), "kept the undo point from "+ta.clock(earlier),
		"undo point from "+ta.clock(earlier)+" kept → `defenseclaw sandbox undo m1-a` reverts every session since")
	lacks(t, ta.output(), "undo point taken")
	// The user kept the changes, which the daemon records against the undo
	// point they were reviewed against: its next start takes a new one.
	if accepts := ta.bodies("POST", "m1-a/accept"); len(accepts) != 1 || !strings.Contains(accepts[0], `"snapshot_created_at":"2026-09-27T09:30:00Z"`) {
		t.Fatalf("accepts = %q", accepts)
	}
	ta.out.Reset()
	ta.daemon.edit("m1-a", func(sb *sandboxapi.Sandbox) { sb.Phase = "stopped" })
	ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "m1-a"}))
	if starts := ta.bodies("POST", "m1-a/start"); len(starts) != 2 || strings.Contains(starts[1], "snapshot") {
		t.Fatalf("start after keeping = %q", starts)
	}
	has(t, ta.output(), "undo point taken → `defenseclaw sandbox undo m1-a` restores it")
	lacks(t, ta.output(), "kept the undo point")
}

// `start` takes a fresh snapshot when nothing is on top of the last one;
// over changes nobody kept, the daemon keeps the undo point, and the start
// says so once and names --new-snapshot (manual R2-13), which accepts them.
func TestStartTakesAFreshSnapshotWhenNothingIsOnTop(t *testing.T) {
	ta := newTestApp(t, "")
	ta.IO.TTY = false
	sb := sampleSandbox("box")
	sb.Phase = "stopped"
	sb.Snapshot = &sandboxapi.SnapshotInfo{Kind: "git", CreatedAt: time.Now().Add(-time.Hour)}
	for i, c := range []struct {
		pending bool
		opts    StartOptions
		fresh   bool
		want    []string
		not     string
	}{
		{false, StartOptions{}, false, []string{"undo point taken → `defenseclaw sandbox undo box` restores it"}, "kept the undo point"},
		{true, StartOptions{}, false, []string{"kept the undo point from ", "`defenseclaw sandbox undo box` still reverts them",
			"`defenseclaw sandbox start box --new-snapshot`"}, "reverts every session since"},
		{true, StartOptions{NewSnapshot: true}, true, []string{"undo point taken"}, "kept the undo point"},
	} {
		ta.out.Reset()
		ta.daemon.add(sb)
		ta.daemon.pendingChanges = c.pending
		ta.ok(t, ta.Start(bg, "box", c.opts))
		starts := ta.bodies("POST", "box/start")
		if len(starts) != i+1 || strings.Contains(starts[i], `"new_snapshot":true`) != c.fresh || (!c.fresh && strings.Contains(starts[i], "snapshot")) {
			t.Fatalf("start %d = %q", i, starts)
		}
		has(t, ta.output(), c.want...)
		lacks(t, ta.output(), c.not)
	}
}

// A headless session in an existing sandbox runs without a terminal:
// `connect NAME --prompt TEXT` or the harness's own print flag (manual
// test M6).
func TestConnectRunsOnePromptHeadless(t *testing.T) {
	for _, c := range []struct {
		name string
		opts ConnectOptions
	}{
		{"--prompt", ConnectOptions{Name: "m1-a", Prompt: "add the tests"}},
		{"print flag", ConnectOptions{Name: "m1-a", Args: []string{"-p", "add the tests"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ta := newTestApp(t, "")
			ta.IO.TTY = false
			sb := sampleSandbox("m1-a")
			sb.Phase = "stopped"
			ta.daemon.add(sb)
			ta.ok(t, ta.Connect(bg, c.opts))
			if len(ta.term.runs) != 0 {
				t.Fatal("a headless connect took the terminal")
			}
			if !slices.ContainsFunc(ta.stream.runs, func(argv []string) bool {
				cmd := sandboxCommand(argv)
				return len(cmd) >= 2 && cmd[0] == harness.ClaudeCodeLauncherPath && slices.Equal(cmd[len(cmd)-2:], []string{"-p", "add the tests"})
			}) {
				t.Fatalf("stream runs = %q", ta.stream.commands())
			}
			ta.wantCalls(t, 1, "POST", "m1-a/stop")
			has(t, ta.output(), "resume: defenseclaw sandbox connect m1-a --prompt TEXT")
		})
	}
	ta := newTestApp(t, "")
	ta.IO.TTY = false
	ta.daemon.add(sampleSandbox("m1-a"))
	wantErr(t, ta.Connect(bg, ConnectOptions{Name: "m1-a"}), "pass --prompt TEXT")
	wantErr(t, ta.Connect(bg, ConnectOptions{Name: "m1-a", Shell: true}), "defenseclaw sandbox exec m1-a -- COMMAND")
}

// A connect that started the sandbox for a session that never began (the
// probe failed) stops it again.
func TestConnectStopsWhatItStartedWhenTheSessionFails(t *testing.T) {
	ta := newTestApp(t, "")
	sb := sampleSandbox("m1-a")
	sb.Phase = "stopped"
	ta.daemon.add(sb)
	ta.stream.answer = func(argv []string) (int, string) {
		if cmd := sandboxCommand(argv); len(cmd) == 1 && cmd[0] == "true" {
			return 1, "no answer"
		}
		return 0, ""
	}
	wantErr(t, ta.Connect(bg, ConnectOptions{Name: "m1-a"}), "does not answer")
	ta.wantCalls(t, 1, "POST", "m1-a/stop")
}

// A resumed sandbox keeps the credential bindings and host ports it was
// created with. The offer names those this run did not ask for and
// defaults to a new sandbox; the banner and the status show the sandbox's
// own, whatever this invocation passed.
func TestResumeNamesTheGrantsItKeeps(t *testing.T) {
	existing := func(ta *testApp) {
		sb := folderSandbox(ta, "stopped")
		sb.HostPorts = []int{5432}
		sb.Credentials = []sandboxapi.CredentialGrant{{Name: "STRIPE_API_KEY", Host: "api.stripe.com", Port: 443},
			{Name: "GH_TOKEN", Host: "api.github.com", Port: 443}, {Name: "GITHUB_TOKEN", Host: "api.github.com", Port: 443}}
		ta.daemon.add(sb)
		noChanges(ta)
	}
	// No to the resume (the default), a copy for the folder the old sandbox
	// still mounts live, and skip bringing the copy's changes back.
	ta := newTestApp(t, "\n\ns\n")
	existing(ta)
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	has(t, ta.output(), "It keeps grants this run did not ask for: --credential STRIPE_API_KEY → api.stripe.com, --github-write "+
		"(the GitHub token for api.github.com), --host-port 5432. Resume it anyway? [y/N]")
	if n := ta.calls("POST", "proj-0a1b/start"); n != 0 {
		t.Fatal("the default resumed the sandbox")
	}
	// Asked for, a grant is not named; resumed, the banner shows the
	// sandbox's own grants.
	ta = newTestApp(t, "y\ny\n")
	ta.env["STRIPE_API_KEY"] = "stripe-test-value"
	existing(ta)
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", GitHubWrite: true, HostPorts: []int{5432}}))
	has(t, ta.output(), "It keeps grants this run did not ask for: --credential STRIPE_API_KEY → api.stripe.com. Resume it anyway?",
		"Secret    STRIPE_API_KEY → api.stripe.com only", "Secret    GH_TOKEN/GITHUB_TOKEN → api.github.com only", "Host      localhost:5432")
	lacks(t, ta.output(), "--github-write", "ignores")
	ta.ok(t, ta.fresh().Status(bg, "proj-0a1b", OutputText))
	has(t, ta.output(), "Secret        STRIPE_API_KEY → api.stripe.com only", "Host ports    localhost:5432")
}

// The offer to resume names the flags a resume would ignore and defaults to
// a new sandbox; resuming anyway says what was left out. A headless run is
// offered the folder's sandbox too (`claude -p` created one every time).
func TestRunResumeNamesTheFlagsItIgnores(t *testing.T) {
	opts := RunOptions{Harness: "claude", Safe: true, Pack: "open", Credentials: []string{"STRIPE_API_KEY=api.stripe.com"}}
	existing := func(input string) *testApp {
		ta := newTestApp(t, input)
		ta.env["STRIPE_API_KEY"] = "stripe-test-value"
		ta.daemon.add(folderSandbox(ta, "stopped"))
		noChanges(ta)
		return ta
	}
	// No to the resume, the default (a copy) for the folder the old sandbox
	// still mounts live, and skip bringing the copy's changes back.
	ta := existing("\n\ns\n")
	ta.ok(t, ta.Run(bg, opts))
	has(t, ta.output(), "Resuming it keeps its own settings and ignores --safe, --credential, which only a new sandbox takes (", ". Resume it anyway? [y/N]")
	if req := createRequest(t, ta.daemon); !req.Safe || len(req.Credentials) != 1 || ta.calls("POST", "proj-0a1b/start") != 0 {
		t.Fatalf("the default must start a new sandbox with the flags: %+v", req)
	}
	ta = existing("y\ny\n")
	ta.ok(t, ta.Run(bg, opts))
	if n := ta.creates(); n != 0 {
		t.Fatal("resuming anyway created a sandbox")
	}
	has(t, ta.output(), "resuming proj-0a1b without --safe, --credential (they apply to a new sandbox: run with --new --copy, "+
		"or delete proj-0a1b first (`defenseclaw sandbox delete proj-0a1b`))")
	// Flags the sandbox already matches ask nothing new.
	if got := resumeIgnores(RunOptions{Pack: "open", Profile: "open", LLM: LLMAuto}, &sandboxapi.Sandbox{Pack: "open", Profile: "open"}, nil); len(got) != 0 {
		t.Fatalf("resumeIgnores = %v", got)
	}
	ta = existing("y\n")
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Prompt: "next step"}))
	if n := ta.creates(); n != 0 || !slices.ContainsFunc(ta.stream.runs, func(argv []string) bool {
		cmd := sandboxCommand(argv)
		return len(cmd) > 1 && cmd[0] == harness.ClaudeCodeLauncherPath && slices.Contains(cmd, "next step")
	}) {
		t.Fatalf("a headless run did not resume (creates %d): %q", n, ta.stream.commands())
	}
}

// Manual R2-110: the run's command typed again in the folder its kept
// sandbox holds is a resume with nothing ignored, so the default answer
// (Enter) resumes it; different values are still named.
func TestRunAgainResumesWithTheSameFlags(t *testing.T) {
	ta := newTestApp(t, "\n")
	ta.env["ANTHROPIC_API_KEY"] = "sk-mock"
	noChanges(ta)
	run := RunOptions{Harness: "claude", LLM: "none", Credentials: []string{"ANTHROPIC_API_KEY=host.openshell.internal:38121"},
		Env: []string{"ANTHROPIC_BASE_URL=http://host.openshell.internal:38121"}, Args: []string{"--model", "mock"}}
	ta.ok(t, ta.Run(bg, run))
	ta.ok(t, ta.fresh().Run(bg, run))
	has(t, ta.output(), "already holds this folder. Resume it? [Y/n]")
	lacks(t, ta.output(), "ignores")
	if creates, starts := ta.creates(), ta.calls("POST", sbName+"/start"); creates != 1 || starts != 1 {
		t.Fatalf("creates = %d, starts = %d; want the second run to resume", creates, starts)
	}
	rec := ta.runLaunchOf(ta.mustGet(t, sbName))
	if rec == nil {
		t.Fatal("the run was not remembered")
	}
	other := run
	other.Env, other.Credentials = []string{"ANTHROPIC_BASE_URL=http://elsewhere"}, []string{"ANTHROPIC_API_KEY=api.anthropic.com"}
	if got := resumeIgnores(other, ta.mustGet(t, sbName), rec); !slices.Equal(got, []string{"--credential", "--env"}) {
		t.Fatalf("resumeIgnores = %q", got)
	}
}

// A repository policy that changed since the folder's sandbox was created
// turns the resume default to a new sandbox (a resume keeps the copy the
// sandbox's run read), and the new sandbox's copy holds back what it masks.
// A copy-mode sandbox's refresh and pull use the copy its run read: its
// masks and review globs.
func TestRunWithAChangedRepoPolicy(t *testing.T) {
	content := []byte("version: 1\nworkspace: {mode: copy, masks: [\"config/*.secret\"], review: [\"scripts/**\"]}\n")
	rp, err := packs.ParseRepoPolicy(content, packs.RepoPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	wire := &sandboxapi.RepoPolicy{Path: rp.Source, Digest: rp.Digest, Tightened: []string{"workdir.mode", "workspace.masks"}, Content: content}

	ta := newTestApp(t, "\ns\n")
	noChanges(ta)
	ta.daemon.add(folderSandbox(ta, "stopped")) // a live mount, created before the file
	ta.daemon.onExplain = func(req sandboxapi.ExplainRequest, ex *sandboxapi.Explain) {
		if req.Sandbox == "" { // a new run in the folder reads the file
			ex.RepoPolicy = wire
			ex.Settings = []sandboxapi.Setting{{Key: "workdir.mode", Value: "copy", Source: "repo", Origin: packs.RepoPolicyConstraint, Requested: "mount"}}
		}
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	has(t, ta.output(), "ignores the changed repository policy .defenseclaw/sandbox.yaml, which only a new sandbox takes (", "). Resume it anyway? [y/N]")
	if req := createRequest(t, ta.daemon); req.RepoPolicyDigest != rp.Digest || !req.Copy || ta.calls("POST", "proj-0a1b/start") != 0 {
		t.Fatalf("the default must create a sandbox on a copy with the new policy: %+v", req)
	}
	if len(ta.copy.staged) != 1 || !slices.Contains(ta.copy.staged[0].Masks, "config/*.secret") {
		t.Fatalf("the staged copy does not mask what the repository policy masks: %+v", ta.copy.staged)
	}

	ta = newTestApp(t, "s\n", copySandbox("copybox"))
	ta.daemon.onExplain = func(req sandboxapi.ExplainRequest, ex *sandboxapi.Explain) {
		if req.Sandbox == "copybox" {
			ex.RepoPolicy = wire
		}
	}
	ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "copybox", Refresh: true}))
	if len(ta.copy.refreshed) != 1 || !slices.Contains(ta.copy.refreshed[0].Stage.Masks, "config/*.secret") {
		t.Fatalf("the refreshed copy does not mask what the repository policy masks: %+v", ta.copy.refreshed)
	}
	if len(ta.copy.pulled) == 0 || !slices.Contains(ta.copy.pulled[0].SensitiveGlobs, "scripts/**") {
		t.Fatalf("the pull does not review what the repository policy asks: %+v", ta.copy.pulled)
	}
}

// TestRefreshNamesAWayOn (GAP-0106): `connect NAME --refresh` over a pull
// that was not applied said "apply it, or refresh with --force to discard
// it", and connect has no --force. The refusal names the pull commands.
func TestRefreshNamesAWayOn(t *testing.T) {
	ta := newTestApp(t, "", copySandbox("copybox"))
	ta.copy.refreshErr = fmt.Errorf("%w, and a refresh would discard it (sandbox copybox)", workspace.ErrUnappliedPull)
	err := ta.Connect(bg, ConnectOptions{Name: "copybox", Refresh: true})
	if err == nil || !strings.Contains(err.Error(), "bring the work back first (`defenseclaw sandbox pull copybox --apply`, --branch or --patch-out FILE)") ||
		strings.Contains(err.Error(), "--force") {
		t.Fatalf("Connect = %v", err)
	}
	// GAP-0131: work never pulled read "refresh the copy: the sandbox has
	// changes that were not pulled: pull or discard them first (sandbox
	// copybox); bring the work back first (...)": twice, and a discard no
	// command offers. It is one sentence now.
	ta = newTestApp(t, "", copySandbox("copybox"))
	ta.copy.refreshErr = fmt.Errorf("%w, and a refresh would discard them (sandbox copybox)", workspace.ErrUnpulledChanges)
	err = ta.Connect(bg, ConnectOptions{Name: "copybox", Refresh: true})
	if want := "copybox has work that was not pulled: bring it back with `defenseclaw sandbox pull copybox --apply` (or --branch, " +
		"or --patch-out FILE) and confirm the project, branch or patch file contains it before refreshing, or connect without --refresh to go on with the copy as it is"; err == nil || err.Error() != want {
		t.Fatalf("Connect = %v, want %q", err, want)
	}
}

// Manual R2-101: a stopped sandbox the policy would not start is not
// offered for resume; status and connect say to delete it and run again.
func TestOutOfPolicySandboxIsNotOfferedForResume(t *testing.T) {
	ta := newTestApp(t, "s\n")
	ta.daemon.explain.Settings[0] = sandboxapi.Setting{Key: "workdir.mode", Value: "copy", Source: "admin", Origin: "openshell.admin.required_pack"}
	old := sampleSandbox("r2f-b")
	old.Phase, old.Project, old.CreatedAt = "stopped", ta.project, time.Now()
	ta.daemon.add(old)
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	has(t, ta.output(), "Sandbox r2f-b (stopped, mount) holds this folder but cannot start under the current policy (it mounts the folder live, "+
		"and your organization now runs it on a copy (openshell.admin.required_pack)); `defenseclaw sandbox delete r2f-b` removes it.")
	lacks(t, ta.output(), "Resume it")
	ta.ok(t, ta.fresh().Status(bg, "r2f-b", OutputText))
	has(t, ta.output(), "r2f-b cannot start under the current policy", "`defenseclaw sandbox delete r2f-b`")
	ta.daemon.errors["POST /api/v1/sandbox/sandboxes/r2f-b/start"] = &sandboxapi.Error{Code: sandboxapi.CodeAdminViolation, Message: sandboxapi.AdminMessage,
		Violation: &sandboxapi.Violation{Key: "workdir.mode", Admin: true, Fatal: true, Constraint: "openshell.admin.required_pack",
			Detail: "the required strict sandbox pack works on a copy of the project; host folders are not mounted"}}
	err := ta.Connect(bg, ConnectOptions{Name: "r2f-b"})
	if err == nil || !strings.HasSuffix(err.Error(), "; delete it (`defenseclaw sandbox delete r2f-b`) and run it again") {
		t.Fatalf("Connect = %v", err)
	}
}

// The run's harness options are the ones a later session passes again: a
// prompt is not, nor anything after one, nor a one-prompt run's arguments.
// A later session passes them first, then its own; the run's command typed
// again is not doubled.
func TestLaunchOptionsKeepOptionsNotPrompts(t *testing.T) {
	claude, codex := harnessSpec(t, "claudecode"), harnessSpec(t, "codex")
	for _, c := range []struct {
		name string
		spec *harness.Spec
		args []string
		want []string
	}{
		{"codex overrides", codex, []string{"-c", "openai_base_url=http://host.openshell.internal:38221/v1", "-m", "mock-model"},
			[]string{"-c", "openai_base_url=http://host.openshell.internal:38221/v1", "-m", "mock-model"}},
		{"a trailing prompt", claude, []string{"--model", "sonnet", "fix the failing tests"}, []string{"--model", "sonnet"}},
		{"a prompt after a switch", claude, []string{"--verbose", "fix the failing tests"}, []string{"--verbose"}},
		{"an option with its value", claude, []string{"--model=sonnet", "--verbose"}, []string{"--model=sonnet", "--verbose"}},
		{"a prompt first", claude, []string{"fix it", "--model", "sonnet"}, nil},
		{"a subcommand", codex, []string{"resume", "--last"}, nil},
		{"print mode", claude, []string{"-p", "fix it", "--model", "sonnet"}, nil},
		{"after --", claude, []string{"--model", "sonnet", "--", "-x"}, []string{"--model", "sonnet"}},
	} {
		if got := launchOptions(c.spec, c.args); !slices.Equal(got, c.want) {
			t.Errorf("%s: launchOptions(%q) = %q, want %q", c.name, c.args, got, c.want)
		}
	}
	stored := []string{"-m", "mock-model"}
	for _, c := range []struct{ stored, given, want []string }{
		{stored, nil, stored},
		{stored, []string{"resume", "01a0e644"}, []string{"-m", "mock-model", "resume", "01a0e644"}},
		{stored, []string{"-m", "mock-model", "resume", "01a0e644"}, []string{"-m", "mock-model", "resume", "01a0e644"}},
		{nil, []string{"--continue"}, []string{"--continue"}},
	} {
		if got := sessionArgs(c.stored, c.given); !slices.Equal(got, c.want) {
			t.Errorf("sessionArgs(%q, %q) = %q, want %q", c.stored, c.given, got, c.want)
		}
	}
}

// An option the harness's option table does not know, followed by a word
// with a space, ends the record: a later session passes the harness the
// option without the word and none of the options after it, which is what
// `sandbox run` warns about. The word may have been a prompt instead (the
// case named for it), and nothing available here tells the two apart. An
// option the table knows keeps its value, or keeps no word (#1074).
func TestLaunchOptionsSplitReportsAnUnkeptValue(t *testing.T) {
	claude, codex := harnessSpec(t, "claudecode"), harnessSpec(t, "codex")
	for _, c := range []struct {
		name       string
		spec       *harness.Spec
		args       []string
		wantKept   []string
		wantUnkept string
		wantLater  []string
	}{
		{"a spaced value", claude, []string{"--append-system-prompt", "be brief"},
			[]string{"--append-system-prompt", "be brief"}, "", nil},
		{"the value attached", claude, []string{"--append-system-prompt=be brief"},
			[]string{"--append-system-prompt=be brief"}, "", nil},
		{"a one-word value", claude, []string{"--model", "sonnet"},
			[]string{"--model", "sonnet"}, "", nil},
		{"a spaced value before more options", claude, []string{"--append-system-prompt", "be brief", "--model", "sonnet", "--effort=high"},
			[]string{"--append-system-prompt", "be brief", "--model", "sonnet", "--effort=high"}, "", nil},
		{"a prompt after a switch, which keeps the option alone", claude, []string{"--verbose", "fix the failing tests"},
			[]string{"--verbose"}, "", nil},
		{"print mode records nothing", claude, []string{"-p", "fix it", "--model", "sonnet"}, nil, "", nil},
		{"a spaced codex value", codex, []string{"-m", "glm 5.3"},
			[]string{"-m", "glm 5.3"}, "", nil},
		{"an option the table does not know", claude, []string{"--some-new-option", "be brief", "--model", "sonnet"},
			[]string{"--some-new-option"}, "--some-new-option", []string{"--model"}},
	} {
		kept, unkept, later := launchOptionsSplit(c.spec, c.args)
		if !slices.Equal(kept, c.wantKept) || unkept != c.wantUnkept || !slices.Equal(later, c.wantLater) {
			t.Errorf("%s: launchOptionsSplit(%q) = %q, %q, %q, want %q, %q, %q",
				c.name, c.args, kept, unkept, later, c.wantKept, c.wantUnkept, c.wantLater)
		}
	}
}

// A prompt after a switch as the last word is recorded right, so the run
// notes it in one line rather than warning; a spaced word before more
// options still warns, naming them (GAP-0006).
func TestWarnUnkeptOptionValueNotesATrailingPrompt(t *testing.T) {
	claude := harnessSpec(t, "claudecode")
	ta := newTestApp(t, "")
	ta.warnUnkeptOptionValue(claude, []string{"--some-new-switch", "fix the tests"})
	has(t, ta.output(), "passes --some-new-switch without the last word")
	lacks(t, ta.output(), "⚠", "fail to start")
	ta = newTestApp(t, "")
	ta.warnUnkeptOptionValue(claude, []string{"--some-new-switch", "fix the tests", "--model", "haiku"})
	has(t, ta.output(), "⚠", "leaves out --model")
	// An option the table knows says nothing: its value is recorded, or a
	// switch is recorded without the prompt after it (#1074).
	for _, args := range [][]string{{"--verbose", "fix the tests", "--model", "haiku"}, {"--append-system-prompt", "be brief", "--model", "haiku"}} {
		ta = newTestApp(t, "")
		ta.warnUnkeptOptionValue(claude, args)
		lacks(t, ta.output(), "without the last word", "leaves out")
	}
}

// Certification OG-M1: a first word that is not an option is a prompt or a
// one-off subcommand for most harnesses, but launch configuration for
// `-- <agent path> --model <m>` kept nothing). Every harness that takes
// such a word is here.
func TestLaunchOptionsKeepALeadingLaunchOperand(t *testing.T) {
	for _, c := range []struct {
		harness string
		args    []string
		want    []string
	}{
		// either side, and no prompt word: everything is kept, in order.
		// OpenCode's project directory, when it reads as a path.
		{"opencode", []string{"./web", "-m", "anthropic/claude-sonnet-5"}, []string{"./web", "-m", "anthropic/claude-sonnet-5"}},
		{"opencode", []string{"-m", "anthropic/claude-sonnet-5", "."}, []string{"-m", "anthropic/claude-sonnet-5", "."}},
		{"opencode", []string{"session", "list"}, nil},
		{"opencode", []string{"run", "fix it"}, nil},
		// Hermes's chat is the interactive session a bare hermes starts.
		{"hermes", []string{"chat", "-m", "gpt-5-mini", "--provider", "defenseclaw"}, []string{"chat", "-m", "gpt-5-mini", "--provider", "defenseclaw"}},
		{"hermes", []string{"sessions", "list"}, nil},
		// A prompt word, or a subcommand of its own.
		{"claudecode", []string{"fix it", "--model", "sonnet"}, nil},
		{"cursor", []string{"fix it", "--model", "gpt-5"}, nil},
		{"kiro", []string{"fix it", "--model", "claude-sonnet-4"}, nil},
		{"codex", []string{"fix it", "-m", "mock-model"}, nil},
		{"amp", []string{"threads", "continue", "T-1"}, nil},
		{"devin", []string{"src", "--model", "swe-1"}, nil},
	} {
		if got := launchOptions(harnessSpec(t, c.harness), c.args); !slices.Equal(got, c.want) {
			t.Errorf("%s: launchOptions(%q) = %q, want %q", c.harness, c.args, got, c.want)
		}
	}
}

// Manual R2-21 and R2-7: `connect` after a run gives the harness the run's
// options again (a Codex endpoint override), before the ones given now,
// and its banner has the run's Model and Secret lines.
func TestConnectPassesTheRunsOptionsAndBanner(t *testing.T) {
	ta := newTestApp(t, "")
	ta.env["OPENAI_API_KEY"] = "sk-mock"
	noChanges(ta)
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "codex", Name: "r2b-y", LLM: "none", Credentials: []string{"OPENAI_API_KEY=host.openshell.internal:38221"},
		Args: []string{"-c", "openai_base_url=http://host.openshell.internal:38221/v1", "-m", "mock-model"}}))
	ta.out.Reset()
	ta.term.runs = nil
	ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "r2b-y", Args: []string{"resume", "01a0e644"}}))
	if len(ta.term.runs) != 1 {
		t.Fatalf("terminal runs = %q", ta.term.runs)
	}
	has(t, strings.Join(ta.term.runs[0], " "), "-c openai_base_url=http://host.openshell.internal:38221/v1 -m mock-model resume 01a0e644")
	has(t, ta.output(), "Model     mock-model", "OPENAI_API_KEY comes from --credential", "Secret    OPENAI_API_KEY → host.openshell.internal:38221 only")
}

// PR 1022 live retest N4: with openshell.egress.block_large_uploads on, the
// run banner said only "network: open + blocklist". Its Uploads line names
// what the block cuts, from the policy the sandbox runs under, on a run and
// on a connect; the organization's block says whose it is.
//
// The block only reports an upload to a host the user unblocked or an allow
// list names (egress.exemptFromUploadBlock): the line said every first
// upload over the threshold is cut, with files.example.net on
// openshell.egress.allow (PR 1022 review of N4).
func TestBannerNamesTheLargeUploadBlock(t *testing.T) {
	const cut = "Uploads   an upload of more than 1 MiB to a host the sandbox has not contacted before is cut, except to "
	policy := func(source string, extra ...sandboxapi.Setting) func(sandboxapi.ExplainRequest, *sandboxapi.Explain) {
		return func(_ sandboxapi.ExplainRequest, ex *sandboxapi.Explain) {
			ex.Settings = append(ex.Settings, sandboxapi.Setting{Key: "egress.large_upload_mb", Value: "1", Source: "user"},
				sandboxapi.Setting{Key: "egress.block_large_uploads", Value: "true", Source: source})
			ex.Settings = append(ex.Settings, extra...)
		}
	}
	ta := newTestApp(t, "")
	noChanges(ta)
	ta.daemon.onExplain = policy("user", sandboxapi.Setting{Key: "egress.allow", Value: "files.example.net", Source: "user"},
		sandboxapi.Setting{Key: "egress.allow_only", Value: "(none)", Source: "admin"})
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	// The exemptions are the user's own: a built-in pack's curated allow
	// entries come from a feed, which the block cuts (PR 1022 final
	// review), and the organization may turn the user's off.
	has(t, ta.output(), "network: open + blocklist\n", cut+"hosts you allowed or unblocked, where your organization lets you (the large-upload block)\n")

	ta = newTestApp(t, "")
	noChanges(ta)
	ta.daemon.add(sampleSandbox("box"))
	var asked []string
	ta.daemon.onExplain = func(req sandboxapi.ExplainRequest, ex *sandboxapi.Explain) {
		asked = append(asked, req.Sandbox)
		policy("admin", sandboxapi.Setting{Key: "egress.allow_only", Value: "files.example.net, *.corp.example", Source: "admin"})(req, ex)
	}
	ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "box"}))
	// With the organization's allowed list, every host the sandbox reaches
	// is on it and exempt: nothing is cut.
	has(t, ta.output(), "Uploads   an upload of more than 1 MiB is reported, not cut: every host this sandbox may reach is on your "+
		"organization's allowed list, which your organization's large-upload block exempts\n")
	if !slices.Equal(asked, []string{"box"}) {
		t.Fatalf("explained %q, want the connected sandbox's policy", asked)
	}

	// Off (the default), there is no line.
	ta = newTestApp(t, "")
	noChanges(ta)
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude"}))
	lacks(t, ta.output(), "Uploads ")
}

// The connect banner of a sandbox the CLI remembers nothing of keeps its
// Model line, named by the variable its credential came from, not the
// provider profile's id (manual R2-7, L10).
func TestConnectBannerNamesTheModelVariable(t *testing.T) {
	for _, c := range []struct {
		profile, region, want string
	}{
		{profiles.AnthropicID, "", "Model     ANTHROPIC_API_KEY → api.anthropic.com only (the sandbox sees a placeholder)"},
		{profiles.ClaudeBedrockMantleID, "us-east-1",
			"Model     anthropic.claude-sonnet-5 (the default; -- --model MODEL picks another) · AWS_BEARER_TOKEN_BEDROCK → "},
	} {
		ta := newTestApp(t, "")
		sb := sampleSandbox("box")
		sb.Launch.CredentialProfile, sb.Launch.BedrockRegion = c.profile, c.region
		ta.daemon.add(sb)
		ta.ok(t, ta.Connect(bg, ConnectOptions{Name: "box"}))
		has(t, ta.output(), c.want)
		lacks(t, ta.output(), strings.TrimPrefix(c.profile, "defenseclaw-")+" credential")
	}
}

// The record belongs to the sandbox that was created: a later sandbox of
// the same name does not inherit it, and it keeps no secret value.
func TestRunLaunchIsTiedToTheSandbox(t *testing.T) {
	ta := newTestApp(t, "")
	sb := sampleSandbox("box")
	ta.saveRunLaunch(&sb, newRunLaunch(&sb, harnessSpec(t, "claudecode"), RunOptions{Env: []string{"DB_URL=postgres://u:hunter2@db"},
		Credentials: []string{"K=api.x.com"}}, llmChoice{Note: "K comes from --credential"}))
	if got := ta.runLaunchOf(&sb); got == nil || !slices.Equal(got.EnvNames, []string{"DB_URL"}) || got.ModelNote != "K comes from --credential" {
		t.Fatalf("record = %+v", got)
	}
	dir, _ := ta.cliStateDir("box")
	if data, err := os.ReadFile(filepath.Join(dir, runLaunchFile)); err != nil || strings.Contains(string(data), "hunter2") {
		t.Fatalf("record on disk = %s, %v", data, err)
	}
	other := sb
	other.ID = "sb-another"
	if ta.runLaunchOf(&other) != nil {
		t.Fatal("a later sandbox of the name inherited the record")
	}
}

// A session after an apply compares with what the apply brought: with
// nothing new it asks nothing and says so, and `delete` of the sandbox it
// stopped does not warn about unpulled work; the same after an apply at
// the session's end (cert hermes:HERMES-5, hermes:HERMES-6,
func TestCopySessionAfterAnApply(t *testing.T) {
	ta := newTestApp(t, "")
	ta.env["ANTHROPIC_API_KEY"] = "sk-mock"
	ta.copy.pull = &workspace.PullResult{Name: "copybox", Project: ta.project, Effective: strings.Repeat("e", 40), Since: strings.Repeat("d", 40)}
	ta.copy.pendingStopped = map[string]workspace.CopyWork{"copybox": workspace.CopyWorkUnknown}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Copy: true, Name: "copybox"}))
	has(t, ta.output(), "0 files changed (+0 −0) since the last apply", "nothing new since the last apply to ~/proj")
	lacks(t, ta.output(), "Bring the changes back?", "Bring them back anyway?", "the sandbox changed nothing", "has the sandbox's changes")
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"copybox"}, Yes: true}))
	lacks(t, ta.output(), "may hold work")

	// Applied at the session's end: nothing is left to bring back either.
	ta = newTestApp(t, "a\n")
	ta.env["ANTHROPIC_API_KEY"] = "sk-mock"
	ta.copy.pendingStopped = map[string]workspace.CopyWork{"copybox": workspace.CopyWorkUnknown}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Copy: true, Name: "copybox"}))
	has(t, ta.output(), "applied 1 change to ~/proj")
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"copybox"}, Yes: true}))
	lacks(t, ta.output(), "may hold work")
}

// `sandbox pull` and a session's end ask the same question before bringing
// back changes that can run code on this machine (cert
// it leaves and exits 1.
func TestPullAsksLikeTheSessionEnd(t *testing.T) {
	ta := newTestApp(t, "n\n")
	sb := copySandbox("copybox")
	sb.Phase = "ready"
	ta.daemon.add(sb)
	ta.copy.pull = &workspace.PullResult{Name: "copybox", Project: ta.project, Effective: strings.Repeat("e", 40),
		Changes: []workspace.TreeChange{{Path: "Makefile", Status: "M"}},
		Review: workspace.ReviewReport{FilesChanged: 1, Flags: []workspace.Flag{{Path: "Makefile", Label: "Makefile", Kind: workspace.RiskExecutable,
			Severity: workspace.SeverityHigh, Detail: "build file"}}}}
	// GAP-0086: the no ended the command without a word, and with 0.
	err := ta.Pull(bg, PullOptions{Name: "copybox", Apply: true})
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 1 {
		t.Fatalf("declined pull = %v, want exit status 1", err)
	}
	has(t, ta.output(), "Some changes can run code on this machine. Bring them back anyway?",
		"not brought back; the changes stay in copybox: review them with `defenseclaw sandbox review copybox`, then pull with --accept-sensitive")
	lacks(t, ta.output(), "or hold a secret")
}

// GAP-0237: on a copy, review and the plain pull preview listed the changed
// files only; the scanner findings and the secret warning showed only at
// pull --apply or in --output json.
func TestCopyReviewShowsFindings(t *testing.T) {
	ta := newTestApp(t, "")
	sb := copySandbox("copybox")
	sb.Phase = "ready"
	ta.daemon.add(sb)
	ta.copy.pull = &workspace.PullResult{Name: "copybox", Project: ta.project, Effective: strings.Repeat("e", 40),
		Changes: []workspace.TreeChange{{Path: "src/aws.txt", Status: "A"}},
		Review: workspace.ReviewReport{FilesChanged: 1, Findings: []workspace.ScanFinding{{Path: "src/aws.txt", Location: "src/aws.txt:1",
			Scanner: "clawshield-secrets", Severity: "CRITICAL", RuleID: "CS-SEC-AWS-KEY", Title: "AWS access key"}}}}
	ta.ok(t, ta.Review(bg, ReviewOptions{Name: "copybox"}))
	has(t, ta.output(), "CRITICAL src/aws.txt:1 — clawshield-secrets: AWS access key", "the sandbox wrote what looks like a secret: src/aws.txt",
		"nothing was applied")
	// GAP-0207: --diff shows the copy's work, not only how to write a patch.
	ta.copy.diff = "diff --git a/src/aws.txt b/src/aws.txt\n+dccert-decoy\n"
	ta.ok(t, ta.fresh().Review(bg, ReviewOptions{Name: "copybox", Diff: true}))
	has(t, ta.output(), "+dccert-decoy")
	lacks(t, ta.output(), "come back as a patch")
}

// Manual R2-43: a copy-mode session that found nothing to bring back lets
// `delete` of the stopped sandbox go without the "may hold work" warning,
// until the sandbox runs again.
func TestDeleteKnowsTheSessionChangedNothing(t *testing.T) {
	ta := newTestApp(t, "y\n")
	ta.env["ANTHROPIC_API_KEY"] = "sk-mock"
	ta.copy.pull = &workspace.PullResult{Name: "copybox"}
	ta.copy.pendingStopped = map[string]workspace.CopyWork{"copybox": workspace.CopyWorkUnknown}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Copy: true, Name: "copybox"}))
	has(t, ta.output(), "the sandbox changed nothing")
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"copybox"}}))
	// A copy has no undo point to keep or delete (RT U8: the question
	// named one, "unless --keep-snapshot, its undo point").
	has(t, ta.output(), "Delete sandbox copybox (its providers and credentials)? ")
	lacks(t, ta.output(), "may hold work", "undo point")
	// Once it ran again, it is not known to be clean.
	ta = newTestApp(t, "n\n")
	sb := copySandbox("copybox")
	ta.daemon.add(sb)
	ta.copy.pendingStopped = map[string]workspace.CopyWork{"copybox": workspace.CopyWorkUnknown}
	ta.markStoppedCopy(&sb, true, "")
	sb.StartedAt = ta.Now().Add(time.Minute)
	ta.daemon.add(sb)
	ta.ok(t, ta.Delete(bg, DeleteOptions{Names: []string{"copybox"}}))
	has(t, ta.output(), "may hold work that was never pulled back")
}

// `sandbox delete` of a copy-mode sandbox says where its work last went
// (applied to the folder, a branch or a patch file, and when): in a note
// when nothing newer is left in it, in its warning when something may be.
// `sandbox stop` looks at the copy of a sandbox nothing else runs in: after
// a `pull --apply` of the running sandbox, the stop marks it handed over,
// so `delete` no longer says it was not checked (#964).
func TestDeleteSaysWhereTheWorkWent(t *testing.T) {
	// Applied at the session's end.
	ta := newTestApp(t, "a\n")
	ta.env["ANTHROPIC_API_KEY"] = "sk-mock"
	ta.copy.pendingStopped = map[string]workspace.CopyWork{"copybox": workspace.CopyWorkUnknown}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Copy: true, Name: "copybox"}))
	at := ta.clock(ta.Now())
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"copybox"}, Yes: true}))
	has(t, ta.output(), "copybox's work was last applied to ~/proj at "+at+"; nothing newer is left in it")
	lacks(t, ta.output(), "may hold work")

	// `pull --apply` while it runs, then `sandbox stop`.
	running := func(ta *testApp) {
		sb := copySandbox("fix-tests")
		sb.Phase, sb.Project = "ready", ta.project
		ta.daemon.add(sb)
		ta.copy.pull = &workspace.PullResult{Name: "fix-tests", Project: ta.project, Result: "r1", Effective: "r1",
			Changes: []workspace.TreeChange{{Path: "main.go", Status: "M"}}}
		ta.copy.pendingStopped = map[string]workspace.CopyWork{"fix-tests": workspace.CopyWorkUnknown}
	}
	ta = newTestApp(t, "")
	running(ta)
	ta.ok(t, ta.Pull(bg, PullOptions{Name: "fix-tests", Apply: true}))
	ta.copy.pending, ta.copy.pendingPulled = map[string]workspace.CopyWork{"fix-tests": workspace.CopyWorkNone}, map[string]string{"fix-tests": "r1"}
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "fix-tests"}))
	if st := ta.stoppedCopyOf(ta.daemon.sandboxes["fix-tests"]); st == nil || !st.Clean || st.Pulled != "r1" {
		t.Fatalf("stop marked %+v", st)
	}
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"fix-tests"}, Yes: true}))
	has(t, ta.output(), "fix-tests's work was last applied to ~/proj at "+at+"; nothing newer is left in it")
	lacks(t, ta.output(), "may hold work", "not checked")

	// Work after that apply: the stop marks nothing, and delete's warning
	// names the apply.
	ta = newTestApp(t, "")
	running(ta)
	ta.ok(t, ta.Pull(bg, PullOptions{Name: "fix-tests", Apply: true}))
	ta.copy.pending = map[string]workspace.CopyWork{"fix-tests": workspace.CopyWorkUnpulled}
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "fix-tests"}))
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"fix-tests"}, Yes: true}))
	has(t, ta.output(), "may hold work that was never pulled back (it is not running, so it was not checked; its work was last applied to ~/proj at "+at+")")

	// Another session still attached: the stop does not look (the session
	// can change the copy up to the stop).
	ta = newTestApp(t, "")
	running(ta)
	ta.copy.applied = &workspace.ApplyResult{Mode: workspace.ApplyBranch, Applied: true, Branch: "dc/fix-tests"}
	ta.ok(t, ta.Pull(bg, PullOptions{Name: "fix-tests", Branch: true}))
	ta.copy.pending = map[string]workspace.CopyWork{"fix-tests": workspace.CopyWorkNone}
	release := holdTestSession(t, ta, "fix-tests")
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "fix-tests", Yes: true}))
	release()
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"fix-tests"}, Yes: true}))
	has(t, ta.output(), "(it is not running, so it was not checked; its work was last put on branch dc/fix-tests at "+at+")")

	// An undone apply is not where the work went any more.
	ta = newTestApp(t, "")
	running(ta)
	ta.ok(t, ta.Pull(bg, PullOptions{Name: "fix-tests", Apply: true}))
	ta.copy.pending = map[string]workspace.CopyWork{"fix-tests": workspace.CopyWorkNone}
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "fix-tests"}))
	ta.copy.undo = &workspace.UndoApplyResult{Name: "fix-tests", Project: ta.project, Changes: []workspace.TreeChange{{Path: "main.go", Status: "M"}}}
	ta.ok(t, ta.Undo(bg, UndoOptions{Name: "fix-tests", Yes: true}))
	ta.ok(t, ta.fresh().Delete(bg, DeleteOptions{Names: []string{"fix-tests"}, Yes: true}))
	has(t, ta.output(), "may hold work that was never pulled back (it is not running, so it was not checked)")
	lacks(t, ta.output(), "its work was last")
}

// What runs in a running copy-mode sandbox (a session attached to it, a
// `sandbox exec`) can change its copy: what the copy held as the sandbox
// last stopped is forgotten, so a stop outside this CLI does not bring the
// mark back (#964).
func TestWhatRunsInASandboxDropsItsStopMark(t *testing.T) {
	ta := newTestApp(t, "")
	sb := copySandbox("box")
	sb.Phase = "ready"
	ta.daemon.add(sb)
	ta.copy.pending = map[string]workspace.CopyWork{"box": workspace.CopyWorkNone}
	ta.ok(t, ta.Stop(bg, StopOptions{Name: "box"}))
	stopped := sb
	stopped.Phase = "stopped"
	if !ta.cleanCopy(&stopped) {
		t.Fatal("the stop did not mark the copy handed over")
	}
	// Running again (not started by this CLI), and a command runs in it.
	ta.daemon.add(sb)
	ta.ok(t, ta.Exec(bg, ExecOptions{Name: "box", Command: []string{"true"}}))
	if ta.cleanCopy(&stopped) {
		t.Fatal("the mark outlived a command in the sandbox")
	}
}

// An ask is for one host and port, 443 included; an IPv6 literal is
// bracketed, or its port read as part of another address (PR 1022 review
// of fix 3).
func TestAskDestination(t *testing.T) {
	for _, tc := range []struct {
		ev   sandboxapi.ActivityEvent
		want string
	}{
		{sandboxapi.ActivityEvent{Host: "api.example.com", Port: 443}, "api.example.com:443"},
		{sandboxapi.ActivityEvent{Host: "fd00:ec2::254", Port: 80}, "[fd00:ec2::254]:80"},
		{sandboxapi.ActivityEvent{Host: "[fd00:ec2::254]", Port: 80}, "[fd00:ec2::254]:80"},
		{sandboxapi.ActivityEvent{Host: "host.openshell.internal"}, "host.openshell.internal"},
		{sandboxapi.ActivityEvent{}, ""},
	} {
		if got := askDestination(tc.ev); got != tc.want {
			t.Errorf("askDestination(%+v) = %q, want %q", tc.ev, got, tc.want)
		}
	}
}

func TestSessionSummary(t *testing.T) {
	claude := RunOptions{Harness: "claude"}
	elsewhere := func(undone bool) func(*testApp) {
		return func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 255
			ta.term.during = func() {
				ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) {
					sb.Phase = "stopped"
					if undone {
						sb.Snapshot = &sandboxapi.SnapshotInfo{Kind: "git", UndoneAt: ta.Now().Add(time.Minute)}
					}
				})
			}
		}
	}
	noStop := func(t *testing.T, ta *testApp) { ta.wantCalls(t, 0, "POST", sbName+"/stop") }
	continueHint := func(env string, wrapped bool) func(*testApp) {
		return func(ta *testApp) {
			noChanges(ta)
			ta.env["OPENAI_API_KEY"] = env
			ta.daemon.toolCalls = 1
			if wrapped {
				ta.Cfg.OpenShell.Wrappers = []string{"claudecode"}
			}
		}
	}
	// A session without a turn: the harness printed no resume line of its
	// own (Copilot CLI prints one only after a prompt; retest RT-C2-1).
	noTurn := func(env string, wrapped bool) func(*testApp) {
		return func(ta *testApp) {
			continueHint(env, wrapped)(ta)
			ta.daemon.toolCalls = 0
		}
	}
	const cont = "continue this conversation: defenseclaw sandbox connect " + sbName
	evil := "notes\x1b[2J\x1b]0;DCMARKER\x07\rx\u202etxt.sh"
	runCases(t, []runCase{
		{name: "late denials count", opts: claude, want: []string{"0 new sites contacted · 2 sites blocked"}, setup: func(ta *testApp) {
			noChanges(ta)
			var armed atomic.Bool
			var late atomic.Int32
			late.Store(2)
			ta.daemon.onGet = func(sb *sandboxapi.Sandbox) {
				if armed.Load() && late.Add(-1) >= 0 {
					sb.Egress.Blocked++
				}
			}
			ta.term.during = func() { armed.Store(true) }
		}},
		{name: "after a daemon restart", do: func(ta *testApp) error { return ta.Connect(bg, ConnectOptions{Name: "box"}) }, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks = nil
			sb := sampleSandbox("box")
			sb.Hooks = sandboxapi.HookCoverage{HookRequests: 107, ToolCalls: 13, LastHookAt: time.Now().Add(-time.Hour)}
			sb.Egress = sandboxapi.EgressStats{Destinations: 20, Blocked: 3}
			ta.daemon.add(sb)
			ta.term.during = func() {
				ta.daemon.edit("box", func(sb *sandboxapi.Sandbox) {
					sb.Hooks = sandboxapi.HookCoverage{HookRequests: 15, ToolCalls: 1, LastHookAt: time.Now()}
					sb.Egress = sandboxapi.EgressStats{Destinations: 2}
				})
			}
		}, want: []string{"Session ended · 1 tool call since the daemon restarted · 2 new sites contacted since then"}, not: []string{"hooks are not reaching"}},
		// The daemon keeps its hook counts across a restart (GAP-0156): one
		// that left no counter lower kept them, so the session counts what
		// it moved them by and names no restart (PR 1022 live retest N1,
		// before any daemon kept them, read "0 tool calls" after 7).
		{name: "a daemon restart that left no counter lower", opts: claude, setup: noChanges, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.mu.Lock()
			ta.daemon.status.StartedAt = ta.Now().Add(5 * time.Minute)
			ta.daemon.mu.Unlock()
			ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Hooks.HookRequests += 9; sb.Hooks.ToolCalls += 7 })
		}, want: []string{"Session ended · 7 tool calls · 0 new sites contacted"}, not: []string{"restarted"}},
		// GAP-0354: OpenShell refuses a conversation that holds a credential
		// placeholder, so the end offers a new one, not --continue.
		{name: "a conversation that holds a credential placeholder", opts: claude, setup: noChanges, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Hooks.PlaceholderRefusedAt = ta.Now() })
		}, want: []string{"start a new conversation: defenseclaw sandbox connect " + sbName + " (this one holds a sandbox credential placeholder"},
			not: []string{cont}},
		{name: "a daemon started before the session", opts: claude, setup: noChanges, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.mu.Lock()
			ta.daemon.status.StartedAt = ta.Now().Add(-time.Hour)
			ta.daemon.mu.Unlock()
		}, want: []string{"Session ended · 0 tool calls · 0 new sites contacted"}, not: []string{"restarted"}},
		{name: "the harness failed before its hooks", opts: claude, exit: 2, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.term.code = nil, 2
		}, want: []string{"✗ Claude Code exited with status 2 before any of its hooks reached DefenseClaw: the harness itself failed (its output is above)"},
			not: []string{"hooks are not reaching", "continue this conversation"}},
		{name: "managed Docker trust exit with a startup model connection", opts: claude, exit: 1, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.term.code = nil, 1
			// NoModelCall stays false after the early model endpoint connection.
		}, want: []string{"If you chose No, exit at its folder-trust prompt, no agent work ran"},
			not: []string{"the harness itself failed", "hooks are not reaching"}},
		{name: "managed Docker trust exit after hook reach window", opts: claude, exit: 1, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.term.code = nil, 1
			ta.term.during = func() {
				ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) {
					sb.Hooks.Unreachable, sb.Hooks.NoHookYet = true, true
					sb.Hooks.UnreachableReason = "the harness has been calling its model without a hook"
				})
			}
		}, want: []string{"DefenseClaw saw model traffic but no hook reached it", "If you chose No, exit at its folder-trust prompt, no agent work ran"},
			not: []string{"the harness itself failed", "hooks are not reaching"}},
		// rel-1-0-10:GAP-2461: "No, exit" at Claude Code's trust question
		// exits 1 before any model call: no failure verdict. A crash (a
		// signal) or a headless run that made no model call stays a failure.
		{name: "the user left the trust question", opts: claude, exit: 1, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.term.code = nil, 1
			ta.term.during = func() { ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Hooks.NoModelCall = true }) }
		}, want: []string{"no hook of this session reached DefenseClaw: Claude Code exited with status 1 before it made a model call, as it does when you leave its trust question"},
			not: []string{"✗", "the harness itself failed", "hooks are not reaching"}},
		{name: "a harness killed before its first model call", opts: claude, exit: 139, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.hooks, ta.term.code = nil, 139
			ta.term.during = func() { ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Hooks.NoModelCall = true }) }
		}, want: []string{"✗ Claude Code exited with status 139 before any of its hooks reached DefenseClaw: the harness itself failed"},
			not: []string{"trust question"}},
		{name: "a headless harness that failed before its first model call", opts: RunOptions{Harness: "claude", Prompt: "fix it"}, exit: 1,
			setup: func(ta *testApp) {
				failsAtStart("Error: invalid API key", "resolves")(ta)
				ta.stream.hooks = func([]string) { ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Hooks.NoModelCall = true }) }
			}, want: []string{"before any of its hooks reached DefenseClaw: the harness itself failed (its output is above)"}, not: []string{"trust question"}},
		{name: "the OpenCode launcher refused the run", opts: RunOptions{Harness: "opencode"}, exit: harness.LauncherRefusedExitCode,
			setup: func(ta *testApp) { noChanges(ta); ta.term.hooks, ta.term.code = nil, harness.LauncherRefusedExitCode },
			want:  []string{"DefenseClaw refused to start OpenCode; see the launcher message above"},
			not:   []string{"the harness itself failed", "hooks are not reaching"}},
		// A harness that failed at start because localhost does not resolve
		// is told apart, with what to check. The pull of a copy still runs.
		{name: "localhost does not resolve in the sandbox", opts: claude, exit: 1, setup: failsAtStart("", "unresolved"),
			want: []string{"✗ Claude Code exited with status 1 before any of its hooks reached DefenseClaw: localhost does not resolve in " + sbName,
				"→ run `defenseclaw sandbox doctor` and check the sandbox's name resolution"},
			not: []string{"the harness itself failed", "until OpenShell writes /etc/hosts"}},
		{name: "a headless harness that looks localhost up itself", opts: RunOptions{Harness: "claude", Prompt: "fix it"}, exit: 1,
			setup: failsAtStart(agyFailure, "resolves"),
			want: []string{"✗ Claude Code exited with status 1 before any of its hooks reached DefenseClaw: it could not resolve localhost (\"" + agyFailure +
				"\")"}, not: []string{"until OpenShell writes /etc/hosts"}},
		{name: "a headless harness whose sandbox resolves localhost", opts: RunOptions{Harness: "claude", Prompt: "fix it"}, exit: 1,
			setup: failsAtStart("Error: invalid API key", "resolves"),
			want:  []string{"before any of its hooks reached DefenseClaw: the harness itself failed (its output is above)"}, not: []string{"localhost", "a new sandbox"}},
		{name: "a copy whose harness failed at start", input: "s\n", opts: RunOptions{Harness: "claude", Copy: true, Name: "copybox"}, exit: 1,
			setup: failsAtStart("", "unresolved"), want: []string{"localhost does not resolve in copybox", "check the sandbox's name resolution", "Bring the changes back?"},
			not: []string{"Pulling copybox's work"}, check: func(t *testing.T, ta *testApp) {
				// What the harness wrote before it failed still comes back.
				if !slices.Contains(ta.copy.steps, "pull copybox") {
					t.Fatalf("copy steps = %v", ta.copy.steps)
				}
			}},
		{name: "a copy whose harness ran", input: "s\n", opts: RunOptions{Harness: "claude", Copy: true, Name: "copybox"},
			want: []string{"Pulling copybox's work"}, not: []string{"localhost"}},
		{name: "stopped from elsewhere", opts: claude, exit: 255, setup: elsewhere(false), check: noStop,
			want: []string{sbName + " was stopped from outside this session (`defenseclaw sandbox stop` or the TUI), which ended Claude Code", "Sandbox kept (stopped)"},
			not:  []string{"the harness itself failed"}},
		{name: "last managed sandbox stopped and idle listeners released", opts: claude, exit: 255, check: noStop, setup: func(ta *testApp) {
			elsewhere(false)(ta)
			ta.daemon.status.Managed = managedStatusFixture()
			ta.daemon.status.IngressAddr, ta.daemon.status.EgressAddr = "", ""
		}, want: []string{sbName + " was stopped from outside this session (`defenseclaw sandbox stop` or the TUI), which ended Claude Code"},
			not: []string{"the OpenShell gateway is not available"}},
		// GAP-0486: on a managed computer the organization stopped it, its
		// profile no longer allowing sandboxes: not a stop from elsewhere.
		{name: "the organization revoked sandboxes", opts: claude, exit: 255, check: noStop, setup: func(ta *testApp) {
			elsewhere(false)(ta)
			ta.daemon.status.Managed = managedStatusFixture()
			ta.daemon.explain.Managed = managedExplainFixture()
			during := ta.term.during
			ta.term.during = func() {
				during()
				ta.daemon.mu.Lock()
				ta.daemon.explain.Managed.Allowed = false
				ta.daemon.mu.Unlock()
			}
		}, want: []string{"This sandbox was stopped: your profile no longer allows sandboxes. Request access: it-security@example.com.",
			"Sandbox kept (stopped) → delete: defenseclaw sandbox delete " + sbName},
			not: []string{"was stopped from outside this session", "Start it again", "→ resume:", "continue this conversation"}},
		// #1199 (GAP-0560): a re-match stopped it for a create-time grant
		// the profile no longer allows (host ports): the session ends with
		// the organization's words, which the sandbox's view carries.
		{name: "a re-match stopped it for its host ports", opts: claude, exit: 255, check: noStop, setup: func(ta *testApp) {
			elsewhere(false)(ta)
			ta.daemon.status.Managed = managedStatusFixture()
			ta.daemon.explain.Managed = managedExplainFixture()
			during := ta.term.during
			ta.term.during = func() {
				during()
				ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) {
					sb.StopReason = sandboxapi.ProfileStop("host ports", "claudecode", "it-security@example.com")
				})
			}
		}, want: []string{"This sandbox was stopped: your profile no longer allows host ports. Start it again without --host-port: defenseclaw sandbox run claude",
			"Sandbox kept (stopped) → delete: defenseclaw sandbox delete " + sbName},
			not: []string{"was stopped from outside this session", "→ resume:"}},
		// GAP-0202: the gateway was stopped (handed to another account)
		// under the session: not a stop from another terminal.
		{name: "the gateway went away", opts: claude, exit: 255, check: noStop, setup: func(ta *testApp) {
			elsewhere(false)(ta)
			during := ta.term.during
			ta.term.during = func() {
				during()
				ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Phase = "unknown" })
				ta.daemon.mu.Lock()
				ta.daemon.status.Available, ta.daemon.status.Reason = false, "the OpenShell gateway is not available"
				ta.daemon.mu.Unlock()
			}
		}, want: []string{"the OpenShell gateway is not available (it was stopped, or another account's gateway took its port; `defenseclaw sandbox doctor` says which), which ended Claude Code"},
			not: []string{"was stopped from outside this session"}},
		// GAP-0278: Docker restarted under the session: the harness ended
		// while the sandbox still read ready, and a moment later OpenShell
		// held it in its error state.
		{name: "the container stopped", opts: claude, exit: 1, check: noStop, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 1
			ta.Sleep = func(_ context.Context, d time.Duration) error {
				if d == settlePhaseInterval {
					ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Phase = "error" })
				}
				return nil
			}
		}, want: []string{sbName + "'s container stopped under the session (Docker restarted, or its workload failed), which ended Claude Code",
			"is in OpenShell's error state → fix what stopped it, then `defenseclaw sandbox stop " + sbName +
				"` and `defenseclaw sandbox start " + sbName + "`, which keep the sandbox and its work"},
			not: []string{"keeps running", "was stopped from outside this session"}},
		// GAP-0333, GAP-0337: Docker restarted under a session that connected
		// to a running sandbox, and OpenShell read it ready for longer than
		// the first look while it ran no command: the end waits for the
		// phase, and one that never comes says the sandbox does not answer.
		{name: "the container stopped and OpenShell said so late", exit: 1, do: func(ta *testApp) error { return ta.Connect(bg, ConnectOptions{Name: "box"}) },
			setup: lateContainerStop(4), want: []string{"box's container stopped under the session (Docker restarted, or its workload failed), which ended Claude Code"},
			not: []string{"keeps running", "is still running"}},
		{name: "a container that does not answer", input: "y\n", exit: 1, do: func(ta *testApp) error { return ta.Connect(bg, ConnectOptions{Name: "box"}) },
			setup: lateContainerStop(0), want: []string{"box does not answer, though OpenShell still reads it as running",
				"the undo point stays, since box does not answer", "Sandbox box does not answer → `defenseclaw sandbox status box` shows its state"},
			not: []string{"keeps running", "is still running", "bring it back with its work"}},
		// GAP-0077: the OpenShell gateway restarted under the session (an
		// upgrade), which closed the harness's exec relay: the sandbox read
		// as unknown for a moment, then ready, and the session said it was
		// stopped from outside and kept stopped.
		{name: "the connection was lost", opts: claude, exit: 1, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 1
			ta.term.during = func() { ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Phase = "unknown" }) }
			ta.Sleep = func(_ context.Context, d time.Duration) error {
				if d == settlePhaseInterval {
					ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Phase = "ready" })
				}
				return nil
			}
			// The CLI's relay error came first, raw (GAP-0279): DefenseClaw's
			// line says what happened.
			ta.term.stderr = "Error:   × code: The service is currently unavailable, message: exec relay closed before the command reported an exit status\n"
		}, check: noStop,
			want: []string{"the connection to " + sbName + " was lost (the OpenShell gateway restarted, for one), which ended Claude Code; " + sbName +
				" is still running → reattach: defenseclaw sandbox connect " + sbName, "Sandbox " + sbName + " keeps running → reattach"},
			not: []string{"stopped from outside", "Sandbox kept (stopped)", "exec relay closed"}, notLive: []string{"exec relay closed"}},
		// What else the CLI says on its own standard error comes after the
		// session, not into the harness's screen (GAP-0279).
		{name: "the CLI's own messages come after the session", opts: claude, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.stderr = "warning: dccert-cli-note\n"
		}, live: []string{"warning: dccert-cli-note"}},
		// GAP-0096: DefenseClaw's own stop for silent hooks is no stop from
		// outside.
		{name: "stopped by DefenseClaw for silent hooks", opts: claude, exit: 255, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 255
			ta.term.during = func() {
				ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) {
					sb.Phase = "stopped"
					sb.Hooks.Silent, sb.Hooks.OnSilence, sb.Hooks.SilenceAfter = true, "stop", "1m"
				})
			}
		}, check: noStop,
			want: []string{"DefenseClaw stopped " + sbName + ": Claude Code worked for 1m without a hook reaching DefenseClaw (hooks.on_silence: stop)"},
			not:  []string{"stopped from outside"}},
		// GAP-0170: a delete from another terminal read as a stop, then the
		// review failed and the keep/undo question came for a sandbox that
		// was gone.
		{name: "deleted from elsewhere", opts: claude, exit: 255, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 255
			ta.term.during = func() { ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Phase = "deleting" }) }
			ta.Sleep = func(_ context.Context, d time.Duration) error {
				if d == settlePhaseInterval {
					ta.daemon.mu.Lock()
					delete(ta.daemon.sandboxes, sbName)
					ta.daemon.mu.Unlock()
				}
				return nil
			}
		}, check: noStop,
			want: []string{sbName + " was deleted from outside this session, which ended Claude Code; there is nothing left to review, and its undo point went with it"},
			not:  []string{"stopped from outside", "could not review", "Keep changes?"}},
		{name: "deleted from elsewhere after the exec relay lost TLS", opts: claude, exit: 255, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 255
			ta.term.stderr = "Error:   × code: Unknown error, message: h2 protocol error: error reading a body from connection | hyper::Error(Body, Error { kind: Io(Custom { kind: UnexpectedEof, error: peer closed connection without sending TLS close_notify: https://docs.rs/rustls/ }) })\n"
			ta.term.during = func() { ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Phase = "deleting" }) }
			ta.Sleep = func(_ context.Context, d time.Duration) error {
				if d == settlePhaseInterval {
					ta.daemon.mu.Lock()
					delete(ta.daemon.sandboxes, sbName)
					ta.daemon.mu.Unlock()
				}
				return nil
			}
		}, check: noStop,
			want:    []string{sbName + " was deleted from outside this session, which ended Claude Code; there is nothing left to review, and its undo point went with it"},
			notLive: []string{"h2 protocol error", "hyper::Error", "close_notify"}},
		{name: "undone from elsewhere", opts: claude, exit: 255, setup: elsewhere(true), check: noStop,
			want: []string{sbName + " was undone from outside this session (`defenseclaw sandbox undo` or the TUI): the folder is back at its undo point, " +
				"and that stopped Claude Code", "Sandbox kept (stopped)"}, not: []string{"the harness itself failed"}},
		{name: "continue claude", opts: claude, setup: continueHint("", false), want: []string{"→ " + cont +
			" -- --continue (the `claude --resume …` Claude Code printed above works only inside the sandbox)"}},
		{name: "continue claude with the wrapper", opts: claude, setup: continueHint("", true), want: []string{cont +
			" -- --continue (the `claude --resume …` Claude Code printed resumes it in this sandbox too: the shell wrapper is on)"}},
		{name: "continue codex", opts: RunOptions{Harness: "codex"}, setup: continueHint("sk-mock", false),
			want: []string{"-- resume --last (the `codex resume …` Codex printed above works only inside the sandbox)"}},
		// Every harness that can continue gets the line, after its own
		// host-useless hint (cert copilot:F7, kiro:KR-F4, hermes:HERMES-4).
		// OpenCode's exit screen shows "Continue  opencode -s ses_<id>"
		// (OC-7, FIN-B-3).
		{name: "continue opencode", opts: RunOptions{Harness: "opencode"}, setup: continueHint("sk-mock", false),
			want: []string{"→ " + cont + " -- --continue (the `opencode -s …` OpenCode printed above works only inside the sandbox)"}},
		{name: "continue copilot", opts: RunOptions{Harness: "copilot"}, setup: continueHint("sk-mock", false),
			want: []string{"-- --continue (the `copilot --resume …` GitHub Copilot CLI printed above works only inside the sandbox)"}},
		{name: "continue copilot without a turn", opts: RunOptions{Harness: "copilot"}, setup: noTurn("sk-mock", false),
			want: []string{"-- --continue (a `copilot --resume …` line of GitHub Copilot CLI works only inside the sandbox)"},
			not:  []string{"printed above"}},
		{name: "continue claude with the wrapper without a turn", opts: claude, setup: noTurn("", true), want: []string{cont +
			" -- --continue (a `claude --resume …` line of Claude Code resumes it in this sandbox too: the shell wrapper is on)"},
			not: []string{"printed"}},
		{name: "continue kiro", opts: RunOptions{Harness: "kiro"}, setup: continueHint("sk-mock", false),
			want: []string{"-- --resume (the `kiro-cli --resume-id …` Kiro CLI printed above works only inside the sandbox)"}},
		{name: "continue hermes", opts: RunOptions{Harness: "hermes"}, setup: continueHint("sk-mock", false),
			want: []string{"-- --continue (the `hermes --resume …` Hermes Agent printed above works only inside the sandbox)"}},
		// agy prints "Resume with -c (or command below): agy
		// --conversation=<id>" at /quit, and nothing named the sandbox's
		// continue (AG-RT-1).
		{name: "continue antigravity", opts: RunOptions{Harness: "antigravity"}, setup: continueHint("", false),
			want: []string{"→ " + cont + " -- -c (the `agy --conversation …` Antigravity printed above works only inside the sandbox)"}},
		{name: "no continue after one prompt", opts: RunOptions{Harness: "claude", Prompt: "fix it"}, setup: func(ta *testApp) {
			ta.IO.TTY = false
			noChanges(ta)
		}, not: []string{"continue this conversation"}},
		{name: "commits", input: "y\n", opts: claude, setup: func(ta *testApp) {
			ta.daemon.review = sandboxapi.ReviewResponse{Summary: "0 files changed (+0 −0)", Report: &workspace.ReviewReport{
				HeadBefore: strings.Repeat("a", 40), HeadAfter: strings.Repeat("b", 40), BranchBefore: "main", BranchAfter: "main"}}
		}, want: []string{"0 files changed (+0 −0) · HEAD moved on main (aaaaaaa → bbbbbbb)", "Keep changes?"}},
		{name: "the harness's exit status", opts: claude, exit: 3, setup: func(ta *testApp) {
			noChanges(ta)
			ta.term.code = 3
		}},
		{name: "the review cannot drive the terminal", input: "d\ny\n", opts: claude, setup: func(ta *testApp) {
			ta.daemon.review = sandboxapi.ReviewResponse{Report: &workspace.ReviewReport{FilesChanged: 1, Insertions: 1, BranchBefore: "main", BranchAfter: "main",
				Flags: []workspace.Flag{{Path: evil, Label: evil, Kind: workspace.RiskExecutable, Severity: workspace.SeverityHigh, Detail: "new executable"}}}}
			ta.term.during = func() {
				ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) {
					sb.Hooks = sandboxapi.HookCoverage{ToolCalls: 2, ToolBlocked: 1, LastBlocked: "rm\x1b[1A marker"}
				})
			}
		}, want: []string{`notes\x1b[2J\x1b]0;DCMARKER\a\rx` + "\ufffdtxt.sh", "+changed"}, not: []string{"\x1b", "\x07", "\r", "\u202e"}},
		{name: "keeping is confirmed and the diff paged", input: "d\ny\n", opts: claude, setup: func(ta *testApp) {
			ta.pager = func(text string) bool {
				ta.err.WriteString(text)
				return true
			}
		}, want: []string{"✓ kept: the changes stay in the folder, and the next session takes a new undo point"}, not: []string{"+changed"},
			check: func(t *testing.T, ta *testApp) { has(t, ta.err.String(), "+changed") }},
		// The daemon could not record the acceptance: the undo point stays,
		// and the line after the warning does not say otherwise.
		{name: "keeping is not recorded", input: "y\n", opts: claude, setup: func(ta *testApp) {
			ta.daemon.errors["POST "+sandboxapi.PathSandboxes+"/"+sbName+"/accept"] = &sandboxapi.Error{Code: sandboxapi.CodeConflict,
				Message: "sandbox " + sbName + " has another undo point by now"}
		}, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Snapshot.CreatedAt = time.Now() })
		}, want: []string{"could not record that you kept the changes", "✓ kept: the changes stay in the folder"},
			not: []string{"the next session takes a new undo point"}},
		// GAP-0389: another terminal started the sandbox again while the
		// question was open, so the daemon refused the acceptance: the last
		// line says it runs, not that it was kept stopped.
		{name: "keeping while another terminal starts it again", input: "y\n", opts: claude, setup: func(ta *testApp) {
			ta.daemon.errors["POST "+sandboxapi.PathSandboxes+"/"+sbName+"/accept"] = &sandboxapi.Error{Code: sandboxapi.CodeConflict,
				Message: "sandbox " + sbName + " is running; stop it before accepting its changes"}
			ta.daemon.onGet = func(sb *sandboxapi.Sandbox) {
				for _, c := range ta.daemon.calls { // the fake holds its lock here
					if c.Method == "POST" && strings.HasSuffix(c.Path, "/"+sbName+"/accept") {
						sb.Phase = "ready"
					}
				}
			}
		}, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Snapshot.CreatedAt = time.Now() })
		}, want: []string{"could not record that you kept the changes", "Sandbox " + sbName + " is running again (started from outside this session) → reattach"},
			not: []string{"Sandbox kept (stopped)"}},
		// GAP-0336: the daemon stopped before the session ended: what did not
		// run, and the way to it, without the HTTP client's error.
		{name: "the daemon is down at the end", opts: claude, exit: 1, setup: noChanges, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.mu.Lock()
			ta.daemon.errors["GET "+sandboxapi.PathSandboxes+"/"+sbName] = &sandboxapi.Error{Code: sandboxapi.CodeUnavailable,
				Message: "the DefenseClaw daemon is not reachable", Detail: "dial tcp 127.0.0.1:18970: connect: connection refused"}
			ta.daemon.mu.Unlock()
		}, want: []string{"the DefenseClaw daemon is not running, so this session's review and its question about the changes did not run",
			"review " + sbName + "` shows its changes"}, not: []string{"connection refused"}},
		// GAP-0337: Docker stopped the container as the session ended, so the
		// session's stop failed in gRPC's words: the first line says what
		// happened instead.
		{name: "the container stopped as the session stopped it", opts: claude, setup: func(ta *testApp) {
			ta.daemon.errors["POST "+sandboxapi.PathSandboxes+"/"+sbName+"/stop"] = &sandboxapi.Error{Code: sandboxapi.CodeUpstream,
				Message: "OpenShell: stop sandbox " + sbName + " failed", Detail: "Cancelled: grpc: the client connection is closing"}
			ta.daemon.onGet = func(sb *sandboxapi.Sandbox) {
				for _, c := range ta.daemon.calls { // the fake holds its lock here
					if c.Method == "POST" && strings.HasSuffix(c.Path, "/"+sbName+"/stop") {
						sb.Phase = "error"
					}
				}
			}
		}, want: []string{sbName + "'s container stopped under the session (Docker restarted, or its workload failed)"},
			not: []string{"client connection is closing", "could not stop"}},
		// GAP-0601: a stop that failed because the connection to the OpenShell
		// gateway closed leaves a sandbox that may still run: the way to find
		// out and stop it, and an exit status that is not success.
		{name: "the stop failed on a closed connection", opts: claude, exit: 1, setup: func(ta *testApp) {
			ta.daemon.errors["POST "+sandboxapi.PathSandboxes+"/"+sbName+"/stop"] = &sandboxapi.Error{Code: sandboxapi.CodeUnavailable,
				Message: "the connection to the OpenShell gateway closed while " + sbName + " was stopping"}
		}, want: []string{"could not stop " + sbName, "it may still be running", "defenseclaw sandbox stop " + sbName}},
		// GAP-0333: a sandbox the session could not stop (OpenShell's error
		// state after a Docker restart) does not keep running.
		{name: "keeping when the stop failed", input: "y\n", opts: claude, setup: func(ta *testApp) {
			ta.daemon.errors["POST "+sandboxapi.PathSandboxes+"/"+sbName+"/stop"] = &sandboxapi.Error{Code: sandboxapi.CodeConflict,
				Message: sbName + " is in OpenShell's error state"}
		}, want: []string{"✓ kept: the changes stay in the folder", "the undo point stays, since " + sbName + " could not be stopped"},
			not: []string{"keeps running: `"}},
		// The accept names the snapshot and the session it reviewed: the
		// daemon refuses it once another start came in between.
		{name: "keeping names the reviewed session", input: "y\n", opts: claude, during: func(_ *testing.T, ta *testApp) {
			ta.daemon.edit(sbName, func(sb *sandboxapi.Sandbox) { sb.Snapshot.CreatedAt = time.Now() })
		}, want: []string{"✓ kept: the changes stay in the folder, and the next session takes a new undo point"},
			check: func(t *testing.T, ta *testApp) {
				var req sandboxapi.AcceptRequest
				calls := ta.daemon.callsTo("POST", sandboxapi.PathSandboxes+"/"+sbName+"/accept")
				if len(calls) != 1 || json.Unmarshal(calls[0].Body, &req) != nil || req.Session != 1 || req.Snapshot.IsZero() {
					t.Fatalf("accept = %+v, want the reviewed snapshot and session 1", req)
				}
			}},
		{name: "connect --shell", input: "y\n", do: func(ta *testApp) error { return ta.Connect(bg, ConnectOptions{Name: "r2c1-cp", Shell: true}) },
			setup: func(ta *testApp) {
				ta.term.hooks = nil
				sb := sampleSandbox("r2c1-cp")
				sb.Phase, sb.Snapshot = "stopped", &sandboxapi.SnapshotInfo{Kind: "git"}
				ta.daemon.add(sb)
			}, want: []string{"Sandbox r2c1-cp · Claude Code", "Session ended ·", "Keep changes?"},
			not: []string{"hooks are not reaching", "continue this conversation"}, check: func(t *testing.T, ta *testApp) {
				if len(ta.term.runs) != 1 {
					t.Fatalf("terminal runs = %q", ta.term.runs)
				}
				has(t, strings.Join(ta.term.runs[0], " "), "--workdir /work/proj", "exec bash -l")
			}},
	})
}

func TestSessionPatchChoiceUsesPrivateState(t *testing.T) {
	ta := newTestApp(t, "p\n")
	ta.env["ANTHROPIC_API_KEY"] = "sk-mock"
	patchDir := filepath.Join(ta.dataDir(), "patches", "copybox")
	if err := os.MkdirAll(patchDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(patchDir, "copybox.patch"), []byte("older patch"), 0600); err != nil {
		t.Fatal(err)
	}
	ta.ok(t, ta.Run(bg, RunOptions{Harness: "claude", Copy: true, Name: "copybox"}))
	if len(ta.copy.apply) != 1 {
		t.Fatalf("apply calls = %+v", ta.copy.apply)
	}
	got := ta.copy.apply[0].PatchPath
	wantDir := patchDir
	if filepath.Dir(got) != wantDir || !filepath.IsAbs(got) || strings.HasPrefix(got, ta.project+string(filepath.Separator)) {
		t.Fatalf("interactive patch path = %q, want private state folder %q", got, wantDir)
	}
	if filepath.Base(got) != "copybox-2.patch" {
		t.Fatalf("second private patch path = %q", got)
	}
}
