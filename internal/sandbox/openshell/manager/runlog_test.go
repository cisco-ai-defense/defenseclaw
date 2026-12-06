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

package manager

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/openshelltest"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// runDirSandbox runs the stop's in-sandbox scripts (endHarnessScript,
// runLogScript) on this machine, against runs in place of harness.RunDir:
// what the manager keeps is what the scripts found.
func runDirSandbox(t *testing.T, e *harnessEnv, runs string) {
	t.Helper()
	e.handleExec(func(ctx context.Context, call openshelltest.ExecCall) openshelltest.ExecResponse {
		return runOnHost(ctx, call, runs)
	})
}

// runOnHost runs one of the stop's in-sandbox scripts on this machine, as
// runDirSandbox does. It keeps endHarnessScript off this machine's
// processes: the script walks an empty directory in place of /proc, under a
// harness install root no process runs from, and flushes nothing. The real
// walk would send SIGTERM to every process of this user that names a
// harness path (another sandbox's harness on a shared host among them),
// and would take as long as the host is busy.
func runOnHost(ctx context.Context, call openshelltest.ExecCall, runs string) openshelltest.ExecResponse {
	argv := slices.Clone(call.Command)
	if len(argv) < 4 || argv[0] != "/bin/sh" || argv[1] != "-c" {
		return openshelltest.ExecResponse{}
	}
	if argv[3] == "defenseclaw-end-harness" {
		const walk = "for d in /proc/[0-9]*;"
		if len(argv) < 5 || strings.Count(argv[2], walk) != 1 {
			return openshelltest.ExecResponse{Err: errors.New("runOnHost: endHarnessScript no longer walks /proc as this helper expects; keep it off this machine's processes")}
		}
		argv[2] = strings.Replace(argv[2], walk, "for d in "+filepath.Join(runs, "no-proc")+"/[0-9]*;", 1)
		argv[2] = strings.ReplaceAll(argv[2], "/bin/sync", "true")
		argv[4] = filepath.Join(runs, "no-harness")
	}
	for i, a := range argv {
		if a == harness.RunDir {
			argv[i] = runs
		}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, err := cmd.Output()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		return openshelltest.ExecResponse{Err: err}
	}
	return openshelltest.ExecResponse{Stdout: out, ExitCode: code}
}

// detachedRunDir writes a detached run's files as `sandbox run --detach`
// leaves them: the log (latest.log links to it), the start and, for a
// finished run, the exit status.
func detachedRunDir(t *testing.T, log, exit string) string {
	t.Helper()
	d := t.TempDir()
	dated := writeFile(t, filepath.Join(d, "20260930T100000Z.log"), log)
	must(t, os.Symlink(dated, filepath.Join(d, "latest.log")))
	writeFile(t, filepath.Join(d, "latest.started"), "1790000000\n")
	if exit != "" {
		writeFile(t, filepath.Join(d, "latest.exit"), exit)
	}
	return d
}

// liveRunner starts a process that stands in for a detached run's runner
// (its command line names latest.exit) and records its pid.
func liveRunner(t *testing.T, d string) {
	t.Helper()
	runner := exec.Command("/bin/sh", "-c", "sleep 60; true", "sh", filepath.Join(d, "latest.exit"))
	must(t, runner.Start())
	t.Cleanup(func() { _ = runner.Process.Kill(); _ = runner.Wait() })
	writeFile(t, filepath.Join(d, "latest.pid"), strconv.Itoa(runner.Process.Pid)+"\n")
}

// goneRunner records the pid of a runner that has exited.
func goneRunner(t *testing.T, d string) {
	t.Helper()
	gone := exec.Command("/bin/sh", "-c", "exit 0")
	must(t, gone.Run())
	writeFile(t, filepath.Join(d, "latest.pid"), strconv.Itoa(gone.Process.Pid)+"\n")
}

// Every stop through the daemon, whoever asks for it, keeps the log of the
// sandbox's latest detached run (M1 used to live in the CLI only, so a stop
// from the TUI, the macOS app, undo or a tamper stop lost it): a run still
// going is marked interrupted and said on the feed, a finished one keeps its
// status, and `GET …/logs` serves the log, its last lines on request. A
// delete removes it.
func TestStopKeepsTheDetachedRunLog(t *testing.T) {
	e := liveEnv(t, "runbox", nil)
	going := detachedRunDir(t, "working\nstill working\n", "")
	liveRunner(t, going)
	runDirSandbox(t, e, going)
	if _, err := e.m.RunLog(t.Context(), "runbox", 0); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("run log before any stop: %v", err)
	}
	e.stopBox("runbox")
	if data, err := os.ReadFile(filepath.Join(going, "latest.exit")); err != nil || string(data) != "interrupted\n" {
		t.Fatalf("latest.exit = %q, %v; want the run marked interrupted", data, err)
	}
	log, err := e.m.RunLog(t.Context(), "runbox", 0)
	if err != nil || log.State != sandboxapi.RunInterrupted || log.Log != "working\nstill working\n" ||
		!log.StartedAt.Equal(time.Unix(1790000000, 0)) || log.KeptAt.IsZero() {
		t.Fatalf("run log = %+v, %v", log, err)
	}
	if last, err := e.m.RunLog(t.Context(), "runbox", 1); err != nil || last.Log != "still working\n" {
		t.Fatalf("last line = %+v, %v", last, err)
	}
	if !slices.ContainsFunc(e.events("runbox", sandboxapi.ActivityLifecycle, "run_interrupted"), func(ev sandboxapi.ActivityEvent) bool {
		return strings.Contains(ev.Message, "defenseclaw sandbox logs runbox")
	}) {
		t.Fatal("the feed does not say the stop ended the detached run")
	}

	// A run that finished keeps its status; undo's stop keeps it too.
	e.startBox("runbox", sandboxapi.StartRequest{})
	finished := detachedRunDir(t, "done\n", "0\n")
	goneRunner(t, finished)
	runDirSandbox(t, e, finished)
	if _, err := e.m.Undo(t.Context(), "runbox", sandboxapi.UndoRequest{Stop: true}); err != nil {
		t.Fatal(err)
	}
	if log, err := e.m.RunLog(t.Context(), "runbox", 0); err != nil || log.State != sandboxapi.RunExited || log.Exit != "0" || log.Log != "done\n" {
		t.Fatalf("run log after undo = %+v, %v", log, err)
	}
	if n := len(e.events("runbox", sandboxapi.ActivityLifecycle, "run_interrupted")); n != 1 {
		t.Fatalf("%d run_interrupted events; a finished run was said to be ended", n)
	}
	// A later stop finds the same finished run: its log is kept as it is.
	reads := func() int {
		return len(slices.DeleteFunc(e.fake.ExecCalls(), func(c openshelltest.ExecCall) bool {
			return !slices.Contains(c.Command, "defenseclaw-run-log")
		}))
	}
	before := reads()
	e.startBox("runbox", sandboxapi.StartRequest{})
	e.stopBox("runbox")
	if reads() != before {
		t.Fatal("a stop read the log of a run already kept again")
	}
	if log, err := e.m.RunLog(t.Context(), "runbox", 0); err != nil || log.State != sandboxapi.RunExited || log.Log != "done\n" {
		t.Fatalf("run log after another stop = %+v, %v", log, err)
	}

	dir := filepath.Join(e.dataDir, "sandboxes", "runbox", runLogDirName)
	if !fileExists(filepath.Join(dir, runLogMetaFile)) {
		t.Fatal("no kept run log on disk")
	}
	e.deleteBox("runbox", sandboxapi.DeleteRequest{})
	if fileExists(dir) {
		t.Fatal("the kept run log outlived the sandbox")
	}
}

// A stop without a detached run keeps nothing and reads nothing more; a run
// whose runner is gone and never wrote a status (the sandbox stopped under
// it) reads interrupted without a feed notice.
func TestStopWithoutALiveRun(t *testing.T) {
	e := liveEnv(t, "quietbox", nil)
	runDirSandbox(t, e, t.TempDir())
	e.stopBox("quietbox")
	if calls := e.execCalls(); len(calls) != 1 {
		t.Fatalf("exec calls = %d, want only the harness's end", len(calls))
	}
	if _, err := e.m.RunLog(t.Context(), "quietbox", 0); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("run log of a sandbox without a run: %v", err)
	}
	e.startBox("quietbox", sandboxapi.StartRequest{})
	gone := detachedRunDir(t, "partial\n", "")
	goneRunner(t, gone)
	runDirSandbox(t, e, gone)
	e.stopBox("quietbox")
	if log, err := e.m.RunLog(t.Context(), "quietbox", 0); err != nil || log.State != sandboxapi.RunInterrupted || log.Log != "partial\n" {
		t.Fatalf("run log = %+v, %v", log, err)
	}
	if n := len(e.events("quietbox", sandboxapi.ActivityLifecycle, "run_interrupted")); n != 0 {
		t.Fatalf("%d run_interrupted events for a run that was not going", n)
	}
}

// A run the stop ended whose log could not be read is said so, and the stop
// goes ahead. The log kept of an earlier run is not shown as this one's.
func TestStopSaysWhenARunsLogWasNotKept(t *testing.T) {
	e := liveEnv(t, "lostbox", nil)
	b := e.boxOf("lostbox")
	e.m.mu.Lock()
	id := b.sandboxID()
	e.m.mu.Unlock()
	must(t, e.m.saveRunLog("lostbox", keptRun{SandboxID: id, State: sandboxapi.RunExited, Exit: "0",
		StartedAt: time.Unix(1780000000, 0).UTC(), KeptAt: time.Now()}, []byte("an earlier run\n")))
	e.handleExec(func(_ context.Context, call openshelltest.ExecCall) openshelltest.ExecResponse {
		if slices.Contains(call.Command, "defenseclaw-run-log") {
			return openshelltest.ExecResponse{Err: errors.New("exec relay closed")}
		}
		// The harness's end found a detached run still going.
		return openshelltest.ExecResponse{Stdout: []byte("run=running\nrun_started=1790000000\nexited\n")}
	})
	e.stopBox("lostbox")
	if got := e.get("lostbox"); got.Phase != "stopped" {
		t.Fatalf("phase = %s", got.Phase)
	}
	if !slices.ContainsFunc(e.events("lostbox", sandboxapi.ActivityLifecycle, "run_interrupted"), func(ev sandboxapi.ActivityEvent) bool {
		return strings.Contains(ev.Message, "its log could not be kept")
	}) {
		t.Fatal("the feed does not say the run's log was lost")
	}
	if _, err := e.m.RunLog(t.Context(), "lostbox", 0); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("run log = %v", err)
	}
}

// A stop whose harness-end exec fails still keeps the log of the detached
// run it ends: what the script printed before the failure (a slow flush the
// exec's timeout cut short) counts, and without any of it a look at the run
// of its own finds it.
func TestStopKeepsTheRunLogWhenTheHarnessEndFails(t *testing.T) {
	for _, c := range []struct {
		name    string
		printed bool
	}{{"after the run's lines", true}, {"before any output", false}} {
		t.Run(c.name, func(t *testing.T) {
			e := liveEnv(t, "slowbox", nil)
			going := detachedRunDir(t, "working\n", "")
			liveRunner(t, going)
			e.handleExec(func(ctx context.Context, call openshelltest.ExecCall) openshelltest.ExecResponse {
				if !slices.Contains(call.Command, "defenseclaw-end-harness") {
					return runOnHost(ctx, call, going)
				}
				failed := openshelltest.ExecResponse{Err: errors.New("exec relay closed")}
				if c.printed {
					failed.Stdout = runOnHost(ctx, call, going).Stdout
				}
				return failed
			})
			e.stopBox("slowbox")
			if data, err := os.ReadFile(filepath.Join(going, "latest.exit")); err != nil || string(data) != "interrupted\n" {
				t.Fatalf("latest.exit = %q, %v; want the run marked interrupted", data, err)
			}
			if log, err := e.m.RunLog(t.Context(), "slowbox", 0); err != nil || log.State != sandboxapi.RunInterrupted || log.Log != "working\n" {
				t.Fatalf("run log = %+v, %v", log, err)
			}
			if n := len(e.events("slowbox", sandboxapi.ActivityLifecycle, "run_interrupted")); n != 1 {
				t.Fatalf("%d run_interrupted events, want 1", n)
			}
			probes := slices.ContainsFunc(e.fake.ExecCalls(), func(call openshelltest.ExecCall) bool {
				return slices.Contains(call.Command, "defenseclaw-run-probe")
			})
			if probes == c.printed {
				t.Fatalf("probed the run on its own: %v", probes)
			}
		})
	}
}

// A kept log belongs to the OpenShell sandbox it came from.
func TestRunLogIsTiedToTheSandbox(t *testing.T) {
	e := liveEnv(t, "tiedbox", nil)
	b := e.boxOf("tiedbox")
	e.m.mu.Lock()
	b.rec.ID = "sb-tied"
	e.m.mu.Unlock()
	must(t, e.m.saveRunLog("tiedbox", keptRun{SandboxID: "sb-another", State: sandboxapi.RunExited, Exit: "0", KeptAt: time.Now()}, []byte("x\n")))
	if _, err := e.m.RunLog(t.Context(), "tiedbox", 0); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("another sandbox's log was served: %v", err)
	}
	must(t, e.m.saveRunLog("tiedbox", keptRun{SandboxID: "sb-tied", State: sandboxapi.RunExited, Exit: "0", KeptAt: time.Now()}, []byte("x\n")))
	if log, err := e.m.RunLog(t.Context(), "tiedbox", 0); err != nil || log.Log != "x\n" {
		t.Fatalf("its own log = %+v, %v", log, err)
	}
}

// The script reports the detached run the stop finds: a live runner (its
// command line names latest.exit) is going and gets marked, a finished run
// keeps its status, a runner that is gone without one reads interrupted,
// and a sandbox without a run prints nothing about one.
func TestEndHarnessScriptReportsTheDetachedRun(t *testing.T) {
	root := filepath.Join(t.TempDir(), "no-harness")
	end := func(runs string) harnessEnd {
		t.Helper()
		out, err := exec.Command("/bin/sh", "-c", endHarnessScript, "defenseclaw-end-harness", root, "1", runs).Output()
		must(t, err)
		return parseHarnessEnd(out)
	}
	going := detachedRunDir(t, "x\n", "")
	liveRunner(t, going)
	finished := detachedRunDir(t, "x\n", "3\n")
	goneRunner(t, finished)
	gone := detachedRunDir(t, "x\n", "")
	goneRunner(t, gone)
	// A runner still alive after its run recorded a status: the run is over
	// (the CLI reads it the same way, harness.RunStateFunc).
	recorded := detachedRunDir(t, "x\n", "0\n")
	liveRunner(t, recorded)
	for _, c := range []struct {
		name string
		runs string
		want harness.DetachedRun
	}{
		{"going", going, harness.DetachedRun{State: sandboxapi.RunRunning, Started: 1790000000}},
		{"finished", finished, harness.DetachedRun{State: sandboxapi.RunExited, Exit: "3", Started: 1790000000}},
		{"gone", gone, harness.DetachedRun{State: sandboxapi.RunInterrupted, Started: 1790000000}},
		{"going, its status recorded", recorded, harness.DetachedRun{State: sandboxapi.RunExited, Exit: "0", Started: 1790000000}},
		{"none", t.TempDir(), harness.DetachedRun{State: sandboxapi.RunNone}},
	} {
		if got := end(c.runs); got.Harness != "none" || got.Run != c.want {
			t.Fatalf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	for dir, want := range map[string]string{going: "interrupted\n", finished: "3\n", gone: "interrupted\n", recorded: "0\n"} {
		if data, err := os.ReadFile(filepath.Join(dir, "latest.exit")); err != nil || string(data) != want {
			t.Fatalf("latest.exit = %q, %v; want %q", data, err, want)
		}
	}
	// What the workload writes there is read as a status, not as output.
	odd := detachedRunDir(t, "x\n", "0 run=running\n")
	if got := end(odd); got.Run.State != sandboxapi.RunExited || got.Run.Exit != "0runrunning" {
		t.Fatalf("odd status: %+v", got.Run)
	}
}

func TestParseHarnessEnd(t *testing.T) {
	got := parseHarnessEnd([]byte("run_exit=0\nrun=exited\nrun_started=12\nexited\nsynced\n"))
	if got.Harness != "exited" || !got.Synced || got.Run != (harness.DetachedRun{State: sandboxapi.RunExited, Exit: "0", Started: 12}) {
		t.Fatalf("parsed %+v", got)
	}
	if got := parseHarnessEnd([]byte("running\n")); got.Harness != "running" || got.Synced || got.Run.State != sandboxapi.RunNone {
		t.Fatalf("parsed %+v", got)
	}
}

// A tamper stop does not wait on anything the workload controls: the run
// it ends, its log and its marks are in the workload's run directory,
// whose files can hold a read or an open (here the read never answers), so
// the stop neither looks at the run nor reads its log, and no earlier
// run's log is shown for it.
func TestATamperStopDoesNotReadTheRunLog(t *testing.T) {
	e := newEnv(t, nil)
	e.live(sandboxapi.CreateRequest{Name: "tamperlog", Pack: "balanced"})
	going := detachedRunDir(t, "working\n", "")
	liveRunner(t, going)
	b := e.boxOf("tamperlog")
	e.m.mu.Lock()
	id := b.sandboxID()
	e.m.mu.Unlock()
	must(t, e.m.saveRunLog("tamperlog", keptRun{SandboxID: id, State: sandboxapi.RunExited, Exit: "0",
		StartedAt: time.Unix(1780000000, 0).UTC(), KeptAt: time.Now()}, []byte("an earlier run\n")))
	// Every look at the run directory is held, as the workload could hold
	// it, and counted: a stop that waited on one would have to count it.
	var reads, probes atomic.Int32
	e.handleExec(func(ctx context.Context, call openshelltest.ExecCall) openshelltest.ExecResponse {
		switch {
		case slices.Contains(call.Command, "defenseclaw-run-log"):
			reads.Add(1)
		case slices.Contains(call.Command, "defenseclaw-run-probe"):
			probes.Add(1)
		default:
			return runOnHost(ctx, call, going)
		}
		<-ctx.Done()
		return openshelltest.ExecResponse{Err: ctx.Err()}
	})
	d := e.decider("tamperlog", "Bash")
	e.m.ObserveHookDecision(d("PostToolUse", "toolu_1", "allow"))
	if !stopped(t, e, "tamperlog") {
		t.Fatal("the tampered sandbox did not stop")
	}
	if reads.Load() != 0 || probes.Load() != 0 {
		t.Fatalf("the tamper stop read the run log %d times and looked at the run %d times", reads.Load(), probes.Load())
	}
	for _, call := range e.execCalls() {
		if slices.Contains(call.Command, "defenseclaw-end-harness") && slices.Contains(call.Command, harness.RunDir) {
			t.Fatalf("the tamper stop's harness end was given the run directory %s", harness.RunDir)
		}
	}
	if _, err := os.Stat(filepath.Join(going, "latest.exit")); !os.IsNotExist(err) {
		t.Fatalf("the tamper stop wrote into the run directory: %v", err)
	}
	if _, err := e.m.RunLog(t.Context(), "tamperlog", 0); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("run log after the tamper stop = %v, want none", err)
	}
}

// A stop is published (phase stopping) before it reads the run's log, so
// the feed, the TUI and the app see the stop DefenseClaw decided on while
// it keeps the log.
func TestStopIsPublishedBeforeTheRunLogIsRead(t *testing.T) {
	e := liveEnv(t, "orderbox", nil)
	going := detachedRunDir(t, "working\n", "")
	liveRunner(t, going)
	b := e.boxOf("orderbox")
	var atRead audit.SandboxPhase
	e.handleExec(func(ctx context.Context, call openshelltest.ExecCall) openshelltest.ExecResponse {
		if slices.Contains(call.Command, "defenseclaw-run-log") {
			e.m.mu.Lock()
			atRead = b.phase
			e.m.mu.Unlock()
		}
		return runOnHost(ctx, call, going)
	})
	e.stopBox("orderbox")
	if atRead != audit.SandboxPhaseStopping {
		t.Fatalf("phase while the run log was read = %q, want stopping", atRead)
	}
	if log, err := e.m.RunLog(t.Context(), "orderbox", 0); err != nil || log.Log != "working\n" {
		t.Fatalf("run log = %+v, %v", log, err)
	}
}

// The log is read only as a regular file, whatever latest.log names by the
// time it is opened: a FIFO or a device neither holds the read nor feeds it
// without end, and a link to the dated log (as a run leaves it) is read.
func TestRunLogScriptReadsOnlyARegularFile(t *testing.T) {
	read := func(t *testing.T, d string) (string, int, time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		began := time.Now()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", runLogScript, "defenseclaw-run-log", d, "5")
		out, err := cmd.Output()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), code, time.Since(began)
	}
	regular := detachedRunDir(t, "0123456789\n", "")
	if out, code, _ := read(t, regular); code != 0 || out != "6789\n" {
		t.Fatalf("regular log: %q, exit %d", out, code)
	}
	if _, code, _ := read(t, t.TempDir()); code != 3 {
		t.Fatalf("no log: exit %d, want 3", code)
	}
	fifo := t.TempDir()
	must(t, syscall.Mkfifo(filepath.Join(fifo, "latest.log"), 0o600))
	zero := t.TempDir()
	must(t, os.Symlink("/dev/zero", filepath.Join(zero, "latest.log")))
	for name, d := range map[string]string{"a FIFO": fifo, "a device": zero} {
		if out, code, took := read(t, d); code == 0 || out != "" || took > 5*time.Second {
			t.Fatalf("%s: %q, exit %d after %s; want a refusal at once", name, out, code, took)
		}
	}
}
