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

package manager

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// A stop (or an undo that stops the sandbox) used to tear the sandbox down
// under a running harness: the harness died with the container, its
// SessionEnd hook never ran, and its terminal showed OpenShell's "exec
// relay closed before the command reported an exit status". The manager now
// asks the harness to exit first (SIGTERM to its processes, found by the
// install root their executable or script lies under) and waits a moment
// for them to go: a harness that exits runs its end-of-session hook, and its
// terminal ends like a /exit. The stop goes ahead whatever the sandbox
// answers.
//
// The same exec looks at the sandbox's latest detached run (`sandbox run
// --detach`, harness.RunDir) first, whoever asked for the stop (the CLI,
// the TUI, the macOS app, undo, a tamper stop): one that has not ended is
// marked interrupted, so `sandbox logs` does not take the status the
// SIGTERM gave it for the run's own ending, and once the harness has
// exited the stop keeps the end of the run's log on this machine
// (runlog.go), where `sandbox logs` reads it while the sandbox is stopped.
//
// On a driver whose stop does not flush the workload's writes (the MicroVM
// driver, openshell.Driver.StopFlushes), a file written and not synced
// before the stop comes back empty: a copy sandbox's unpulled work would
// be lost at every stop. The same exec therefore ends with sync(1), after
// the harness has exited and written its last files, and every stop goes
// through it.

// Harness shutdown bounds: how long the in-sandbox script waits for the
// harness to exit, how long the exec of it may take in all, and how much
// longer the flush of the sandbox's disk may add.
const (
	harnessExitWait   = 8 * time.Second
	harnessExitBudget = harnessExitWait + 7*time.Second
	flushWait         = 20 * time.Second
)

// flushTrap makes endHarnessScript flush the sandbox's disk as it ends,
// whichever way it ends, and say so: "synced" follows how the harness
// ended.
const flushTrap = "trap '/bin/sync && echo synced' EXIT\n"

// endHarnessScript sends SIGTERM to the harness processes of the sandbox
// user and waits up to $2 tenths of a second for them to exit. A harness
// process is one whose executable, or one of whose first three arguments
// resolved (the launcher runs /usr/local/bin/<command>, a link into the
// install root; a script harness's interpreter runs a script there), lies
// under the install root $1. The harness's executable link is often not
// readable to the exec (a process that is not dumpable), its command line
// always is. It prints how it ended: "none", "exited" or "running".
//
// Before any of that it looks at the latest detached run in the run
// directory $3 (harness.RunDir) as `sandbox logs` does (harness.RunStateFunc,
// with mark: a run that has not ended is marked interrupted in latest.exit,
// a mark its runner keeps), and prints what it found: run=running (a live
// run the stop ends), run=exited with run_exit=<status>, or run=interrupted
// (the sandbox stopped under it before), and run_started=<epoch seconds>;
// nothing without a run.
const endHarnessScript = `root=$1; ticks=$2; runs=$3; self=$$; pids=
` + harness.RunStateFunc + `[ -z "$runs" ] || run_state "$runs" mark
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  [ "$p" = "$self" ] && continue
  exe=$(readlink "$d/exe" 2>/dev/null) || exe=
  case "$exe" in "$root"/*) pids="$pids $p"; continue ;; esac
  for a in $(tr '\0' '\n' < "$d/cmdline" 2>/dev/null | head -n 3); do
    case "$a" in /*) ;; *) continue ;; esac
    r=$(readlink -f "$a" 2>/dev/null) || r=$a
    case "$r" in "$root"/*) pids="$pids $p"; break ;; esac
  done
done
[ -n "$pids" ] || { echo none; exit 0; }
kill -TERM $pids 2>/dev/null
i=0
while [ "$i" -lt "$ticks" ]; do
  alive=
  for p in $pids; do [ -e "/proc/$p" ] && alive=1; done
  [ -z "$alive" ] && { echo exited; exit 0; }
  sleep 0.1
  i=$((i+1))
done
echo running`

// runProbeScript is endHarnessScript's look at the run on its own, run
// directory $1: a stop whose endHarnessScript exec failed before it said how
// the run stood asks again, so the run is still marked and its log kept.
const runProbeScript = harness.RunStateFunc + `run_state "$1" mark
`

// runProbeWait bounds runProbeScript.
const runProbeWait = 10 * time.Second

// harnessEnd is what endHarnessScript printed: how the harness ended
// (none, exited or running), whether the flush trap ran, and the latest
// detached run as the stop found it (State sandboxapi.RunNone without one).
type harnessEnd struct {
	Harness string
	Synced  bool
	Run     harness.DetachedRun
}

// parseHarnessEnd reads endHarnessScript's output.
func parseHarnessEnd(out []byte) harnessEnd {
	end := harnessEnd{Run: harness.ParseRun(out)}
	for _, tok := range strings.Fields(string(out)) {
		switch {
		case strings.Contains(tok, "="):
		case tok == "synced":
			end.Synced = true
		case end.Harness == "":
			end.Harness = tok
		}
	}
	return end
}

// endHarness asks a ready sandbox's harness to exit before the sandbox is
// stopped, so its end-of-session hook reaches DefenseClaw, and flushes the
// sandbox's disk when the driver's stop would not. It returns the latest
// detached run as it found it (State sandboxapi.RunNone: there is none, or the
// sandbox did not answer), whose log the stop keeps next: from what the
// script printed before an exec that failed (a slow flush cut short), or
// else from a look at the run of its own (probeRun). The second result is
// why a flush that was tried was not confirmed (nil when none was tried or
// it was). It publishes nothing: only the stop knows whether it went ahead
// (Manager.stop), which it does without the flush and says so. A MicroVM
// that is not ready but may still run what its guest wrote (a start or stop
// OpenShell could not be asked about after it failed, restorePhase; a phase
// a restarted daemon has not learned) has no harness to ask, but is flushed
// all the same: a stop with no sync would lose that.
func (m *Manager) endHarness(ctx context.Context, gw *Gateway, b *liveSandbox) (harness.DetachedRun, error) {
	none := harness.DetachedRun{State: sandboxapi.RunNone}
	m.mu.Lock()
	name, harnessName, driver := b.rec.Name, b.rec.Harness, b.rec.Driver
	// stop has just fetched b.sb from OpenShell. A raw OpenShell client can
	// start or stop the guest without updating the manager's cached phase.
	// One phase decides both: the one OpenShell reported to this stop when
	// it has, else the recorded one (GAP-1148, GAP-0902).
	phase := b.phase
	if b.sb != nil {
		phase = auditPhase(b.sb.Status.Phase)
	}
	ready := b.sb != nil && phase == audit.SandboxPhaseReady && !b.creating && !b.deleted && !b.retained
	unsettled := !ready && !b.creating && !b.deleted && !b.retained && !workloadEnded(phase) && holdsCompute(phase, driver, b.rec.PhaseReason)
	tamper := b.tamperStop
	m.mu.Unlock()
	flush := stopLosesWrites(driver)
	if !ready {
		if unsettled && flush {
			return none, m.flushSandbox(ctx, gw, name)
		}
		return none, nil
	}
	spec, ok := harness.Get(harnessName)
	if !ok {
		if flush {
			return none, m.flushSandbox(ctx, gw, name)
		}
		return none, nil
	}
	script, budget, timeout := endHarnessScript, harnessExitBudget, harnessExitWait+3*time.Second
	if flush {
		script, budget, timeout = flushTrap+script, budget+flushWait, timeout+flushWait
	}
	execCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	ticks := int(harnessExitWait / (100 * time.Millisecond))
	// A tamper stop does not look at the run: its run directory is the
	// workload's, whose files can hold an open (a lease), and the stop keeps
	// no log of it anyway (keepRunLog).
	runs := harness.RunDir
	if tamper {
		runs = ""
	}
	// What the script printed before a failure still counts: a flush that
	// the exec's timeout cut short comes after the run's lines.
	streamed := &headBuffer{limit: harnessEndOutput}
	res, err := m.ownExec(execCtx, gw, name, []string{"/bin/sh", "-c", script, "defenseclaw-end-harness", spec.InstallRoot(),
		strconv.Itoa(ticks), runs}, openshell.ExecOptions{Timeout: timeout, Attempts: 1, MaxOutputBytes: harnessEndOutput, Stdout: streamed})
	if err != nil {
		m.logf("sandbox %s: ask the harness to exit before the stop: %v", name, err)
		end := parseHarnessEnd(streamed.Bytes())
		run := end.Run
		if end.Harness == "" && run.State == sandboxapi.RunNone && !tamper {
			// The script did not get as far as saying whether there is a
			// run: ask on its own, so a run the stop ends is still marked
			// and its log kept.
			run = m.probeRun(ctx, gw, name)
		}
		if flush {
			// The flush matters more than the harness's goodbye: once more,
			// on its own.
			return run, m.flushSandbox(ctx, gw, name)
		}
		return run, nil
	}
	end := parseHarnessEnd(res.Stdout)
	if end.Harness == "running" {
		m.logf("sandbox %s: the harness did not exit within %s; stopping the sandbox under it", name, harnessExitWait)
	}
	if flush && !end.Synced {
		err := fmt.Errorf("sync(1) did not finish (the sandbox answered %q)", strings.Join(strings.Fields(string(res.Stdout)), " "))
		m.logf("sandbox %s: flush its disk before the stop: %v", name, err)
		return end.Run, err
	}
	return end.Run, nil
}

// harnessEndOutput bounds what the exec of endHarnessScript keeps of its
// output, a few short lines.
const harnessEndOutput = 256

// probeRun looks at a ready sandbox's latest detached run on its own
// (runProbeScript), for a stop whose endHarnessScript exec failed first.
func (m *Manager) probeRun(ctx context.Context, gw *Gateway, name string) harness.DetachedRun {
	ctx, cancel := context.WithTimeout(ctx, runProbeWait+5*time.Second)
	defer cancel()
	res, err := m.ownExec(ctx, gw, name, []string{"/bin/sh", "-c", runProbeScript, "defenseclaw-run-probe", harness.RunDir},
		openshell.ExecOptions{Timeout: runProbeWait, Attempts: 1, MaxOutputBytes: harnessEndOutput})
	if err != nil {
		m.logf("sandbox %s: look at its detached run before the stop: %v", name, err)
		return harness.DetachedRun{State: sandboxapi.RunNone}
	}
	return harness.ParseRun(res.Stdout)
}

// headBuffer keeps the first limit bytes written to it.
type headBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *headBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (b *headBuffer) Bytes() []byte { return b.buf.Bytes() }

// flushSandbox runs sync(1) in a ready sandbox before a stop its driver
// does not flush, and returns why it failed. The stop publishes the loss
// once OpenShell takes it (flushFailed).
func (m *Manager) flushSandbox(ctx context.Context, gw *Gateway, name string) error {
	ctx, cancel := context.WithTimeout(ctx, flushWait+5*time.Second)
	defer cancel()
	res, err := m.ownExec(ctx, gw, name, []string{"/bin/sync"}, openshell.ExecOptions{Timeout: flushWait, Attempts: 1, MaxOutputBytes: 256})
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("sync(1) exited with status %d", res.ExitCode)
	}
	if err != nil {
		m.logf("sandbox %s: flush its disk before the stop: %v", name, err)
	}
	return err
}

// flushFailed says a stop went ahead without the flush: what the workload
// wrote since the last one may come back empty. Only a stop OpenShell
// took calls it: a stop that was refused or not made lost nothing.
func (m *Manager) flushFailed(name string, err error) {
	msg := "sandbox " + name + ": its disk could not be flushed before the stop; files written since the last flush may come back empty"
	m.logf("%s: %v", msg, err)
	m.feed.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityLifecycle, Sandbox: name, Reason: "stop_unflushed", Message: msg})
}
