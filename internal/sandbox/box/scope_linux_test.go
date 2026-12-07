//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBoxScopePropertiesRejectMissingDuplicateAndForeignFields(t *testing.T) {
	good := "ControlGroup=/user.slice/user-1000.slice/user@1000.service/app.slice/defenseclaw-box-bx-000000000001.scope\n" +
		"Delegate=yes\nKillMode=control-group\nLoadState=loaded\nActiveState=active\nInvocationID=012345\nDescription=dcbox-test\n"
	state, err := parseBoxScopeState([]byte(good))
	if err != nil || state.activeState != "active" || state.delegate != "yes" {
		t.Fatalf("valid scope properties = %+v, %v", state, err)
	}
	for name, raw := range map[string]string{
		"missing invocation": "ControlGroup=/x\nDelegate=yes\nKillMode=control-group\nLoadState=loaded\nActiveState=active\n",
		"duplicate delegate": good + "Delegate=no\n",
		"foreign property":   good + "Description=untrusted\n",
		"missing equals":     good + "unframed\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseBoxScopeState([]byte(raw)); err == nil {
				t.Fatal("ambiguous systemd properties were accepted")
			}
		})
	}
}

func TestBoxScopeUnitAcceptsOnlyValidatedBoxID(t *testing.T) {
	unit, err := boxScopeUnit("bx-000000000001")
	if err != nil || unit != "defenseclaw-box-bx-000000000001.scope" {
		t.Fatalf("valid id gave unit %q, %v", unit, err)
	}
	for _, id := range []string{"", "bx-0", "bx-00000000000/", "bx-00000000000G", "other"} {
		if _, err := boxScopeUnit(id); err == nil {
			t.Fatalf("invalid scope id %q accepted", id)
		}
	}
}

func TestBoxScopeSystemdEnvironmentIgnoresProcessBusOverride(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/foreign-bus")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/foreign-runtime")
	env := strings.Join(boxScopeUserEnv(), "\n")
	uid := strconv.Itoa(os.Getuid())
	if strings.Contains(env, "/tmp/foreign") ||
		!strings.Contains(env, "XDG_RUNTIME_DIR=/run/user/"+uid) ||
		!strings.Contains(env, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+uid+"/bus") {
		t.Fatalf("systemd environment inherited an untrusted bus: %q", env)
	}
}

// This opt-in test runs on a claimed Linux test host after its cgroup facts
// have been checked. It proves the production stopper against a process that
// escapes its launcher's process group while staying inside the Box scope.
func TestBoxScopeStopsDetachedProcessGroupLive(t *testing.T) {
	if os.Getenv("BOX_LIVE_SCOPE") != "1" {
		t.Skip("requires a claimed cgroup v2 test host")
	}
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	id := "bx-" + hex.EncodeToString(random[:])
	unit, err := boxScopeUnit(id)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/systemd-run", "--user", "--scope", "--unit="+unit,
		"--property=Delegate=yes", "--property=KillMode=control-group",
		"/bin/bash", "-c", "setsid sleep 600 & wait")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", "stop", unit).Run()
		_ = cmd.Process.Kill() // exact test-owned launcher PID, if still alive
		_, _ = cmd.Process.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var state boxScopeState
	for {
		state, err = showBoxScope(ctx, unit)
		if err == nil && state.activeState == "active" && state.delegate == "yes" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("delegated scope did not start: %v", ctx.Err())
		}
		time.Sleep(100 * time.Millisecond)
	}
	for scopeProcessGroupCount(t, state.controlGroup) < 2 && ctx.Err() == nil {
		time.Sleep(100 * time.Millisecond)
	}
	if scopeProcessGroupCount(t, state.controlGroup) < 2 {
		t.Fatal("scope did not contain a detached child process group")
	}
	if err := stopBoxScope(ctx, id, "", "ffffffffffffffffffffffffffffffff"); err == nil {
		t.Fatal("a replaced scope invocation was accepted")
	}
	stillActive, err := showBoxScope(ctx, unit)
	if err != nil || stillActive.activeState != "active" || stillActive.invocationID != state.invocationID {
		t.Fatalf("replaced-invocation refusal affected live scope: state=%+v err=%v", stillActive, err)
	}
	if err := stopBoxScope(ctx, id, "", state.invocationID); err != nil {
		t.Fatalf("delegated cgroup stop failed: %v", err)
	}
}

// This opt-in test uses the production scope starter with a harmless fake
// workload. It proves the nonce was durable before scope entry, the child
// received no ambient credential/bus/proxy environment, and a detached child
// is stopped by the delegated cgroup rather than the launcher's process group.
func TestBoxScopeStarterPersistsNonceAndStripsEnvironmentLive(t *testing.T) {
	if os.Getenv("BOX_LIVE_SCOPE") != "1" {
		t.Skip("requires a claimed cgroup v2 test host")
	}
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-"+hex.EncodeToString(random[:]))
	reserved, err := runtime.reserveCreatingRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = reserved
	unit, err := boxScopeUnit(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	var launchedNonce, invocation string
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if launchedNonce != "" {
			_ = stopBoxScope(ctx, rec.ID, launchedNonce, invocation)
		}
		cmd := exec.CommandContext(ctx, boxSystemctlPath, "--user", "stop", unit)
		cmd.Env = boxScopeUserEnv()
		_ = cmd.Run() // Exact test-owned unit, only as cleanup after the assertion.
	})
	t.Setenv("BOX_CREDENTIAL_CANARY", "test-only-canary")
	envPath := t.TempDir() + "/child.env"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var done <-chan error
	err = runtime.beginScopeLaunch(ctx, rec, func(ctx context.Context, id, nonce string) (string, error) {
		launchedNonce = nonce
		loaded := store.loadAll()
		if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "creating" ||
			loaded.records[0].ScopeNonce != nonce || loaded.records[0].ScopeInvocation != "" {
			return "", errors.New("starter was entered before durable nonce intent")
		}
		var startErr error
		invocation, done, startErr = startBoxScopeCommand(ctx, id, nonce,
			[]string{boxEnvPath, "-i", "PATH=/usr/bin:/bin", "LANG=C", "/bin/bash", "-c",
				"/usr/bin/env > \"$1\"; setsid /bin/sleep 600 & wait", "box-scope-live", envPath})
		return invocation, startErr
	})
	if err != nil {
		t.Fatal(err)
	}
	var childEnv []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		childEnv, err = os.ReadFile(envPath)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal("scoped child did not write its environment")
	}
	text := string(childEnv)
	for _, forbidden := range []string{"BOX_CREDENTIAL_CANARY=", "DBUS_SESSION_BUS_ADDRESS=", "XDG_RUNTIME_DIR=", "HTTP_PROXY=", "HTTPS_PROXY="} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("scoped child inherited forbidden environment key %s", forbidden)
		}
	}
	if !strings.Contains(text, "PATH=/usr/bin:/bin") || !strings.Contains(text, "LANG=C") {
		t.Fatal("scoped child did not receive the small approved environment")
	}
	ready := store.loadAll()
	if ready.unavailable || len(ready.records) != 1 || ready.records[0].Phase != "ready" ||
		ready.records[0].ScopeNonce != launchedNonce || ready.records[0].ScopeInvocation != invocation {
		t.Fatalf("real scope was not durably bound before ready: %+v", ready)
	}
	unitState, err := showBoxScope(ctx, unit)
	if err != nil || !ownedBoxScopeState(unitState, unit, launchedNonce, invocation) {
		t.Fatal("real starter's scope changed before detached-child check")
	}
	for scopeProcessGroupCount(t, unitState.controlGroup) < 2 && ctx.Err() == nil {
		time.Sleep(100 * time.Millisecond)
	}
	if scopeProcessGroupCount(t, unitState.controlGroup) < 2 {
		t.Fatal("real starter did not contain a detached child process group")
	}
	if _, err := runtime.stopRecordScope(ready.records[0], "stopped"); err != nil {
		t.Fatalf("delegated scope did not stop its detached child: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("scope launcher was not reaped after cgroup stop")
	}
}

func scopeProcessGroupCount(t *testing.T, controlGroup string) int {
	t.Helper()
	procs, err := os.ReadFile(boxCgroupRoot + controlGroup + "/cgroup.procs")
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string]bool{}
	for _, raw := range strings.Fields(string(procs)) {
		pid, err := strconv.Atoi(raw)
		if err != nil {
			t.Fatal(err)
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		text := string(stat)
		fields := strings.Fields(text[strings.LastIndex(text, ")")+2:])
		if len(fields) < 3 {
			t.Fatal("short process stat in Box scope")
		}
		groups[fields[2]] = true // /proc stat field 5: process group.
	}
	return len(groups)
}

func TestBoxScopeRefusesUndelegatedAndForeignSliceLive(t *testing.T) {
	if os.Getenv("BOX_LIVE_SCOPE") != "1" {
		t.Skip("requires a claimed cgroup v2 test host")
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"undelegated", []string{"--property=Delegate=no"}},
		{"foreign slice", []string{"--property=Delegate=yes", "--slice=background.slice"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var random [6]byte
			if _, err := rand.Read(random[:]); err != nil {
				t.Fatal(err)
			}
			id := "bx-" + hex.EncodeToString(random[:])
			unit, err := boxScopeUnit(id)
			if err != nil {
				t.Fatal(err)
			}
			args := append([]string{"--user", "--scope", "--unit=" + unit, "--property=KillMode=control-group"}, tc.args...)
			args = append(args, "/bin/bash", "-c", "setsid sleep 600 & wait")
			cmd := exec.Command("/usr/bin/systemd-run", args...)
			cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", "stop", unit).Run()
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var state boxScopeState
			for {
				state, err = showBoxScope(ctx, unit)
				if err == nil && state.activeState == "active" {
					break
				}
				if ctx.Err() != nil {
					t.Fatalf("negative scope did not start: %v", ctx.Err())
				}
				time.Sleep(100 * time.Millisecond)
			}
			if err := stopBoxScope(ctx, id, "", state.invocationID); err == nil {
				t.Fatal("unowned or undelegated scope was accepted for cgroup.kill")
			}
			state, err = showBoxScope(ctx, unit)
			if err != nil || state.activeState != "active" {
				t.Fatalf("refusal killed a scope it did not own: state=%+v err=%v", state, err)
			}
		})
	}
}

func TestBoxScopeErrorRecordStopsLiveScopeOnRecovery(t *testing.T) {
	if os.Getenv("BOX_LIVE_SCOPE") != "1" {
		t.Skip("requires a claimed cgroup v2 test host")
	}
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	id := "bx-" + hex.EncodeToString(random[:])
	unit, err := boxScopeUnit(id)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/systemd-run", "--user", "--scope", "--unit="+unit,
		"--property=Delegate=yes", "--property=KillMode=control-group",
		"/bin/bash", "-c", "setsid sleep 600 & wait")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", "stop", unit).Run()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var state boxScopeState
	for {
		state, err = showBoxScope(ctx, unit)
		if err == nil && state.activeState == "active" && state.delegate == "yes" &&
			validScopeInvocation(state.invocationID) {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("error-phase scope did not start: %v", ctx.Err())
		}
		time.Sleep(100 * time.Millisecond)
	}
	store := testRecordStore(t)
	rec := testRecord("alpha", id)
	rec.Phase = "error"
	rec.ScopeInvocation = "ffffffffffffffffffffffffffffffff"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	stillActive, err := showBoxScope(ctx, unit)
	if !runtime.unavailable || err != nil || stillActive.activeState != "active" {
		t.Fatalf("foreign error-phase scope was not held safely: unavailable=%t state=%+v err=%v", runtime.unavailable, stillActive, err)
	}
	rec.ScopeInvocation = state.invocationID
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	_ = runtime.RefreshHold("other")
	if runtime.unavailable || runtime.records[rec.Name] == nil || runtime.records[rec.Name].ScopeInvocation != "" {
		t.Fatalf("corrected error-phase scope was not reconciled: unavailable=%t record=%+v", runtime.unavailable, runtime.records[rec.Name])
	}
	ended, err := showBoxScope(ctx, unit)
	if err != nil || ended.activeState == "active" {
		t.Fatalf("recovered error-phase scope remains live: state=%+v err=%v", ended, err)
	}
}

func TestBoxScopePrelaunchNonceStopsCreatingRecordAfterCrash(t *testing.T) {
	if os.Getenv("BOX_LIVE_SCOPE") != "1" {
		t.Skip("requires a claimed cgroup v2 test host")
	}
	var random [22]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	id := "bx-" + hex.EncodeToString(random[:6])
	nonce := hex.EncodeToString(random[6:])
	unit, err := boxScopeUnit(id)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/systemd-run", "--user", "--scope", "--unit="+unit,
		"--description=dcbox-"+nonce, "--property=Delegate=yes", "--property=KillMode=control-group",
		"/bin/bash", "-c", "setsid sleep 600 & wait")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", "stop", unit).Run()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		state, err := showBoxScope(ctx, unit)
		if err == nil && state.activeState == "active" && state.description == "dcbox-"+nonce {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("prelaunch nonce scope did not start: %v", ctx.Err())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err := stopBoxScope(ctx, id, "ffffffffffffffffffffffffffffffff", ""); err == nil {
		t.Fatal("same-name scope with another launch nonce was killed")
	}
	state, err := showBoxScope(ctx, unit)
	if err != nil || state.activeState != "active" {
		t.Fatalf("wrong-nonce refusal affected live scope: state=%+v err=%v", state, err)
	}
	store := testRecordStore(t)
	rec := testRecord("alpha", id)
	rec.ScopeNonce = nonce // Simulate a crash before InvocationID was saved.
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.unavailable || runtime.records[rec.Name] == nil ||
		runtime.records[rec.Name].Phase != "error" || runtime.records[rec.Name].ScopeNonce != "" {
		t.Fatalf("creating scope was not stopped by prelaunch nonce: unavailable=%t record=%+v", runtime.unavailable, runtime.records[rec.Name])
	}
	ended, err := showBoxScope(ctx, unit)
	if err != nil || ended.activeState == "active" {
		t.Fatalf("prelaunch nonce recovery left scope live: state=%+v err=%v", ended, err)
	}
}
