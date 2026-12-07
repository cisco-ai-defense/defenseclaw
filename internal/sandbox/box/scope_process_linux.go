//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// Only failures before exec.Cmd.Start return this marker. A caller can
// clear its saved launch nonce because no scope request reached the host.
var errBoxScopeNeverStarted = errors.New("box scope: launcher never started")

// startBoxScopeCommand starts one process in an owned delegated scope. A
// caller must hold a durable nonce intent and stop the scope on any error.
// The command is reaped independently from the request context.
func startBoxScopeCommand(ctx context.Context, id, nonce string, inner []string) (string, <-chan error, error) {
	args, err := boxScopeCommandArgs(id, nonce, inner)
	if err != nil {
		return "", nil, errors.Join(errBoxScopeNeverStarted, err)
	}
	unit, _ := boxScopeUnit(id) // boxScopeCommandArgs validated the id.
	if err := boxScopePrerequisites(); err != nil {
		return "", nil, errors.Join(errBoxScopeNeverStarted, err)
	}
	cmd := exec.Command(boxSystemdRunPath, args...)
	cmd.Env = boxScopeUserEnv()
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		return "", nil, errors.Join(errBoxScopeNeverStarted, errors.New("box scope: trusted launcher did not start"))
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	fail := func(err error) (string, <-chan error, error) {
		// This is the exact process started above, never a pattern kill.
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		return "", nil, err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	observeCtx, cancelObservation := context.WithTimeout(ctx, 15*time.Second)
	defer cancelObservation()
	for {
		state, err := showBoxScope(observeCtx, unit)
		if err != nil {
			return fail(errors.New("box scope: launched unit could not be inspected"))
		}
		if state.activeState == "active" {
			if !ownedBoxScopeState(state, unit, nonce, "") {
				return fail(errors.New("box scope: launched unit is not an owned delegated Box scope"))
			}
			dirfd, err := openBoxCgroup(unit)
			if err != nil {
				return fail(err)
			}
			killfd, openErr := syscall.Openat(dirfd, "cgroup.kill", syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
			if openErr == nil {
				openErr = syscall.Close(killfd)
			}
			closeErr := syscall.Close(dirfd)
			if openErr != nil || closeErr != nil {
				return fail(errors.New("box scope: delegated cgroup kill is unavailable"))
			}
			again, err := showBoxScope(observeCtx, unit)
			if err != nil || again != state {
				return fail(errors.New("box scope: launched unit changed during inspection"))
			}
			return state.invocationID, done, nil
		}
		select {
		case <-observeCtx.Done():
			return fail(errors.New("box scope: start observation deadline ended"))
		case <-done:
			return "", nil, errors.New("box scope: process exited before an owned scope was ready")
		case <-ticker.C:
		}
	}
}

func boxScopeCommandArgs(id, nonce string, inner []string) ([]string, error) {
	if !validScopeInvocation(nonce) || len(inner) < 5 || inner[0] != boxEnvPath || inner[1] != "-i" ||
		inner[2] != "PATH=/usr/bin:/bin" || inner[3] != "LANG=C" ||
		!filepath.IsAbs(inner[4]) || filepath.Clean(inner[4]) != inner[4] {
		return nil, errors.New("box scope: invalid scoped command")
	}
	unit, err := boxScopeUnit(id)
	if err != nil {
		return nil, err
	}
	args := []string{"--user", "--scope", "--unit=" + unit,
		"--description=dcbox-" + nonce,
		"--property=Delegate=yes", "--property=KillMode=control-group"}
	args = append(args, inner...)
	return args, nil
}

func privateBoxLaunchFile(path string, executable bool) error {
	if !noLinkedComponents(path) {
		return errors.New("box scope: a launch path contains a link")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return errors.New("box scope: a private launch file is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || (executable && info.Mode().Perm()&0o111 == 0) {
		return errors.New("box scope: a private launch file is unavailable")
	}
	if !executable && info.Mode().Perm() != 0o600 {
		return errors.New("box scope: a private launch file is unavailable")
	}
	return nil
}

// preparedBoxPaths accepts only the installed pinned binary and this id's
// private rendered config. Neither path is supplied by the API caller.
func (r *Runtime) preparedBoxPaths(rec *record) (string, string, error) {
	if rec == nil || !validBoxID(rec.ID) {
		return "", "", errors.New("box scope: invalid sandbox id")
	}
	boxBinDir := filepath.Join(r.store.dataDir, "sandbox", "box-bin")
	privateDir := filepath.Join(r.boxRoot, rec.ID, "private")
	for _, dir := range []string{r.store.dataDir, filepath.Join(r.store.dataDir, "sandbox"), boxBinDir,
		r.boxRoot, filepath.Join(r.boxRoot, rec.ID), privateDir} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil {
			return "", "", errors.New("box scope: a private launch directory is unavailable")
		}
	}
	binary := filepath.Join(boxBinDir, "box")
	config := filepath.Join(privateDir, "box.toml")
	if err := privateBoxLaunchFile(binary, true); err != nil {
		return "", "", err
	}
	verifyPin := r.boxPinVerifier
	if verifyPin == nil {
		verifyPin = install.PinnedBinary
	}
	if err := install.VerifyPinnedSet(boxBinDir, "linux", runtime.GOARCH, verifyPin); err != nil {
		return "", "", errors.New("box scope: installed Box set no longer matches its pins")
	}
	if err := privateBoxLaunchFile(config, false); err != nil {
		return "", "", err
	}
	return binary, config, nil
}

// startPreparedBox is the production entry to the durable launch transaction.
// An unexpected box process exit is reconciled through the same cgroup stop
// used by shutdown, including children detached from its process group.
func (r *Runtime) startPreparedBox(ctx context.Context, rec *record) error {
	if rec == nil {
		return errors.New("box scope: missing prepared record")
	}
	r.mu.Lock()
	reserved := r.records[rec.Name] != nil && *r.records[rec.Name] == *rec
	r.mu.Unlock()
	if !reserved {
		return errors.New("box scope: name must be reserved before preparing launch")
	}
	if err := r.boxUserNamespaceReady(); err != nil {
		return err
	}
	binary, config, err := r.preparedBoxPaths(rec)
	if err != nil {
		return err
	}
	starter := r.scopeStarter
	inner := []string{boxEnvPath, "-i", "PATH=/usr/bin:/bin", "LANG=C", binary, "run", "--config", config}
	r.mu.Lock()
	managed := r.renderedHashes[rec.ID].ManagedSet
	r.mu.Unlock()
	if starter == nil || managed {
		if err := managedBoxPolicyScopeReady(); err != nil {
			return err
		}
		if err := managedBoxHostPolicyClean(rec.Harness); err != nil {
			return err
		}
		managedRoot, err := r.managedOverlayReady(rec.ID, rec.Harness)
		if err != nil {
			return err
		}
		if starter == nil {
			if err := probeManagedBoxNamespace(managedRoot); err != nil {
				return err
			}
		}
		inner = managedBoxScopeCommand(managedRoot, binary, config, rec.Harness)
	}
	if starter == nil {
		if err := boxScopePrerequisites(); err != nil {
			return err
		}
		starter = startBoxScopeCommand
	}
	var done <-chan error
	var launchedNonce string
	err = r.beginScopeLaunchWithReady(ctx, rec, func(ctx context.Context, id, nonce string) (string, error) {
		launchedNonce = nonce
		var invocation string
		invocation, done, err = starter(ctx, id, nonce, inner)
		return invocation, err
	}, func(ready *record) {
		// beginScopeLaunchWithReady holds r.mu across this callback and the
		// matching ready-record publication.
		r.watchedScopes[ready.Name] = scopeIdentity{
			id: ready.ID, nonce: ready.ScopeNonce, invocation: ready.ScopeInvocation,
		}
	})
	if err != nil {
		return err
	}
	go r.watchBoxScope(rec.Name, rec.ID, launchedNonce, done)
	return nil
}

// boxUserNamespaceReady is checked before either a name reservation or a
// launch. Checking again at launch closes a host-setting change between the
// two steps. A test-only scope starter skips host kernel inspection.
func (r *Runtime) boxUserNamespaceReady() error {
	if r.scopeStarter != nil {
		return nil
	}
	read := r.appArmorRead
	if read == nil {
		read = os.ReadFile
	}
	state, err := install.ReadAppArmorUserNSState(read)
	if err != nil {
		return errors.New("box scope: AppArmor user namespace restriction cannot be read safely")
	}
	if state == install.AppArmorUserNSOn {
		return errors.New("box scope: restricted user namespaces require a separate trusted launcher")
	}
	return nil
}

func (r *Runtime) watchBoxScope(name, id, nonce string, done <-chan error) {
	r.mu.Lock()
	harness := ""
	if rec := r.records[name]; rec != nil && rec.ID == id {
		harness = rec.Harness
	}
	r.mu.Unlock()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	alerted := false
	watching := true
	for watching {
		select {
		case <-done:
			watching = false
		case <-ticker.C:
			if !alerted && r.reportUserSettingsChange(name, id, harness) {
				alerted = true
			}
		}
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if watched, ok := r.watchedScopes[name]; ok && watched.id == id && watched.nonce == nonce {
		delete(r.watchedScopes, name)
	}
	rec := r.records[name]
	if rec == nil || rec.ID != id || rec.ScopeNonce != nonce || rec.Phase != "ready" {
		r.mu.Unlock()
		return
	}
	copy := *rec
	r.mu.Unlock()
	updated, err := r.stopRecordScope(&copy, "stopped")
	r.mu.Lock()
	r.records[name] = updated
	if err != nil {
		r.unavailable = true
		// Retry this failed stop through the next recovery read. Other
		// scopes still watched by this daemon keep running during reload.
		r.scopeIsolated = nil
	}
	r.mu.Unlock()
	if err != nil {
		r.logf("box runtime: scope could not be reconciled after process exit for %s", name)
	}
}

func (r *Runtime) reportUserSettingsChange(name, id, harness string) bool {
	if !r.userSettingsTampered(id, harness) {
		return false
	}
	r.logf("box runtime: user settings changed during a managed session for %s", name)
	if publisher, ok := r.feed.(interface {
		Publish(sandboxapi.ActivityEvent) sandboxapi.ActivityEvent
	}); ok {
		publisher.Publish(sandboxapi.ActivityEvent{Kind: sandboxapi.ActivityFinding, Sandbox: name,
			Severity: "MEDIUM", Reason: "user_settings_changed",
			Message: "Box user settings changed; system-managed hooks remain enforced."})
	}
	return true
}
