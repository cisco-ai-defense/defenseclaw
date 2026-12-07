//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
)

func TestBoxLaunchRefusesUnknownAppArmorStateBeforePaths(t *testing.T) {
	for _, tc := range []struct {
		name    string
		read    func(string) ([]byte, error)
		wantErr string
	}{
		{name: "malformed", read: func(string) ([]byte, error) { return []byte("unknown\n"), nil }, wantErr: "AppArmor user namespace restriction cannot be read safely"},
		{name: "unreadable", read: func(string) ([]byte, error) { return nil, os.ErrPermission }, wantErr: "AppArmor user namespace restriction cannot be read safely"},
		{name: "absent", read: func(string) ([]byte, error) { return nil, os.ErrNotExist }, wantErr: "a private launch directory is unavailable"},
		{name: "off", read: func(string) ([]byte, error) { return []byte("0\n"), nil }, wantErr: "a private launch directory is unavailable"},
		{name: "on", read: func(string) ([]byte, error) { return []byte("1\n"), nil }, wantErr: "restricted user namespaces require a separate trusted launcher"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := testRecord("alpha", "bx-000000000019")
			readCalled := false
			r := &Runtime{
				runtimeCore: runtimeCore{records: map[string]*record{rec.Name: rec},
					store: newRecordStore(filepath.Join(t.TempDir(), "missing"))},
				appArmorRead: func(path string) ([]byte, error) {
					readCalled = true
					return tc.read(path)
				},
			}
			err := r.startPreparedBox(t.Context(), rec)
			if !readCalled || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("launch preflight did not reach the expected boundary: read=%v err=%v want=%q", readCalled, err, tc.wantErr)
			}
		})
	}
}

func TestBoxScopeCommandRequiresCleanChildEnvironment(t *testing.T) {
	id := "bx-000000000016"
	nonce := "0123456789abcdef0123456789abcdef"
	inner := []string{boxEnvPath, "-i", "PATH=/usr/bin:/bin", "LANG=C", "/bin/true"}
	args, err := boxScopeCommandArgs(id, nonce, inner)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"--user", "--scope", "--unit=defenseclaw-box-" + id + ".scope",
		"--description=dcbox-" + nonce, "--property=Delegate=yes", "--property=KillMode=control-group"}
	want = append(want, inner...)
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("scope command did not bind ownership and strip child environment: got=%v want=%v", args, want)
	}
	for _, bad := range [][]string{
		{boxEnvPath, "PATH=/usr/bin:/bin", "LANG=C", "/bin/true"},
		{boxEnvPath, "-i", "DBUS_SESSION_BUS_ADDRESS=host", "LANG=C", "/bin/true"},
		{boxEnvPath, "-i", "PATH=/usr/bin:/bin", "LANG=C", "TOKEN=ambient"},
	} {
		if _, err := boxScopeCommandArgs(id, nonce, bad); err == nil {
			t.Fatalf("scope command accepted an unsafe child environment: %v", bad)
		}
	}
}

func TestBoxScopeCommandInvalidInputNeverStarts(t *testing.T) {
	invocation, done, err := startBoxScopeCommand(t.Context(), "bx-000000000097",
		"0123456789abcdef0123456789abcdef", []string{"/bin/true"})
	if invocation != "" || done != nil || !errors.Is(err, errBoxScopeNeverStarted) {
		t.Fatalf("invalid prestart command did not prove no launch: invocation=%q done=%v err=%v", invocation, done, err)
	}
}

func TestBoxPreparedLaunchRefusesChangedBinaryAndWeakConfig(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000019")
	binDir := filepath.Join(store.dataDir, "sandbox", "box-bin")
	privateDir := filepath.Join(runtime.boxRoot, rec.ID, "private")
	for _, dir := range []string{binDir, runtime.boxRoot, filepath.Dir(privateDir), privateDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	boxPath := filepath.Join(binDir, "box")
	if err := os.WriteFile(boxPath, []byte("changed binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(privateDir, "box.toml")
	if err := os.WriteFile(configPath, []byte("name = 'test'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runtime.preparedBoxPaths(rec); err == nil {
		t.Fatal("changed Box binary passed the launch pin")
	}
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := privateBoxLaunchFile(configPath, false); err == nil {
		t.Fatal("world-readable Box config was accepted for launch")
	}
	linked := filepath.Join(privateDir, "linked.toml")
	if err := os.Symlink(configPath, linked); err != nil {
		t.Fatal(err)
	}
	if err := privateBoxLaunchFile(linked, false); err == nil {
		t.Fatal("linked Box config was accepted for launch")
	}
}

func TestBoxStartPreparedBindsScopeBeforeReadyAndStopsOnExit(t *testing.T) {
	store := testRecordStore(t)
	stopped := make(chan struct{})
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
		if id != "bx-000000000020" || !validScopeInvocation(nonce) ||
			invocation != "0123456789abcdef0123456789abcdef" {
			return errors.New("prepared Box stopped the wrong scope")
		}
		close(stopped)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000020")
	binDir := filepath.Join(store.dataDir, "sandbox", "box-bin")
	privateDir := filepath.Join(runtime.boxRoot, rec.ID, "private")
	for _, dir := range []string{binDir, runtime.boxRoot, filepath.Dir(privateDir), privateDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	boxPath := filepath.Join(binDir, "box")
	configPath := filepath.Join(privateDir, "box.toml")
	if err := os.WriteFile(boxPath, []byte("test-only binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("test-only binary"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(configPath, []byte("name = 'test'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	verifiedPins := 0
	runtime.boxPinVerifier = func(path, goos, goarch, name string) error {
		if path != filepath.Join(binDir, name) || goos != "linux" || goarch == "" {
			t.Fatal("prepared Box verified the wrong binary pin")
		}
		verifiedPins++
		return nil
	}
	done := make(chan error, 1)
	runtime.scopeStarter = func(_ context.Context, id, nonce string, inner []string) (string, <-chan error, error) {
		loaded := store.loadAll()
		if verifiedPins != 3 || id != rec.ID || loaded.unavailable || len(loaded.records) != 1 ||
			loaded.records[0].Phase != "creating" || loaded.records[0].ScopeNonce != nonce ||
			loaded.records[0].ScopeInvocation != "" {
			t.Fatal("prepared Box starter ran before pin check and durable nonce intent")
		}
		if len(inner) != 8 || inner[0] != boxEnvPath || inner[1] != "-i" ||
			inner[4] != boxPath || inner[5] != "run" || inner[6] != "--config" || inner[7] != configPath {
			t.Fatalf("prepared Box did not invoke the pinned binary with private config: %v", inner)
		}
		return "0123456789abcdef0123456789abcdef", done, nil
	}
	runtime.records[rec.Name] = rec // Create reserved the name before preparation.
	if err := runtime.startPreparedBox(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	loaded := store.loadAll()
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "ready" ||
		!validScopeInvocation(loaded.records[0].ScopeNonce) ||
		loaded.records[0].ScopeInvocation != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("prepared Box launch was not durably ready: %+v", loaded)
	}
	done <- nil
	close(done)
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("prepared Box launcher exit did not stop the scope")
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		loaded = store.loadAll()
		if !loaded.unavailable && len(loaded.records) == 1 && loaded.records[0].Phase == "stopped" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].Phase != "stopped" ||
		loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("prepared Box scope exit was not durably stopped: %+v", loaded)
	}
}

func TestBoxScopeExitWatcherStopsAndDurablyDemotes(t *testing.T) {
	store := testRecordStore(t)
	stops := 0
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(_ context.Context, id, nonce, invocation string) error {
		stops++
		if id != "bx-000000000017" || nonce != "fedcba9876543210fedcba9876543210" ||
			invocation != "0123456789abcdef0123456789abcdef" {
			t.Fatal("exit watcher stopped the wrong scope")
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000017")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime.records[rec.Name] = rec
	done := make(chan error, 1)
	done <- nil
	close(done)
	runtime.watchBoxScope(rec.Name, rec.ID, rec.ScopeNonce, done)
	loaded := store.loadAll()
	if stops != 1 || runtime.unavailable || loaded.unavailable || len(loaded.records) != 1 ||
		loaded.records[0].Phase != "stopped" || loaded.records[0].ScopeNonce != "" || loaded.records[0].ScopeInvocation != "" {
		t.Fatalf("exited Box scope was not stopped and durably demoted: stops=%d load=%+v", stops, loaded)
	}
}

func TestBoxScopeExitWatcherPreservesIdentityOnFailedStop(t *testing.T) {
	store := testRecordStore(t)
	runtime, err := New(Options{DataDir: store.dataDir, scopeStopper: func(context.Context, string, string, string) error {
		return errors.New("scope remains")
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000018")
	rec.Phase = "ready"
	rec.StartedAt = time.Now().UTC()
	rec.ScopeNonce = "fedcba9876543210fedcba9876543210"
	rec.ScopeInvocation = "0123456789abcdef0123456789abcdef"
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	runtime.records[rec.Name] = rec
	done := make(chan error, 1)
	done <- errors.New("agent exited")
	close(done)
	runtime.watchBoxScope(rec.Name, rec.ID, rec.ScopeNonce, done)
	loaded := store.loadAll()
	if !runtime.unavailable || runtime.Holds("another-name") != backend.Unavailable ||
		loaded.unavailable || len(loaded.records) != 1 || loaded.records[0].ScopeNonce != rec.ScopeNonce ||
		runtime.records[rec.Name].ScopeNonce != rec.ScopeNonce {
		t.Fatalf("failed exit stop lost the live scope identity: %+v", loaded)
	}
}
