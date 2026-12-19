// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func startSleeper(t *testing.T) (*exec.Cmd, Identity) {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	_, ticks, ok := procStat(cmd.Process.Pid)
	if !ok {
		t.Fatal("read /proc stat of the child")
	}
	uid := uint32(os.Geteuid())
	return cmd, Identity{PID: cmd.Process.Pid, StartIdentity: ticks, UID: &uid}
}

func waitState(t *testing.T, pid int, want byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if state, _, ok := procStat(pid); ok && state == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	state, _, _ := procStat(pid)
	t.Fatalf("pid %d state %q, want %q", pid, state, want)
}

func TestLinuxSignalerFreezeResumeKill(t *testing.T) {
	cmd, id := startSleeper(t)
	s := NewSignaler()
	if !s.Alive(id) {
		t.Fatal("child must verify alive")
	}
	if err := s.Signal(id, OpFreeze); err != nil {
		t.Fatal(err)
	}
	waitState(t, id.PID, 'T')
	if err := s.Signal(id, OpResume); err != nil {
		t.Fatal(err)
	}
	waitState(t, id.PID, 'S')
	if err := s.Signal(id, OpKill); err != nil {
		t.Fatal(err)
	}
	_, _ = cmd.Process.Wait()
	if s.Alive(id) {
		t.Fatal("a killed and reaped child is not alive")
	}
	if err := s.Signal(id, OpResume); !errors.Is(err, ErrGone) {
		t.Fatalf("signal to a reaped pid = %v, want ErrGone", err)
	}
}

func TestLinuxSignalerRefusesChangedIdentity(t *testing.T) {
	_, id := startSleeper(t)
	s := NewSignaler()
	reused := id
	reused.StartIdentity = "1" // another process instance at this pid
	if err := s.Signal(reused, OpKill); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("err %v, want ErrIdentityMismatch", err)
	}
	other := id
	otherUID := *id.UID + 1
	other.UID = &otherUID
	if err := s.Signal(other, OpKill); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("owner change: err %v, want ErrIdentityMismatch", err)
	}
	noOwner := id
	noOwner.UID = nil
	if err := s.Signal(noOwner, OpKill); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("unverified owner: err %v", err)
	}
	if state, _, _ := procStat(id.PID); state == 'Z' {
		t.Fatal("no refused signal may reach the child")
	}
}

func TestLinuxSystemListerReportsVerifiedRows(t *testing.T) {
	cmd, id := startSleeper(t)
	rows, err := SystemLister()()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.PID != cmd.Process.Pid {
			continue
		}
		if r.StartIdentity != id.StartIdentity || r.UID == nil || *r.UID != *id.UID || r.Exe == "" {
			t.Fatalf("row %+v, want start %s uid %d and an exe", r, id.StartIdentity, *id.UID)
		}
		return
	}
	t.Fatal("child not listed")
}
