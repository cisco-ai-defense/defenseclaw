//go:build linux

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

package shirudo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStatusSnapshotTrustAndFreshness(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"schema":1,"status":"ok","is_target":true,"lsm_attached":true}`)
	now := time.Now().Add(time.Second)
	owner := uint32(os.Getuid())
	if raw, err := readStatusFile(path, owner, now); err != nil || len(raw) == 0 {
		t.Fatalf("fresh trusted status: %q, %v", raw, err)
	}
	if err := os.Chmod(dir, 0722); err != nil {
		t.Fatal(err)
	}
	if _, err := readStatusFile(path, owner, now); err == nil {
		t.Fatal("writable status directory accepted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := readStatusFile(path, owner+1, now); err == nil {
		t.Fatal("foreign directory owner accepted")
	}
	foreignFile := unix.Stat_t{Mode: unix.S_IFREG | 0600, Uid: owner + 1, Size: 1,
		Mtim: unix.Timespec{Sec: now.Unix(), Nsec: int64(now.Nanosecond())}}
	if err := trustedStatusStat(foreignFile, owner, now); err == nil {
		t.Fatal("foreign status file owner accepted")
	}
	if _, err := readStatusFile(path, owner, now.Add(91*time.Second)); err == nil {
		t.Fatal("stale status accepted")
	}
	if _, err := readStatusFile(path, owner, now.Add(-time.Minute)); err == nil {
		t.Fatal("future status accepted")
	}
	if err := os.Chmod(path, 0620); err != nil {
		t.Fatal(err)
	}
	if _, err := readStatusFile(path, owner, now); err == nil {
		t.Fatal("group-writable status accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "same-owner-target.json")
	if err := os.WriteFile(target, []byte(`{"schema":1,"status":"ok"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readStatusFile(path, owner, time.Now().Add(time.Second)); err == nil {
		t.Fatal("same-owner symlink status accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(strings.Repeat("x", maxOutput+1))
	if _, err := readStatusFile(path, owner, now); err == nil {
		t.Fatal("oversized status accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStatusFile(path, owner, now); err == nil {
		t.Fatal("fifo status accepted")
	}
}

func TestStatusSnapshotRunnerOnlyAcceptsStatus(t *testing.T) {
	if _, err := StatusFileRunner(nil)(context.Background(), "upatch", "load"); err == nil {
		t.Fatal("status snapshot runner accepted an execution command")
	}
	trustedCalled := false
	denied := StatusFileRunner(func(path string) bool {
		trustedCalled = true
		if path != RuntimeBinary {
			t.Fatalf("trust callback checked %q instead of the resolved runtime", path)
		}
		return false
	})
	if _, err := denied(context.Background(), "status", "--json"); !errors.Is(err, ErrUntrusted) || !trustedCalled {
		t.Fatalf("untrusted runtime accepted or not checked: called=%v err=%v", trustedCalled, err)
	}
}

func TestStatusSnapshotWriterPublishesOnlyCompleteStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	old := []byte(`{"schema":1,"status":"degraded"}`)
	if err := os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	fail := Runner(func(context.Context, ...string) ([]byte, error) { return nil, errors.New("runtime failed") })
	if err := writeStatusFile(context.Background(), fail, path, uint32(os.Getuid())); err == nil {
		t.Fatal("runtime failure accepted")
	}
	if got, _ := os.ReadFile(path); string(got) != string(old) {
		t.Fatalf("old snapshot changed on failure: %q", got)
	}
	invalid := Runner(func(context.Context, ...string) ([]byte, error) {
		return []byte(`{"schema":1,"status":"unknown"}`), nil
	})
	if err := writeStatusFile(context.Background(), invalid, path, uint32(os.Getuid())); err == nil {
		t.Fatal("unknown verdict published")
	}
	if got, _ := os.ReadFile(path); string(got) != string(old) {
		t.Fatalf("old snapshot changed on invalid output: %q", got)
	}
	good := []byte(`{"schema":1,"status":"ok","is_target":true,"lsm_attached":true}`)
	oldLink := filepath.Join(dir, "old-status-link.json")
	if err := os.Link(path, oldLink); err != nil {
		t.Fatal(err)
	}
	run := Runner(func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) != 2 || args[0] != "status" || args[1] != "--json" {
			t.Fatalf("unexpected runtime command %v", args)
		}
		return good, nil
	})
	if err := writeStatusFile(context.Background(), run, path, uint32(os.Getuid())); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(good) {
		t.Fatalf("published %q", got)
	}
	if got, _ := os.ReadFile(oldLink); string(got) != string(old) {
		t.Fatalf("publisher modified the prior inode in place: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("staging files remain: %v, %v", entries, err)
	}
	if got, err := readStatusFile(path, uint32(os.Getuid()), time.Now().Add(time.Second)); err != nil || string(got) != string(good) {
		t.Fatalf("published status is not trusted: %q, %v", got, err)
	}
}

// TestStatusSnapshotRunnerRereadsEveryCall pins the runner the sensor helper
// uses: each status call reads the snapshot again, so a changed snapshot is
// answered at once and one past the 90-second window is refused, even when
// an earlier call accepted it (GAP-2896).
func TestStatusSnapshotRunnerRereadsEveryCall(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	first := `{"schema":1,"status":"ok","is_target":true,"lsm_attached":true}`
	if err := os.WriteFile(path, []byte(first), 0600); err != nil {
		t.Fatal(err)
	}
	written := time.Now()
	if err := os.Chtimes(path, written, written); err != nil {
		t.Fatal(err)
	}
	clock := written.Add(89 * time.Second)
	run := statusFileRunner(func(string) bool { return true }, path, uint32(os.Getuid()), func() time.Time { return clock })
	if raw, err := run(context.Background(), "status", "--json"); err != nil || string(raw) != first {
		t.Fatalf("status at age 89 s: %q, %v", raw, err)
	}
	clock = written.Add(91 * time.Second)
	if raw, err := run(context.Background(), "status", "--json"); err == nil {
		t.Fatalf("status accepted at age 91 s after an earlier read: %q", raw)
	}
	second := `{"schema":1,"status":"degraded","is_target":true,"lsm_attached":false}`
	if err := os.WriteFile(path, []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, clock, clock); err != nil {
		t.Fatal(err)
	}
	if raw, err := run(context.Background(), "status", "--json"); err != nil || string(raw) != second {
		t.Fatalf("rewritten status: %q, %v (want the new snapshot)", raw, err)
	}
}
