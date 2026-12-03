// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package workspace

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/procidentity"
)

func TestSweepHostStagesKeepsLiveAndRemovesDead(t *testing.T) {
	data := t.TempDir()
	root := hostDir(data)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, ok := procidentity.Of(os.Getpid())
	if !ok {
		t.Fatal("cannot identify this test process")
	}
	for _, tc := range []struct {
		name, owner string
		kept        bool
	}{
		{".preflight-live", strconv.Itoa(os.Getpid()) + "\n" + identity, true},
		{".preflight-dead", strconv.Itoa(os.Getpid()) + "\n" + identity + "-old", false},
		{"record", "", true},
	} {
		dir := filepath.Join(root, tc.name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if tc.owner != "" {
			if err := os.WriteFile(filepath.Join(dir, ".owner"), []byte(tc.owner), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	sweepHostStages(data)
	for _, tc := range []struct {
		name string
		kept bool
	}{{".preflight-live", true}, {".preflight-dead", false}, {"record", true}} {
		_, err := os.Stat(filepath.Join(root, tc.name))
		if (err == nil) != tc.kept {
			t.Errorf("%s present = %t, want %t: %v", tc.name, err == nil, tc.kept, err)
		}
	}
}

func TestSweepHostStagesReclaimsOldUnmarkedStageOnly(t *testing.T) {
	data := t.TempDir()
	root := hostDir(data)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".preflight-old-unmarked", ".preflight-recent-unmarked"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "upload.tar"), []byte("staged"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := filepath.Join(root, ".preflight-old-unmarked")
	aged := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, aged, aged); err != nil {
		t.Fatal(err)
	}
	sweepHostStages(data)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("old unmarked stage remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".preflight-recent-unmarked", "upload.tar")); err != nil {
		t.Fatalf("recent unmarked stage was removed: %v", err)
	}
}

func TestSweepHostStagesDistinguishesUnreadableFromAbsentOwner(t *testing.T) {
	for _, tc := range []struct {
		name       string
		identityOK bool
		identity   string
		absent     bool
		ended      bool
		old        bool
		wantKeep   bool
	}{
		{"unreadable recent", false, "", false, false, false, true},
		{"unreadable old", false, "", false, false, true, false},
		{"confirmed absent", false, "", true, false, false, false},
		{"confirmed ended", false, "", false, true, false, false},
		{"ended with readable identity", true, "same", false, true, false, false},
		{"different identity", true, "different", false, false, false, false},
		{"same identity", true, "same", false, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := t.TempDir()
			dir := filepath.Join(hostDir(data), ".preflight-owned")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			ownerFile := filepath.Join(dir, ".owner")
			if err := os.WriteFile(ownerFile, []byte("123\nsame"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.old {
				aged := time.Now().Add(-2 * time.Hour)
				if err := os.Chtimes(ownerFile, aged, aged); err != nil {
					t.Fatal(err)
				}
			}
			sweepHostStagesWith(data,
				func(pid int) (string, bool) {
					if pid != 123 {
						t.Fatalf("identity pid = %d", pid)
					}
					return tc.identity, tc.identityOK
				},
				func(pid int) bool { return tc.absent },
				func(pid int) bool { return tc.ended },
			)
			_, err := os.Stat(dir)
			if (err == nil) != tc.wantKeep {
				t.Fatalf("stage present = %t, want %t: %v", err == nil, tc.wantKeep, err)
			}
		})
	}
}
