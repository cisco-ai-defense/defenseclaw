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
