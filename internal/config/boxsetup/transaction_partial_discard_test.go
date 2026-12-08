// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestBoxSetupRecoveryResumesPartlyRemovedSet(t *testing.T) {
	for _, tc := range []struct {
		name, phase string
		prior       bool
	}{
		{"fresh-stage", "config", false},
		{"prior-stage", "config", true},
		{"fresh-binary", "binary", false},
		{"prior-binary", "binary", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := setupInput(t, tc.prior)
			if err := os.WriteFile(filepath.Join(in.StageDir, "helper"), []byte("second pinned binary"), 0o700); err != nil {
				t.Fatal(err)
			}
			in.StagePins["helper"] = fmt.Sprintf("%x", sha256.Sum256([]byte("second pinned binary")))
			in.afterPhase = func(at string) error {
				if at == tc.phase {
					panic("setup process loss")
				}
				return nil
			}
			func() {
				defer func() {
					if recover() == nil {
						t.Error("setup did not reach the crash boundary")
					}
				}()
				if err := Apply(context.Background(), in); err != nil {
					t.Errorf("setup ended before crash boundary: %v", err)
				}
			}()
			in.afterPhase = nil
			in.beforeRecoveryDelete = func(path string) {
				if err := os.Remove(filepath.Join(path, "box")); err != nil {
					t.Fatalf("partial remove fault did not find box binary: %v", err)
				}
				panic("recovery process loss inside recursive delete")
			}
			func() {
				defer func() {
					if recover() == nil {
						t.Error("recovery did not reach the partial-delete boundary")
					}
				}()
				if _, err := Recover(context.Background(), in); err != nil {
					t.Errorf("recovery ended before partial-delete boundary: %v", err)
				}
			}()
			journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
			if _, err := os.Lstat(journalPath); err != nil {
				t.Fatalf("partial delete lost the recovery journal: %v", err)
			}
			in.beforeRecoveryDelete = nil
			j, exists, err := readJournal(journalPath, in.ConfigPath, filepath.Join(in.DataDir, "sandbox"))
			if err != nil || !exists {
				t.Fatalf("partial delete lost a valid journal: exists=%t err=%v", exists, err)
			}
			helper := filepath.Join(j.DiscardDir, "helper")
			original, err := os.ReadFile(helper)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(helper, []byte("later edit"), 0o700); err != nil {
				t.Fatal(err)
			}
			if recovered, err := Recover(context.Background(), in); err == nil || recovered {
				t.Fatalf("edited discard accepted: recovered=%t err=%v", recovered, err)
			}
			if err := os.WriteFile(helper, original, 0o700); err != nil {
				t.Fatal(err)
			}
			foreign := filepath.Join(j.DiscardDir, "foreign")
			if err := os.WriteFile(foreign, []byte("later file"), 0o700); err != nil {
				t.Fatal(err)
			}
			if recovered, err := Recover(context.Background(), in); err == nil || recovered {
				t.Fatalf("added discard entry accepted: recovered=%t err=%v", recovered, err)
			}
			if err := os.Remove(foreign); err != nil {
				t.Fatal(err)
			}
			recovered, err := Recover(context.Background(), in)
			if err != nil || !recovered {
				t.Fatalf("partial deletion of %s blocked second recovery: recovered=%t err=%v", tc.name, recovered, err)
			}
			assertRestored(t, in, tc.prior, "binary")
			if _, err := os.Lstat(j.DiscardDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("recovery left its discard directory behind: %v", err)
			}
			if _, err := os.Lstat(in.StageDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stage remains after second recovery: %v", err)
			}
		})
	}
}
