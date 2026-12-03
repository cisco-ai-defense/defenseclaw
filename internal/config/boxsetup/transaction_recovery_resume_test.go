// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestBoxSetupRecoveryResumesItsOwnInterruptedSteps makes every rollback
// write boundary a process-loss boundary. A second invocation must finish
// using the original journal and must not mistake its own partial rollback
// for a later writer.
func TestBoxSetupRecoveryResumesItsOwnInterruptedSteps(t *testing.T) {
	layouts := []struct {
		name, setupPhase string
		prior            bool
		midSwap          bool
	}{
		{"fresh-pre", "config", false, false},
		{"fresh-post", "binary", false, false},
		{"prior-pre", "config", true, false},
		{"prior-mid", "config", true, true},
		{"prior-post", "binary", true, false},
	}
	for _, layout := range layouts {
		steps := []string{"binary", "backup", "record", "side", "config", "stage"}
		if layout.midSwap || layout.setupPhase == "binary" {
			steps = append(steps, "binary-remove")
		}
		for _, step := range steps {
			t.Run(layout.name+"/"+step, func(t *testing.T) {
				in := setupInput(t, layout.prior)
				in.afterPhase = func(at string) error {
					if at == layout.setupPhase {
						panic("setup process loss")
					}
					return nil
				}
				func() {
					defer func() {
						if recover() == nil {
							t.Error("setup crash did not reach its boundary")
						}
					}()
					if err := Apply(context.Background(), in); err != nil {
						t.Errorf("setup ended before crash boundary: %v", err)
					}
				}()
				if layout.midSwap {
					sandboxDir := filepath.Join(in.DataDir, "sandbox")
					if err := os.Rename(filepath.Join(sandboxDir, "box-bin"), filepath.Join(sandboxDir, ".box-setup-previous")); err != nil {
						t.Fatal(err)
					}
				}
				in.afterPhase = nil
				in.afterRecoveryStep = func(at string) {
					if at == step {
						panic("recovery process loss")
					}
				}
				func() {
					defer func() {
						if recover() == nil {
							t.Error("recovery crash did not reach its boundary")
						}
					}()
					if _, err := Recover(context.Background(), in); err != nil {
						t.Errorf("recovery ended before crash boundary: %v", err)
					}
				}()
				journalPath := filepath.Join(in.DataDir, "sandbox", journalName)
				if _, err := os.Lstat(journalPath); err != nil {
					t.Fatalf("interrupted recovery lost its journal: %v", err)
				}
				in.afterRecoveryStep = nil
				recovered, err := Recover(context.Background(), in)
				if err != nil || !recovered {
					t.Fatalf("second recovery refused its own %s state: recovered=%t err=%v", step, recovered, err)
				}
				assertRestored(t, in, layout.prior, "binary")
				if _, err := os.Lstat(in.StageDir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("stage remains after second recovery: %v", err)
				}
			})
		}
	}
}
