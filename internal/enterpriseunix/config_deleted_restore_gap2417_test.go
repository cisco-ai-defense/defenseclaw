// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"os"
	"testing"
)

// TestGAP2417DeletedConfigIsRestoredFromTheCommittedConfig: rm config.yaml on
// managed macOS made the apply trigger's ensure install the default stub (no
// connectors), which overwrote committed-config.yaml, so every user's hook
// denied "not enrolled" and repair and reconcile could not recover. The
// ensure puts the last applied config back instead.
func TestGAP2417DeletedConfigIsRestoredFromTheCommittedConfig(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			h := newTestHost(t, goos)
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0")}))
			applied := h.read(h.env.Layout.ConfigPath)
			committed, err := os.ReadFile(h.env.committedConfigPath())
			if err != nil || string(committed) != applied {
				t.Fatalf("committed config after install: %v", err)
			}
			if err := os.Remove(h.env.P(h.env.Layout.ConfigPath)); err != nil {
				t.Fatal(err)
			}
			r := h.run(Options{Action: ActionEnsure, Reason: ApplyTriggerReason})
			requireOK(t, r)
			if got := h.read(h.env.Layout.ConfigPath); got != applied {
				t.Fatalf("config.yaml after the ensure is not the last applied config:\n%s", got)
			}
			if again, err := os.ReadFile(h.env.committedConfigPath()); err != nil || string(again) != applied {
				t.Fatalf("committed-config.yaml was overwritten: %v\n%s", err, again)
			}
			if !hasWarning(r, codeConfigReverted) {
				t.Fatalf("the ensure did not say it restored config.yaml: %+v", r.Warnings)
			}
		})
	}
}
