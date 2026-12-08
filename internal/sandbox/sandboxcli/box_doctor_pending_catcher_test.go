// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

func TestBoxDoctorRefusesPendingSetupWithPinnedBinary(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(cfg.DataDir, "sandbox", "box-bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("pinned fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "sandbox", ".box-setup-recovery.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, out := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
	a.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
	a.boxPinVerifier = func(string, string, string, string) error { return nil }
	if _, err := a.UseBackend("box"); err != nil {
		t.Fatal(err)
	}
	if err := a.RunDoctor(context.Background(), DoctorOptions{Output: OutputJSON}); err == nil {
		t.Fatal("doctor accepted an interrupted Box setup")
	}
	var report boxDoctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	for _, check := range report.Checks {
		if check.ID == "box-recovery" {
			if check.Status != openshell.StatusFail || report.Ready {
				t.Fatalf("pending setup check did not fail: %+v", check)
			}
			return
		}
	}
	t.Fatal("doctor omitted the pending Box setup check")
}
