// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestBoxDoctorAndBackendsReportPendingSetupEvenWithPinnedBinary(t *testing.T) {
	cfg := config.DefaultConfig()
	// Owner-private on every platform, also under an elevated Windows token
	// that would give new folders to the Administrators group.
	cfg.DataDir = testenv.PrivateTempDir(t)
	sandboxDir := testenv.PrivateSubdir(t, cfg.DataDir, "sandbox")
	binDir := testenv.PrivateSubdir(t, sandboxDir, "box-bin")
	if err := os.WriteFile(filepath.Join(binDir, "box"), []byte("pinned fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("pinned fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sandboxDir, ".box-setup-recovery.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, out := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
	a.ConfigPath = filepath.Join(t.TempDir(), "config.yaml")
	a.boxPinVerifier = func(string, string, string, string) error { return nil }
	if _, err := a.UseBackend("box"); err != nil {
		t.Fatal(err)
	}
	rep := a.BackendsReport(context.Background())
	found := false
	for _, row := range rep.Backends {
		if row.Name != sandboxbackend.Box {
			continue
		}
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		found = row.Installed && row.PinVerified != nil && *row.PinVerified &&
			bytes.Contains(raw, []byte(`"recovery_pending":true`))
	}
	if !found {
		t.Fatal("backends hid a pending setup behind a pinned Box binary")
	}
	if err := a.RunDoctor(context.Background(), DoctorOptions{Output: OutputJSON}); err == nil {
		t.Fatal("doctor accepted an interrupted Box setup")
	}
	var doctor boxDoctorReport
	if err := json.Unmarshal(out.Bytes(), &doctor); err != nil {
		t.Fatal(err)
	}
	for _, check := range doctor.Checks {
		if check.ID == "box-recovery" {
			if check.Status != openshell.StatusFail || doctor.Ready {
				t.Fatalf("pending setup check did not fail: %+v", check)
			}
			return
		}
	}
	t.Fatal("doctor omitted a pending setup check")
}
