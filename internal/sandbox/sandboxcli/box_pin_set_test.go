// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestBoxProbeRequiresEveryInstalledMemberAndConfiguredBinaryPin(t *testing.T) {
	cfg := config.DefaultConfig()
	// Owner-private on every platform, also under an elevated Windows token
	// that would give new folders to the Administrators group.
	cfg.DataDir = testenv.PrivateTempDir(t)
	binDir := testenv.PrivateSubdir(t, cfg.DataDir, "sandbox", "box-bin")
	boxPath := filepath.Join(binDir, "box")
	if err := os.WriteFile(boxPath, []byte("pinned fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	a, _ := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
	a.boxPinVerifier = func(path, _, _, _ string) error {
		if path == boxPath {
			return nil
		}
		return errors.New("changed member")
	}
	boxRow := func() sandboxapi.BackendRow {
		t.Helper()
		for _, row := range a.BackendsReport(context.Background()).Backends {
			if row.Name == sandboxbackend.Box {
				return row
			}
		}
		t.Fatal("Box backend row missing")
		return sandboxapi.BackendRow{}
	}
	if row := boxRow(); !row.Installed || row.PinVerified == nil || *row.PinVerified {
		t.Fatalf("incomplete installed set was accepted: %+v", row)
	}
	for _, name := range []string{"strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("pinned fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a.boxPinVerifier = func(_, _, _, _ string) error { return nil }
	if row := boxRow(); row.PinVerified == nil || !*row.PinVerified {
		t.Fatalf("complete pinned set was refused: row=%+v reason=%v", row,
			install.VerifyPinnedSet(binDir, "linux", "amd64", a.boxPinVerifier))
	}
	custom := filepath.Join(t.TempDir(), "box-custom")
	if err := os.WriteFile(custom, []byte("changed custom binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Sandbox.Box.Binary = custom
	a.boxPinVerifier = func(path, _, _, _ string) error {
		if path == custom {
			return errors.New("custom binary pin failed")
		}
		return nil
	}
	if row := boxRow(); row.PinVerified == nil || *row.PinVerified {
		t.Fatalf("changed configured binary was accepted: %+v", row)
	}
}
