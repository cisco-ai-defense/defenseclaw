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
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxProbeChecksConfiguredCustomBinaryPinIndependently(t *testing.T) {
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
	a, _ := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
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
	a.boxPinVerifier = func(string, string, string, string) error { return nil }
	if row := boxRow(); row.PinVerified == nil || !*row.PinVerified {
		t.Fatalf("complete installed set was not the healthy control: %+v", row)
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
