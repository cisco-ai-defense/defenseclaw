// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestSandboxBackendsNamesLaunchPrerequisiteDriftNotPinMismatch(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()
	privateBoxProbeData(t, cfg)
	binDir := filepath.Join(cfg.DataDir, "sandbox", "box-bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"box", "strands-box-contain-trampoline", "strands-box-sock-alias"} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, out := boxProbeApp(cfg, "linux", "amd64", &boxProbeRunner{}, true)
	a.boxPinVerifier = func(string, string, string, string) error { return nil }
	ready := false
	for _, row := range a.BackendsReport(t.Context()).Backends {
		if row.Name == sandboxbackend.Box {
			ready = row.PinVerified != nil && *row.PinVerified
		}
	}
	if !ready {
		t.Fatal("fixture was not launch-ready before drift")
	}
	if err := os.Chmod(cfg.DataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.Backends(context.Background(), BackendsOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "the installed Box set cannot be verified for launch") ||
		strings.Contains(out.String(), "does not match the SHA-256 pin") {
		t.Fatalf("backend status mislabeled permission drift as hash tampering: %s", out.String())
	}
}
