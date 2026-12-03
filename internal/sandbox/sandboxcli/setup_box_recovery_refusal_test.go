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
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxSetupRecoveryRefusalHasFix(t *testing.T) {
	root := t.TempDir()
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	sandboxDir := filepath.Join(dataDir, "sandbox")
	if err := os.MkdirAll(sandboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dataDir, sandboxDir} {
		if err := safefile.ProtectDirectory(path); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, []byte("config_version: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, ConfigPath: configPath, Backend: sandboxbackend.Box, GOOS: "windows", GOARCH: "amd64"}
	err := a.setupBox(context.Background(), SetupOptions{})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.What == "" || refusal.Why == "" || refusal.Fix == "" {
		t.Fatalf("recovery refusal has no actionable What/Why/Fix: %v", err)
	}
	if _, statErr := os.Lstat(journalPath); statErr != nil {
		t.Fatalf("refusal removed journal: %v", statErr)
	}
}
