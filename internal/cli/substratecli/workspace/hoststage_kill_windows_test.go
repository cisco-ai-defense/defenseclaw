//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package workspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWindowsNextStartReclaimsKilledUploadStage(t *testing.T) {
	if os.Getenv("DC_STAGE_CHILD") == "1" {
		data, project, ready := os.Getenv("DC_STAGE_DATA"), os.Getenv("DC_STAGE_PROJECT"), os.Getenv("DC_STAGE_READY")
		prepared, err := Preflight(t.Context(), StartOptions{Project: project, DataDir: data, MaxBytes: 1 << 20})
		if err != nil || prepared.host == nil {
			os.Exit(3)
		}
		// Publish atomically so the parent cannot observe a freshly created
		// zero-byte ready file before WriteFile flushes the directory path.
		tmp := ready + ".tmp"
		if err := os.WriteFile(tmp, []byte(prepared.host.dir), 0o600); err != nil {
			os.Exit(4)
		}
		if err := os.Rename(tmp, ready); err != nil {
			os.Exit(5)
		}
		for {
			time.Sleep(time.Hour) // the parent kills this process, bypassing Close
		}
	}
	data, project := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsNextStartReclaimsKilledUploadStage$", "-test.count=1")
	cmd.Env = append(os.Environ(), "DC_STAGE_CHILD=1", "DC_STAGE_DATA="+data, "DC_STAGE_PROJECT="+project, "DC_STAGE_READY="+ready)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var old string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(ready)
		if err == nil {
			if dir := strings.TrimSpace(string(b)); dir != "" {
				old = dir
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if old == "" {
		t.Fatal("child did not finish staging")
	}
	if _, err := os.Stat(filepath.Join(old, "upload.tar")); err != nil {
		t.Fatalf("killed child's upload stage: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	prepared, err := Preflight(t.Context(), StartOptions{Project: project, DataDir: data, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("next start left the killed stage: %v", err)
	}
}
