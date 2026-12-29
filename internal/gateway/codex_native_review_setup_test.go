// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCodexNativeReviewFindsTheNpmPlatformBinaryWithoutRunningTheWrapper(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Codex launcher layout")
	}
	root := filepath.Join(t.TempDir(), "node_modules", "@openai", "codex")
	wrapper := filepath.Join(root, "bin", "codex.js")
	if got, err := nativeCodexReviewExecutable(wrapper); err == nil {
		t.Fatalf("expected the missing Mach-O to be refused, got %q", got)
	}
	arch, triple := "arm64", "aarch64-apple-darwin"
	if runtime.GOARCH == "amd64" {
		arch, triple = "x64", "x86_64-apple-darwin"
	}
	binary := filepath.Join(root, "node_modules", "@openai", "codex-darwin-"+arch, "vendor", triple, "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(binary), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := nativeCodexReviewExecutable(wrapper); err != nil || got != want {
		t.Fatalf("resolved %q, want %q (%v)", got, want, err)
	}
}
