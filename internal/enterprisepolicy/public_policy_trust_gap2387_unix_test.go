//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func trustTestOptions(t *testing.T) Options {
	t.Helper()
	opts := publishTestOptions(t)
	opts.SkipTrustChecks = false
	previous := trustedOwner
	uid := uint32(os.Getuid())
	trustedOwner = func(owner uint32) bool { return owner == uid }
	t.Cleanup(func() { trustedOwner = previous })
	if err := os.Chmod(opts.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	return opts
}

// TestGAP2387WritablePublicPolicySummaryIsReportedAndRewritten: an
// administrator's chmod 666 of machine-policy.json makes the hook refuse it
// and deny every managed call, while verify passed and ensure said
// up_to_date, and repair failed without the fix. Verify must report it and
// the publish must rewrite it root-owned 0644.
func TestGAP2387WritablePublicPolicySummaryIsReportedAndRewritten(t *testing.T) {
	opts := trustTestOptions(t)
	if _, err := WritePublicPolicy(opts, nil); err != nil {
		t.Fatal(err)
	}
	path := opts.PublicPolicyPath
	if result, err := VerifyAll(opts, nil); err != nil || result.PublicPolicyProblem != "" {
		t.Fatalf("fresh summary: problem %q, err %v", result.PublicPolicyProblem, err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	result, err := VerifyAll(opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.PublicPolicyProblem, "0666") || !strings.Contains(result.PublicPolicyProblem, "chmod go-w") {
		t.Fatalf("verify does not report the writable summary with its fix: %q", result.PublicPolicyProblem)
	}
	changed, err := WritePublicPolicy(opts, nil)
	if err != nil || !changed {
		t.Fatalf("publish did not rewrite the writable summary: changed %v err %v", changed, err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("summary mode after publish: %v %v", info, err)
	}
	if result, _ := VerifyAll(opts, nil); result.PublicPolicyProblem != "" {
		t.Fatalf("still reported after the rewrite: %q", result.PublicPolicyProblem)
	}
	// A writable folder above it is not the file's own problem: it is left
	// to the folder rules and the publish still fails.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(path), 0o755) })
	if _, err := WritePublicPolicy(opts, nil); err == nil {
		t.Fatal("publish replaced a summary under a world-writable folder")
	}
}

// TestGAP2346UntrustedPolicyFileMessagesNameTheFix: a machine policy file
// chowned to a non-root account (an admin-group member on macOS) was
// refused with "owner uid N is not an administrator", and a writable one
// with its mode, neither naming the fix.
func TestGAP2346UntrustedPolicyFileMessagesNameTheFix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "90-defenseclaw.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	previous := trustedOwner
	trustedOwner = func(uint32) bool { return false }
	t.Cleanup(func() { trustedOwner = previous })
	err := validateTrustedElement(path, false)
	if err == nil || !strings.Contains(err.Error(), "is not root") || !strings.Contains(err.Error(), "chown root") ||
		!strings.Contains(err.Error(), "run repair") || strings.Contains(err.Error(), "not an administrator") {
		t.Fatalf("owner refusal does not name the fix: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	err = validateTrustedElement(path, false)
	if err == nil || !strings.Contains(err.Error(), "chmod go-w") || !strings.Contains(err.Error(), "run repair") {
		t.Fatalf("mode refusal does not name the fix: %v", err)
	}
}
