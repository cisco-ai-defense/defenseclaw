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
	"strings"
	"testing"
)

// TestGAP2387VerifyReportsARefusedPublicPolicySummary: verify passed and
// ensure said up_to_date while the hook refused machine-policy.json at 0666.
// VerifyAll reports why, which fails verify and makes ensure apply.
func TestGAP2387VerifyReportsARefusedPublicPolicySummary(t *testing.T) {
	opts := trustTestOptions(t)
	if _, err := WritePublicPolicy(opts, nil); err != nil {
		t.Fatal(err)
	}
	if result, err := VerifyAll(opts, nil); err != nil || result.PublicPolicyProblem != "" {
		t.Fatalf("fresh summary: problem %q, err %v", result.PublicPolicyProblem, err)
	}
	if err := os.Chmod(opts.PublicPolicyPath, 0o666); err != nil {
		t.Fatal(err)
	}
	result, err := VerifyAll(opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result.PublicPolicyProblem, "0666") || !strings.Contains(result.PublicPolicyProblem, "chmod go-w") {
		t.Fatalf("verify does not report the writable summary with its fix: %q", result.PublicPolicyProblem)
	}
	if _, err := WritePublicPolicy(opts, nil); err != nil {
		t.Fatal(err)
	}
	if result, _ := VerifyAll(opts, nil); result.PublicPolicyProblem != "" {
		t.Fatalf("still reported after the rewrite: %q", result.PublicPolicyProblem)
	}
}
