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

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

// TestGAP2371BusyVerifyIsNotPrintedAsAFailure: a verify that met another
// lifecycle run printed "✗ verify failed" and "Error: verify failed" with
// exit 75, while its only line said "this is not a failure and needs no
// repair". The headline and the error line say another run is still going;
// exit 75 stays.
func TestGAP2371BusyVerifyIsNotPrintedAsAFailure(t *testing.T) {
	result := enterprisestatus.New("verify", "", "darwin", "1.0.11")
	result.Installed = true
	result.AddError("lifecycle_busy", "a configuration change is being applied; this is not a failure")
	result.ExitCode = 75
	var out bytes.Buffer
	if err := printLifecycleResult(&out, result, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "verify failed") || !strings.Contains(out.String(), "another lifecycle run is still going") {
		t.Fatalf("busy verify headline:\n%s", out.String())
	}
	err := lifecycleFailure(result, false, "defenseclaw-gateway enterprise macos repair")
	if err == nil || strings.Contains(err.Error(), "failed") || strings.Contains(err.Error(), "repair") {
		t.Fatalf("busy verify error line: %v", err)
	}
	// A real failure next to the busy error is still a failure.
	result.AddError("verify_failed", "something else")
	if err := lifecycleFailure(result, false, ""); err == nil || !strings.Contains(err.Error(), "verify failed") {
		t.Fatalf("mixed failure: %v", err)
	}
}
