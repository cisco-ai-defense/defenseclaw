//go:build windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNtCallErrorMapsTerminatingToGone(t *testing.T) {
	if err := ntCallError("NtSuspendProcess", 0); err != nil {
		t.Fatalf("STATUS_SUCCESS: %v", err)
	}
	if err := ntCallError("NtSuspendProcess", 0xC000010A); !errors.Is(err, ErrGone) {
		t.Fatalf("STATUS_PROCESS_IS_TERMINATING: got %v, want ErrGone", err)
	}
	// STATUS_ACCESS_DENIED stays an error naming the call, never ErrGone.
	err := ntCallError("NtResumeProcess", 0xC0000022)
	if err == nil || errors.Is(err, ErrGone) || !errors.Is(err, windows.NTStatus(0xC0000022)) {
		t.Fatalf("STATUS_ACCESS_DENIED: got %v", err)
	}
}
