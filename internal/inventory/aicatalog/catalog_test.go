// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package aicatalog

import "testing"

func TestLoadAISignatures(t *testing.T) {
	sigs, err := LoadAISignatures()
	if err != nil {
		t.Fatalf("LoadAISignatures: %v", err)
	}
	if len(sigs) == 0 {
		t.Fatal("LoadAISignatures returned empty catalog")
	}
}
