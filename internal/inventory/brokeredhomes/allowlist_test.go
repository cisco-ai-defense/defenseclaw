// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package brokeredhomes

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/inventory/aicatalog"
)

func TestNewBrokeredHomeAllowlist(t *testing.T) {
	sigs, err := aicatalog.LoadAISignatures()
	if err != nil {
		t.Fatalf("LoadAISignatures: %v", err)
	}
	allow := NewBrokeredHomeAllowlist(sigs)
	if len(allow.Paths()) == 0 {
		t.Fatal("NewBrokeredHomeAllowlist returned empty allowlist")
	}
}
