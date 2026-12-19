//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// The helper's source turns the store into the kernel layer's demand:
// disengaged with no file, a terminate stop once state.json names one.
func TestEmergencyStopSourceReadsTheStore(t *testing.T) {
	if emergencyStopSource(nil, nil) != nil || emergencyStopStore(managed.StandaloneLayout{}) != nil {
		t.Fatal("no layout must be no layer")
	}
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: emergencystop.OSSLayout(t.TempDir())})
	source := emergencyStopSource(store, nil)
	now := time.Now()
	if d := source(now); d.Engaged || d.Active() {
		t.Fatalf("empty store %+v", d)
	}
	state := emergencystop.NewEmptyState()
	state.Epoch = 5
	state.ActiveDirectives = []emergencystop.ActiveDirective{{
		IngestedAt: now.UTC().Format(time.RFC3339),
		Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: "es-test-1", Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: emergencystop.ModeTerminate, Scope: emergencystop.Scope{All: true}, Reason: "INC-0: test",
		},
	}}
	if _, err := store.WriteState(state); err != nil {
		t.Fatal(err)
	}
	d := source(now)
	if !d.Active() || d.Epoch != 5 || d.StrictestMode() != emergencystop.ModeTerminate {
		t.Fatalf("engaged store %+v", d)
	}
}

// S1's list names DefenseClaw's executables only.
func TestEmergencyOwnBinariesAreDefenseClawOnly(t *testing.T) {
	dir := filepath.Join("/opt", "defenseclaw", "bin")
	own := emergencyOwnBinaries(dir)
	if len(own) == 0 {
		t.Fatal("no own binaries")
	}
	for _, binary := range own {
		if !strings.HasPrefix(filepath.Base(binary), "defenseclaw") {
			t.Fatalf("%s is not DefenseClaw's", binary)
		}
	}
	found := false
	for _, binary := range own {
		found = found || binary == filepath.Join(dir, "defenseclaw-hook")
	}
	if !found {
		t.Fatalf("the hook is not exempt: %v", own)
	}
	if len(own) > 3*2*len(kernelpolicy.DefaultEmergencyOwnNames) {
		t.Fatalf("%d own binaries for %d names", len(own), len(kernelpolicy.DefaultEmergencyOwnNames))
	}
}
