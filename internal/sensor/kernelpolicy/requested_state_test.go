// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package kernelpolicy

import "testing"

// When another kernel backend turns the Tetragon runtime off, the state keeps
// the runtime's off and publishes the drop-in's mode as requested, which the
// lifecycle compares with the configured mode.
func TestStatePublishesTheRequestedModeBesideTheRuntimeMode(t *testing.T) {
	h := newHarness(t, Intent{Mode: ModeOff, Requested: ModeEnforce}, baseTargets)
	h.ctl.persist()
	st, err := ReadState(h.dirs)
	if err != nil {
		t.Fatal(err)
	}
	if st.Intent.Mode != ModeOff || st.Intent.Requested != ModeEnforce || st.Intent.DropinMode() != ModeEnforce {
		t.Fatalf("published intent %+v", st.Intent)
	}
	if want := (Intent{Mode: ModeOff}).Key(); (Intent{Mode: ModeOff, Requested: ModeEnforce}).Key() != want {
		t.Fatal("Requested changed the intent key")
	}
}
