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

package enterpriseunix

import (
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// With a Shirudo (or native) backend the helper runs its Tetragon runtime in
// mode off and publishes the drop-in's mode as Requested. ensure must take
// that as the applied mode: it restarts a helper that ran another mode once,
// settles to a no-op, and neither status nor verify reports the mode as not
// applied. Comparing the Tetragon runtime's off with the configured mode
// rolled every Shirudo config back.
func TestEnsureAppliesANonTetragonBackendWhoseHelperRunsTetragonOff(t *testing.T) {
	for _, backend := range []string{"shirudo", "native"} {
		t.Run(backend, func(t *testing.T) {
			h := newTestHost(t, "linux")
			requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"),
				ConfigFile: kernelTestConfig(t, h, "    mode: observe\n    backend: "+backend+"\n", true)}))
			h.services.active[unitSensorHelper] = true
			published := func(intent kernelpolicy.IntentStatus) {
				h.writeTetragonState(kernelpolicy.FileState{Version: 1, UpdatedAt: time.Now(), KernelPolicy: kernelpolicy.Digest(),
					Effective: string(intent.Mode), InSync: true, Intent: intent})
			}
			published(kernelpolicy.IntentStatus{Mode: kernelpolicy.ModeConsume})
			helper := func(unit Unit) {
				if unit.Name == unitSensorHelper {
					published(kernelpolicy.IntentStatus{Mode: kernelpolicy.ModeOff, Requested: kernelpolicy.ModeObserve})
				}
			}
			h.services.afterStart, h.services.afterRestart = helper, helper
			r := h.run(Options{Action: ActionEnsure})
			requireOK(t, r)
			if !strings.Contains(strings.Join(r.Changes, "\n"), "the sensor helper restarted into enterprise.kernel mode observe") {
				t.Fatalf("ensure does not report the helper restart: %v", r.Changes)
			}
			if again := h.run(Options{Action: ActionEnsure}); !again.Noop {
				t.Fatalf("ensure does not settle once the helper applied the drop-in: %+v", again)
			}
			if status := h.run(Options{Action: ActionStatus}); hasWarning(status, codeKernelPolicyNotApplied) {
				t.Fatalf("status reports the mode as not applied: %+v", status.Warnings)
			}
			if verify := h.run(Options{Action: ActionVerify}); strings.Contains(messagesOf(verify.Warnings, codeKernelPolicyNotApplied)+messagesOf(verify.Errors, codeVerify), "kernel_policy_not_applied") {
				t.Fatalf("verify reports the mode as not applied: %+v %+v", verify.Warnings, verify.Errors)
			}
		})
	}
}

// A helper that predates Requested publishes only Mode, which stays the
// applied mode; Requested wins when it is set.
func TestIntentStatusDropinMode(t *testing.T) {
	for _, c := range []struct {
		in   kernelpolicy.IntentStatus
		want kernelpolicy.Mode
	}{
		{kernelpolicy.IntentStatus{Mode: kernelpolicy.ModeEnforce}, kernelpolicy.ModeEnforce},
		{kernelpolicy.IntentStatus{Mode: kernelpolicy.ModeOff, Requested: kernelpolicy.ModeEnforce}, kernelpolicy.ModeEnforce},
		{kernelpolicy.IntentStatus{}, ""},
	} {
		if got := c.in.DropinMode(); got != c.want {
			t.Fatalf("%+v: DropinMode %q, want %q", c.in, got, c.want)
		}
	}
}
