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

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// On macOS and Windows the not-applicable warning names the block the
// config carries: enterprise.kernel, or the old enterprise.tetragon.
func TestKernelNotApplicableNamesTheWrittenBlock(t *testing.T) {
	for _, key := range []string{"enterprise.kernel", "enterprise.tetragon"} {
		var msg string
		for _, f := range findingsOf("darwin", tetragonIntent{Key: key, Reason: config.TetragonReasonNotApplicable}, true, kernelpolicy.State{}, false, tetragonHost{}) {
			if f.Code == config.TetragonReasonNotApplicable {
				msg = f.Message
			}
		}
		if !strings.Contains(msg, key+" is set") || !strings.Contains(msg, "remove "+key+" ") {
			t.Fatalf("%s: message %q does not name the written block", key, msg)
		}
		if key == "enterprise.kernel" && strings.Contains(msg, "enterprise.tetragon") {
			t.Fatalf("enterprise.kernel config: message names the old block: %q", msg)
		}
	}
}

// A Shirudo shield enforces on the mode alone, so a Shirudo host with an
// empty or stale enforce_ack gets no warning that its controls stay in
// monitor mode; a Tetragon host still does.
func TestShirudoEnforceHasNoEnforceAckWarning(t *testing.T) {
	shield := &shirudoTarget{Status: shirudoStatusFixture(t, "status-shield.json")}
	run := func(backend string, target *shirudoTarget, ack []string) map[string]bool {
		got := map[string]bool{}
		for _, f := range tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true, Shirudo: target,
			Intent: tetragonIntent{Key: "enterprise.kernel", Backend: backend, Mode: "enforce", Configured: "enforce", EnforceAck: ack}}) {
			got[f.Code] = true
		}
		return got
	}
	for _, ack := range [][]string{nil, {"sha256:0000"}} {
		for _, c := range []struct {
			backend string
			target  *shirudoTarget
		}{{"shirudo", shield}, {"auto", &shirudoTarget{Status: shield.Status, Auto: true}}, {"shirudo", nil}} {
			got := run(c.backend, c.target, ack)
			if got[kernelpolicy.WarnEnforceAckMissing] || got[kernelpolicy.WarnEnforceAckStale] {
				t.Fatalf("backend %s target=%v ack=%v: enforce_ack warning on a Shirudo host: %v", c.backend, c.target != nil, ack, got)
			}
		}
	}
	if got := run("tetragon", nil, nil); !got[kernelpolicy.WarnEnforceAckMissing] {
		t.Fatalf("tetragon backend, empty ack: want %s, got %v", kernelpolicy.WarnEnforceAckMissing, got)
	}
	if got := run("auto", nil, []string{"sha256:0000"}); !got[kernelpolicy.WarnEnforceAckStale] {
		t.Fatalf("auto on a Tetragon host, stale ack: want %s, got %v", kernelpolicy.WarnEnforceAckStale, got)
	}
}
