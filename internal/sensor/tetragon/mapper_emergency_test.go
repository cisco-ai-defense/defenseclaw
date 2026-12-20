// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package tetragon

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	pb "github.com/defenseclaw/defenseclaw/third_party/tetragon/api/v1/tetragon"
)

func binprmArg(p string) *pb.KprobeArgument {
	return &pb.KprobeArgument{Arg: &pb.KprobeArgument_LinuxBinprmArg{LinuxBinprmArg: &pb.KprobeLinuxBinprm{Path: p}}}
}

// An exec the Emergency Stop's policy refused is a DefenseClaw kernel block
// of control kernel.emergency_stop_exec naming the binary that was to run;
// in monitor (an operator's set-mode) it only would have blocked.
func TestMapperMapsEmergencyStopExecDenials(t *testing.T) {
	const policy = "defenseclaw-emergency-0a1b2c3d"
	mode := "enforce"
	mapper := NewMapper(MapperConfig{
		Homes:      []string{fixtureHome},
		PolicyMode: func(name string) string { return map[string]string{policy: mode}[name] },
		Owns:       func(name string) bool { return name == policy },
	})
	event := func() *pb.GetEventsResponse {
		e := lsmOf("security_bprm_check", binprmArg("/usr/local/bin/claude"),
			&pb.KprobeArgument{Arg: &pb.KprobeArgument_UintArg{UintArg: 1001}, Label: "exec_uid"})
		e.GetProcessLsm().PolicyName = policy
		return e
	}
	batch := mapper.Map(event())
	if len(batch.Events) != 1 {
		t.Fatalf("%d events", len(batch.Events))
	}
	got := batch.Events[0]
	if got.Control != ControlEmergencyStopExec || got.Outcome != plane.OutcomeBlocked || got.Path != "/usr/local/bin/claude" ||
		got.Kind != plane.KindFileRead || got.PolicyOwner != plane.PolicyOwnerDefenseClaw || got.Policy != policy {
		t.Fatalf("emergency deny %+v", got)
	}
	mode = "monitor"
	if got := mapper.Map(event()).Events; len(got) != 1 || got[0].Outcome != plane.OutcomeWouldBlock {
		t.Fatalf("monitor emergency event %+v", got)
	}
	// Unknown to the helper's record but the event says Tetragon overrode:
	// it was denied.
	mode = ""
	if got := mapper.Map(event()).Events; len(got) != 1 || got[0].Outcome != plane.OutcomeBlocked {
		t.Fatalf("unlisted emergency event %+v", got)
	}
}

// The name shape alone never makes an event DefenseClaw's: an emergency-shaped
// policy this helper did not record is the customer's.
func TestMapperEmergencyShapedForeignPolicyIsCustomer(t *testing.T) {
	const policy = "defenseclaw-emergency-0a1b2c3d"
	mapper := NewMapper(MapperConfig{
		Homes: []string{fixtureHome},
		Owns:  func(string) bool { return false },
	})
	e := lsmOf("security_bprm_check", binprmArg("/usr/local/bin/claude"))
	e.GetProcessLsm().PolicyName = policy
	for _, got := range mapper.Map(e).Events {
		if got.PolicyOwner == plane.PolicyOwnerDefenseClaw || got.Control == ControlEmergencyStopExec {
			t.Fatalf("foreign emergency-shaped policy mapped as DefenseClaw's: %+v", got)
		}
	}
	for name, want := range map[string]bool{
		policy: true, "defenseclaw-emergency-0A1B2C3D": false, "defenseclaw-emergency-0a1b2c3": false,
		"defenseclaw-controls-0a1b2c3d": false, "xdefenseclaw-emergency-0a1b2c3d": false,
	} {
		if IsEmergencyPolicy(name) != want {
			t.Errorf("IsEmergencyPolicy(%q) = %v", name, !want)
		}
	}
}
