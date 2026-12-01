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
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	pb "github.com/defenseclaw/defenseclaw/third_party/tetragon/api/v1/tetragon"
)

// An event of the opt-in descendants policy names its opt-in control and is
// blocked only from the enforcing descendants policy; its burn-in mirror only
// would have blocked. The recorded controls deny is reused with the name and
// path of a descendants policy.
func TestMapperMapsDescendantsEvents(t *testing.T) {
	recorded := loadFixture(t, "tg2-session.jsonl")[7]
	data, err := protojson.Marshal(recorded)
	if err != nil {
		t.Fatal(err)
	}
	rewrite := func(policy, file string) *pb.GetEventsResponse {
		text := strings.ReplaceAll(string(data), "defenseclaw-controls-0a1b2c3d", policy)
		text = strings.ReplaceAll(text, "/.ssh/id_ed25519", file)
		var response pb.GetEventsResponse
		if err := protojson.Unmarshal([]byte(text), &response); err != nil {
			t.Fatal(err)
		}
		return &response
	}
	owned := map[string]bool{"defenseclaw-descendants-0a1b2c3d": true, "defenseclaw-descendants-burnin-0a1b2c3d": true}
	mapper := NewMapper(MapperConfig{
		Homes: []string{fixtureHome},
		PolicyMode: func(name string) string {
			return map[string]string{"defenseclaw-descendants-0a1b2c3d": "enforce"}[name]
		},
		Owns: func(name string) bool { return owned[name] },
	})
	denied := one(t, mapped{line: 8, batch: mapper.Map(rewrite("defenseclaw-descendants-0a1b2c3d", "/.aws/credentials"))})
	if denied.Path != fixtureHome+"/.aws/credentials" || denied.Control != "kernel.credential_file_read.aws_credentials" ||
		denied.Outcome != plane.OutcomeBlocked || denied.Kind != plane.KindFileRead || denied.PolicyOwner != plane.PolicyOwnerDefenseClaw {
		t.Fatalf("descendants deny %+v", denied)
	}
	burnin := one(t, mapped{line: 8, batch: mapper.Map(rewrite("defenseclaw-descendants-burnin-0a1b2c3d", "/.claude/settings.json"))})
	if burnin.Control != "kernel.agent_hook_config_write" || burnin.Outcome != plane.OutcomeWouldBlock || burnin.Kind != plane.KindFileWrite {
		t.Fatalf("descendants burn-in %+v", burnin)
	}
	if family, ok := OwnPolicyFamily("defenseclaw-descendants-burnin-0a1b2c3d"); !ok || family != "descendants-burnin" {
		t.Fatalf("family %q %v", family, ok)
	}
}
