// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
)

// The machine owner matcher uses the request matcher on the groups key of
// each assignment only: a users entry describes a request, not a person on
// the machine.
func TestMachineOwnerMatcherIsGroupsOnly(t *testing.T) {
	p, provider := priorityTestPlatform()
	cfg := priorityTestConfig(config.ProfileSelectionPriority,
		userAssignment("tooling", p.id), groupAssignment("strict", p.group))
	matcher, err := NewMachineOwnerMatcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	subjects := map[string]profileSubject{}
	old := machineOwnerSubject
	t.Cleanup(func() { machineOwnerSubject = old })
	machineOwnerSubject = func(name string) (profileSubject, error) {
		if s, ok := subjects[name]; ok {
			return s, nil
		}
		return profileSubject{}, errors.New("no such account")
	}
	subjects[p.id] = identityTestSubject(p, provider, stateProven, true)
	got, err := matcher.Match(context.Background(), enterpriseowner.Account{ID: p.id})
	if err != nil || !reflect.DeepEqual(got.Profiles, []string{"strict"}) || got.Uncertain {
		t.Fatalf("in group: %+v %v, want strict only (the users assignment does not own a machine)", got, err)
	}
	for name, match := range map[string]config.ProfileMatch{
		"group and user":      {Groups: []string{p.group}, Users: []string{"unmatched-user"}},
		"group and connector": {Groups: []string{p.group}, Connectors: []string{"codex"}},
		"group and agent":     {Groups: []string{p.group}, Agents: []string{"agt-0000000000000000"}},
		"group and substrate": {Groups: []string{p.group}, Substrate: &config.ProfileMatchSubstrate{Workloads: []string{"builder"}}},
	} {
		t.Run(name, func(t *testing.T) {
			mixedCfg := priorityTestConfig(config.ProfileSelectionPriority, config.ProfileAssignment{Profile: "tooling", Match: match})
			mixed, err := NewMachineOwnerMatcher(mixedCfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := mixed.Match(context.Background(), enterpriseowner.Account{ID: p.id})
			if err != nil || len(got.Profiles) != 0 || got.Uncertain {
				t.Fatalf("mixed assignment = %+v %v, want no machine owner match", got, err)
			}
		})
	}
	emptySubstrate := priorityTestConfig(config.ProfileSelectionPriority,
		config.ProfileAssignment{Profile: "tooling", Match: config.ProfileMatch{
			Groups: []string{p.group}, Substrate: &config.ProfileMatchSubstrate{},
		}})
	emptyMatcher, err := NewMachineOwnerMatcher(emptySubstrate)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := emptyMatcher.Match(context.Background(), enterpriseowner.Account{ID: p.id}); err != nil ||
		!reflect.DeepEqual(got.Profiles, []string{"tooling"}) {
		t.Fatalf("empty substrate selector = %+v %v, want groups-only tooling", got, err)
	}
	subjects[p.id] = identityTestSubject(p, provider, stateProven, false)
	if got, _ := matcher.Match(context.Background(), enterpriseowner.Account{ID: p.id}); len(got.Profiles) != 0 || got.Uncertain {
		t.Fatalf("not in group: %+v, want nothing", got)
	}
	// Groups the directory did not give: the ranked group profile may apply.
	subjects[p.id] = identityTestSubject(p, provider, stateGroupsUnknown, true)
	if got, _ := matcher.Match(context.Background(), enterpriseowner.Account{ID: p.id}); !got.Uncertain {
		t.Fatalf("groups unknown: %+v, want uncertain", got)
	}
	if _, err := matcher.Match(context.Background(), enterpriseowner.Account{ID: "99999"}); err == nil {
		t.Fatal("an account the directory cannot name must be a lookup failure")
	}
	if _, err := NewMachineOwnerMatcher(priorityTestConfig("")); err == nil {
		t.Fatal("the matcher needs priority selection")
	}
}
