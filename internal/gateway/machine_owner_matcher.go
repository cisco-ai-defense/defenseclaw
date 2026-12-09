// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
)

// Machine owner matching. The enterprise lifecycle
// and the hook enumerator, as root and off the hook hot path, ask which
// profiles each enrolled account's groups select. The answer comes from the
// same verified OS directory facts and the same matcher a request uses
// (lookupDirectoryProfileSubject, assignmentState and groupsState), using
// assignments that have only a groups selector. Users, connector, agent and
// substrate selectors describe a request, not a person on the machine;
// dropping one from a mixed assignment would widen that assignment.

// machineOwnerSubject resolves an enrolled account (uid, SID or name) to its
// verified directory subject; replaceable in tests.
var machineOwnerSubject = lookupDirectoryProfileSubject

// NewMachineOwnerMatcher is the groups-only matcher of cfg's profile
// assignments under priority selection.
func NewMachineOwnerMatcher(cfg *config.Config) (enterpriseowner.Matcher, error) {
	if cfg == nil || !cfg.Guardrail.PrioritySelection() {
		return nil, errors.New("machine owner selection needs guardrail.profile_selection: priority")
	}
	// The lifecycle and hook enumerator run in their own command processes,
	// without the gateway sidecar that normally installs this posture. Group
	// lookup failures must be uncertain there too, or a proven owner can be
	// replaced by the default policy during a directory outage.
	applyIdentityPosture(cfg)
	set := &guardrailProfileSet{
		base:           cfg,
		defaultProfile: strings.TrimSpace(cfg.Guardrail.DefaultProfile),
		priority:       true,
		ranks:          profileRanks(cfg),
		provenProfiles: &provenProfileStore{},
	}
	for _, assignment := range cfg.Guardrail.ProfileAssignments {
		match := assignment.Match
		if len(match.Groups) == 0 || len(match.Users) > 0 || len(match.Connectors) > 0 || len(match.Agents) > 0 || !match.Substrate.Empty() {
			continue
		}
		set.assignments = append(set.assignments, config.ProfileAssignment{
			Profile: strings.TrimSpace(assignment.Profile),
			Match:   config.ProfileMatch{Groups: append([]string(nil), match.Groups...)},
		})
	}
	if runtime.GOOS == "windows" && cfg.StandaloneEnterprise() && profileGroupSIDLookup != nil {
		set.groupSIDs = buildProfileGroupSIDs(set.assignments, profileGroupSIDLookup, profileGroupLocalSIDLookup, profileGroupSIDWait)
	}
	return &machineOwnerMatcher{set: set}, nil
}

type machineOwnerMatcher struct {
	set *guardrailProfileSet
}

// Match is the profiles account's proven groups select, and whether a
// higher-ranked profile may also apply through a group fact the directory
// did not confirm.
func (m *machineOwnerMatcher) Match(ctx context.Context, account enterpriseowner.Account) (enterpriseowner.Match, error) {
	if err := ctx.Err(); err != nil {
		return enterpriseowner.Match{}, err
	}
	name := strings.TrimSpace(account.ID)
	if name == "" {
		name = strings.TrimSpace(account.Name)
	}
	subject, err := machineOwnerSubject(name)
	if err != nil {
		return enterpriseowner.Match{}, err
	}
	set := m.set
	if set.groupSIDs != nil {
		set.groupSIDs.refresh(time.Now(), true)
	}
	res := resolveIdentity(&subject, nil)
	var yes []profileHit
	var maybe []string
	var maybeNeeds [][]string
	for i, assignment := range set.assignments {
		state, reason, group, needs := set.assignmentState(assignment.Match, &subject, res, true, "", "")
		switch state {
		case matchYes:
			yes = append(yes, profileHit{index: i + 1, profile: assignment.Profile, reason: reason, group: group})
		case matchMaybe:
			maybe = append(maybe, assignment.Profile)
			maybeNeeds = append(maybeNeeds, needs)
		}
	}
	rank := profileRankDefault
	if best, ok := set.bestRanked(yes); ok {
		rank = set.profileRank(best.profile)
	}
	uncertain, _ := set.rankedAbove(rank, maybe, maybeNeeds)
	profiles := make([]string, 0, len(yes))
	for _, h := range yes {
		profiles = append(profiles, h.profile)
	}
	return enterpriseowner.Match{Profiles: compactProfiles(profiles), Uncertain: len(uncertain) > 0}, nil
}
