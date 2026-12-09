// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterpriseowner"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// Lifecycle and enumerator commands construct their own matcher without a
// gateway sidecar. A failed group lookup must remain uncertain there, so an
// already committed higher-priority machine owner is not lowered.
func TestMachineOwnerMatcherDirectoryFailureOutsideSidecar(t *testing.T) {
	p, _ := priorityTestPlatform()
	cfg := priorityTestConfig(config.ProfileSelectionPriority, groupAssignment("strict", p.group))
	oldFacts, oldBlocking := identityFactsEnabled.Load(), identityLookupBlocking.Load()
	oldAccount, oldDirectory, oldSubject := profileExplainAccount, profileExplainDirectoryFacts, machineOwnerSubject
	t.Cleanup(func() {
		// Reset the other process-global identity inputs that the lifecycle
		// posture initialized, then return the two flags this test changed.
		applyIdentityPosture(&config.Config{})
		setIdentityFactsEnabled(oldFacts)
		setIdentityLookupBlocking(oldBlocking)
		profileExplainAccount, profileExplainDirectoryFacts, machineOwnerSubject = oldAccount, oldDirectory, oldSubject
	})
	setIdentityFactsEnabled(false)
	setIdentityLookupBlocking(false)
	profileExplainAccount = func(string) (string, string, error) { return p.id, "owner", nil }
	profileExplainDirectoryFacts = func(string) (useridentity.DirectoryFacts, error) {
		return useridentity.DirectoryFacts{}, errors.New("directory unavailable")
	}
	machineOwnerSubject = lookupDirectoryProfileSubject

	matcher, err := NewMachineOwnerMatcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := matcher.Match(context.Background(), enterpriseowner.Account{ID: p.id})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Profiles) != 0 || !got.Uncertain {
		t.Fatalf("failed directory lookup = %+v; want no proven group and uncertain owner", got)
	}
}
