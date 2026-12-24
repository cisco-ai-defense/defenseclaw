// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// Every managed inspection with content to inspect is an attempt, whether AI
// Defense answered or it failed open; the no-content skip is not.
func TestManagedAIDInspectionAttemptsCountInspectableContent(t *testing.T) {
	api := testAPIServerWithConfig(t, "action")
	api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
	api.SetCiscoInspector(&stubAIDInspector{})

	before := managedAIDInspectionAttemptCount()
	_ = api.inspectManagedAIDOnly(t.Context(), "message", "ordinary content")
	_ = api.inspectManagedAIDOnly(t.Context(), "message", "more content")
	if got := managedAIDInspectionAttemptCount() - before; got < 2 {
		t.Fatalf("counted %d attempts, want at least 2", got)
	}
}

// The health report carries the attempts since the previous report next to the
// fail-opens, and the collector advances its cursor for both.
func TestEndpointHealthReportsInspectionAttempts(t *testing.T) {
	src := healthyEndpointHealthSources()
	src.AttemptedSinceLast, src.FailOpenSinceLast = 42, 3
	report := buildEndpointHealthReport(src, endpointHealthTestMeta)
	if report.InspectionAttemptedSinceLast != 42 || report.InspectionFailOpenSinceLast != 3 {
		t.Fatalf("attempted=%d fail_open=%d, want 42 and 3", report.InspectionAttemptedSinceLast, report.InspectionFailOpenSinceLast)
	}

	sidecar := &Sidecar{health: NewSidecarHealth()}
	cursor := &endpointHealthCursor{}
	_ = sidecar.collectEndpointHealthSources(context.Background(), cursor)
	if !cursor.attemptedRead {
		t.Fatal("the collector did not read the attempts counter")
	}
	managedAIDInspectionAttempts.Add(5)
	next := sidecar.collectEndpointHealthSources(context.Background(), cursor)
	if next.AttemptedSinceLast < 5 {
		t.Fatalf("attempts since last = %d, want at least 5", next.AttemptedSinceLast)
	}
}

// refreshFailingProvider is built but cannot refresh its token yet, like
// Secure Client's CMID while the machine boots.
type refreshFailingProvider struct{ *fakeCloudProvider }

func (refreshFailingProvider) Refresh(context.Context) error {
	return errors.New("cmid: identity not ready")
}

// A token refresh that fails while the provider is built says nothing yet about
// inspection: it is unknown, not unavailable, until an inspection reports.
func TestEnsureCMIDProviderRefreshFailureLeavesInspectionUnknown(t *testing.T) {
	s := managedInspectionSidecar(t)
	registerFakeCloudProvider(t, refreshFailingProvider{newFakeCloudProvider("token")}, nil)

	prov, err := s.ensureCMIDProvider(context.Background())
	if prov == nil || err == nil {
		t.Fatalf("ensureCMIDProvider = (%v, %v), want the provider and its refresh error", prov, err)
	}
	available, detail := s.inspectionAvailability()
	s.inspectionMu.RLock()
	observed := s.inspectionObserved
	s.inspectionMu.RUnlock()
	if !available || detail != "" || observed {
		t.Fatalf("available=%t detail=%q observed=%t, want unknown (available, no detail, not observed)", available, detail, observed)
	}

	src := healthyEndpointHealthSources()
	src.InspectionAvailable, src.InspectionDetail, src.InspectionObserved = available, detail, observed
	if report := buildEndpointHealthReport(src, endpointHealthTestMeta); report.InspectionAIDefense != endpointHealthInspectionUnknown {
		t.Fatalf("inspection = %q, want %q", report.InspectionAIDefense, endpointHealthInspectionUnknown)
	}
}

// A pending target of a signed-out account never degrades the host; one whose
// account is still signed in (a disconnected Windows session can run agents)
// is a protection gap and raises HOOKS_PARTIAL with SESSION_DISCONNECTED.
func TestEndpointHealthPendingTargetOfASignedInAccountIsAGap(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	src := healthyEndpointHealthSources()
	src.Guardian.Targets = append(src.Guardian.Targets,
		endpointHealthGuardianTarget{Connector: "codex", UserID: sid, Pending: true})
	hasPartial := func(r endpointHealthReport) bool {
		for _, reason := range r.Reasons {
			if reason.Code == endpointHealthReasonHooksPartial {
				return true
			}
		}
		return false
	}
	signedOut := buildEndpointHealthReport(src, endpointHealthTestMeta)
	if hasPartial(signedOut) || signedOut.HooksFailingTargets[len(signedOut.HooksFailingTargets)-1].ErrorClass != endpointHealthErrorClassAccountSignedOut {
		t.Fatalf("signed-out pending target: reasons=%+v failing=%+v, want no HOOKS_PARTIAL", signedOut.Reasons, signedOut.HooksFailingTargets)
	}
	src.Guardian.SignedIn = map[string]bool{sid: true}
	signedIn := buildEndpointHealthReport(src, endpointHealthTestMeta)
	if !hasPartial(signedIn) {
		t.Fatalf("signed-in pending target: reasons=%+v, want HOOKS_PARTIAL", signedIn.Reasons)
	}
	if got := signedIn.HooksFailingTargets[len(signedIn.HooksFailingTargets)-1].ErrorClass; got != endpointHealthErrorClassSessionDisconnected {
		t.Fatalf("signed-in pending target error class = %q, want %q", got, endpointHealthErrorClassSessionDisconnected)
	}
	if signedIn.HooksPending != signedOut.HooksPending {
		t.Fatalf("pending count changed: %d vs %d", signedIn.HooksPending, signedOut.HooksPending)
	}
}

// The signed-in users are read only while a target is pending.
func TestEndpointHealthSignedInUsersReadOnlyWhenPending(t *testing.T) {
	saved := endpointHealthSessionUsers
	t.Cleanup(func() { endpointHealthSessionUsers = saved })
	calls := 0
	endpointHealthSessionUsers = func() (map[string]bool, error) {
		calls++
		return map[string]bool{"S-1-5-21-1-2-3-1001": true}, errors.New("one session unidentified")
	}
	if got, err := endpointHealthSignedInUsers(context.Background(), endpointHealthGuardianSource{
		Targets: []endpointHealthGuardianTarget{{Connector: "codex", OK: true}},
	}); got != nil || err != nil || calls != 0 {
		t.Fatalf("no pending target: users=%v calls=%d, want no read", got, calls)
	}
	got, err := endpointHealthSignedInUsers(context.Background(), endpointHealthGuardianSource{
		Targets: []endpointHealthGuardianTarget{{Connector: "codex", Pending: true}},
	})
	if !got["S-1-5-21-1-2-3-1001"] || err == nil || calls != 1 {
		t.Fatalf("pending target: users=%v err=%v calls=%d, want the identified users and the read error", got, err, calls)
	}
}

// An incomplete session read never judges an unnamed pending account signed
// out: it is ACCOUNT_UNAVAILABLE. The uncertainty does not count against the
// device: with every other hook working the report stays healthy. A pending
// account the read did name as signed in is still a gap.
func TestEndpointHealthIncompleteSessionReadIsNotSignedOut(t *testing.T) {
	saved := endpointHealthSessionUsers
	t.Cleanup(func() { endpointHealthSessionUsers = saved })
	endpointHealthSessionUsers = func() (map[string]bool, error) {
		return map[string]bool{"S-1-5-21-1-2-3-1002": true}, errors.New("one session unidentified")
	}
	src := healthyEndpointHealthSources()
	src.Guardian.Targets = append(src.Guardian.Targets,
		endpointHealthGuardianTarget{Connector: "codex", UserID: "S-1-5-21-1-2-3-1001", Pending: true})
	attachEndpointHealthSignedInUsers(context.Background(), &src.Guardian)
	if !src.Guardian.SignedInIncomplete {
		t.Fatal("a failed session read was not marked incomplete")
	}
	report := buildEndpointHealthReport(src, endpointHealthTestMeta)
	if got := report.HooksFailingTargets[len(report.HooksFailingTargets)-1].ErrorClass; got != endpointHealthErrorClassAccountUnavailable {
		t.Fatalf("unnamed pending account error class = %q, want %q", got, endpointHealthErrorClassAccountUnavailable)
	}
	if report.Status != endpointHealthStatusHealthy || len(report.Reasons) != 0 {
		t.Fatalf("an incomplete session read with working hooks: status=%q reasons=%+v, want healthy", report.Status, report.Reasons)
	}

	src.Guardian.Targets = append(src.Guardian.Targets,
		endpointHealthGuardianTarget{Connector: "cursor", UserID: "S-1-5-21-1-2-3-1002", Pending: true})
	attachEndpointHealthSignedInUsers(context.Background(), &src.Guardian)
	report = buildEndpointHealthReport(src, endpointHealthTestMeta)
	if report.Status != endpointHealthStatusDegraded || !slices.ContainsFunc(report.Reasons, func(r endpointHealthReason) bool {
		return r.Code == endpointHealthReasonHooksPartial && r.Connector == "cursor"
	}) {
		t.Fatalf("a named signed-in pending account: status=%q reasons=%+v, want HOOKS_PARTIAL for cursor", report.Status, report.Reasons)
	}
}
