// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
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
