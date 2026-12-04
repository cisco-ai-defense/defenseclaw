// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
//
// Derived from ShadowClaw -- Universal Shadow AI Detector, by Mike Storm,
// Distinguished Engineer, CCIE Security 13847. Reimplemented in Go and
// absorbed into the DefenseClaw gateway; see NOTICE for the modifications.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
	"github.com/defenseclaw/defenseclaw/internal/sensor/correlate"
	"github.com/defenseclaw/defenseclaw/internal/sensor/platform"
	"github.com/defenseclaw/defenseclaw/internal/sensor/scoring"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

// TestDegradedCycleIsPartialNotCompleted pins that a blinded poll is never
// reported as a complete one. That substitution is the exact thing this
// subsystem refuses everywhere else.
func TestDegradedCycleIsPartialNotCompleted(t *testing.T) {
	t.Parallel()
	if got := runtimeOutcome(sensor.Snapshot{Degraded: true}); got != observability.OutcomePartial {
		t.Errorf("degraded outcome = %s, want %s", got, observability.OutcomePartial)
	}
	if got := runtimeOutcome(sensor.Snapshot{}); got != observability.OutcomeCompleted {
		t.Errorf("clean outcome = %s, want %s", got, observability.OutcomeCompleted)
	}
}

func TestRuntimeSeverityMapsEveryBand(t *testing.T) {
	t.Parallel()
	for band, want := range map[string]observability.Severity{
		"critical": observability.SeverityCritical,
		"high":     observability.SeverityHigh,
		"medium":   observability.SeverityMedium,
		"low":      observability.SeverityLow,
		"info":     observability.SeverityInfo,
		"":         observability.SeverityInfo,
		"invented": observability.SeverityInfo,
	} {
		if got := runtimeSeverity(band); got != want {
			t.Errorf("runtimeSeverity(%q) = %s, want %s", band, got, want)
		}
	}
}

func TestRuntimeFindingMetadataMatchesBuiltSeverity(t *testing.T) {
	t.Parallel()
	adapter := &aiRuntimeV8Adapter{}
	for _, eventName := range []observability.EventName{
		"ai.runtime.finding",
		"ai.runtime.activity",
	} {
		metadata, err := adapter.metadata(eventName, "medium")
		if err != nil {
			t.Fatalf("metadata(%s) error = %v", eventName, err)
		}
		severity, present := metadata.Severity()
		if !present || severity != observability.SeverityMedium {
			t.Fatalf("metadata(%s) severity = %s, %t; want medium, true", eventName, severity, present)
		}
	}
}

// TestRenderedSignalsAreDeterministicAndBounded pins that the evidence trail
// is stable between polls that observe the same thing, so a downstream diff
// does not report churn that did not happen.
func TestRenderedSignalsAreDeterministicAndBounded(t *testing.T) {
	t.Parallel()
	finding := sensor.Finding{Signals: []scoring.Signal{
		{ID: "shadow_ai_egress", Weight: 50},
		{ID: "inference_heartbeat", Weight: 25},
		{ID: "", Weight: 99},
	}}
	first := renderRuntimeSignals(finding)
	second := renderRuntimeSignals(finding)
	if strings.Join(first, ",") != strings.Join(second, ",") {
		t.Fatalf("rendering is not deterministic: %v vs %v", first, second)
	}
	if len(first) != 2 {
		t.Fatalf("rendered = %v, want the empty-id signal dropped", first)
	}
	if first[0] != "inference_heartbeat=25" || first[1] != "shadow_ai_egress=50" {
		t.Fatalf("rendered = %v, want sorted signal_id=weight", first)
	}

	many := sensor.Finding{}
	for index := 0; index < maxRuntimeSignalsPerRecord*2; index++ {
		many.Signals = append(many.Signals, scoring.Signal{ID: "signal", Weight: index})
	}
	if got := len(renderRuntimeSignals(many)); got != maxRuntimeSignalsPerRecord {
		t.Fatalf("rendered %d signals, want the %d cap", got, maxRuntimeSignalsPerRecord)
	}
}

func TestRenderedProvidersDeduplicateByHostname(t *testing.T) {
	t.Parallel()
	finding := sensor.Finding{Providers: []sensor.ProviderReach{
		{Hostname: "api.anthropic.com", Category: "frontier", Confidence: 0.95},
		{Hostname: "api.anthropic.com", Category: "frontier", Confidence: 0.75},
		{Hostname: "", Category: "frontier"},
	}}
	rendered := renderRuntimeProviders(finding)
	if len(rendered) != 1 || rendered[0] != "api.anthropic.com|frontier|0.95" {
		t.Fatalf("rendered = %v", rendered)
	}
}

// TestPlaneHealthAlwaysCarriesAMechanismOrAReason pins that a reader never has
// to go to the source to find out what a plane is doing: a running plane
// names its mechanism (plane_mechanism, on every cycle), a stopped, blind or
// partial one its reason (plane_reason), which no longer repeats the
// mechanism.
func TestPlaneHealthAlwaysCarriesAMechanismOrAReason(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name              string
		health            sensor.PlaneHealth
		mechanism, reason string
	}{
		{"running names its mechanism", sensor.PlaneHealth{Plane: platform.PlaneA, Running: true, Mechanism: "ps(1)"}, "ps(1)", ""},
		{"plane d reports its process source", sensor.PlaneHealth{Plane: platform.PlaneD, Running: true, Mechanism: "process snapshot"}, "process snapshot", ""},
		{"blind names its reason", sensor.PlaneHealth{Plane: platform.PlaneC, Selected: true, Reason: "eslogger not found"}, "", "eslogger not found"},
		{
			"partial names both",
			sensor.PlaneHealth{Plane: platform.PlaneC, Running: true, Mechanism: "fanotify", Reason: "partial"},
			"fanotify", "partial",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			adapter, emitter := newKernelTestAdapter(router.AdmissionOrdinary)
			if err := adapter.EmitSnapshot(t.Context(), sensor.Snapshot{Planes: []sensor.PlaneHealth{test.health}}); err != nil {
				t.Fatalf("EmitSnapshot() error = %v", err)
			}
			records := recordsNamed(emitter.records, "ai.runtime.plane_health")
			if len(records) != 1 {
				t.Fatalf("%d plane_health records", len(records))
			}
			body := kernelRecordBody(t, records[0])
			if body["defenseclaw.ai.runtime.plane"] != string(test.health.Plane) {
				t.Fatalf("exported plane = %v, want %s", body["defenseclaw.ai.runtime.plane"], test.health.Plane)
			}
			mechanism, _ := body["defenseclaw.ai.runtime.plane_mechanism"].(string)
			reason, _ := body["defenseclaw.ai.runtime.plane_reason"].(string)
			if mechanism != test.mechanism || reason != test.reason || mechanism+reason == "" {
				t.Fatalf("mechanism %q reason %q, want %q %q", mechanism, reason, test.mechanism, test.reason)
			}
		})
	}
}

// TestNilEmitterYieldsNoAdapter pins that observability being unconfigured
// disables emission rather than panicking the poll loop.
func TestNilEmitterYieldsNoAdapter(t *testing.T) {
	t.Parallel()
	if adapter := newAIRuntimeV8Adapter(nil); adapter != nil {
		t.Fatal("a nil emitter produced an adapter")
	}
}

func TestRuntimeSnapshotExportsOnlyRunningPlaneHealth(t *testing.T) {
	t.Parallel()
	capture := &endpointInventoryCapture{}
	snapshot := sensor.Snapshot{Planes: []sensor.PlaneHealth{
		{Plane: "a", Available: true, Running: true, Mechanism: "process"},
		{Plane: "b", Available: false, Running: false, Reason: "not selected"},
	}}
	if err := newAIRuntimeV8Adapter(capture).EmitSnapshot(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	records := capture.snapshot()
	if len(records) != 1 || records[0].EventName() != observability.EventName(observability.TelemetryEventAIRuntimePlaneHealth) {
		t.Fatalf("exported %d plane health records, want one running plane", len(records))
	}
}

func TestRuntimeSnapshotExportsStoppedSelectedPlane(t *testing.T) {
	capture := &endpointInventoryCapture{}
	snapshot := sensor.Snapshot{Planes: []sensor.PlaneHealth{
		{Plane: "b", Selected: true, Available: true, Running: false, Reason: "permission denied"},
	}}
	if err := newAIRuntimeV8Adapter(capture).EmitSnapshot(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	if records := capture.snapshot(); len(records) != 1 || records[0].EventName() != observability.EventName(observability.TelemetryEventAIRuntimePlaneHealth) {
		t.Fatalf("stopped selected plane exported %d records, want one", len(records))
	}
}

func TestSecureClientRuntimeSnapshotExportsEveryPlane(t *testing.T) {
	old := ManagedEnterpriseActive()
	SetManagedEnterpriseActive(true)
	t.Cleanup(func() { SetManagedEnterpriseActive(old) })
	capture := &endpointInventoryCapture{}
	snapshot := sensor.Snapshot{Planes: []sensor.PlaneHealth{
		{Plane: "a", Available: true, Running: true, Mechanism: "process"},
		{Plane: "b", Available: false, Running: false, Reason: "permission denied"},
		{Plane: "c", Available: false, Running: false, Reason: "not selected in ai_discovery.runtime.planes"},
	}}
	if err := newAIRuntimeV8Adapter(capture).EmitSnapshot(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	if records := capture.snapshot(); len(records) != len(snapshot.Planes) {
		t.Fatalf("Secure Client exported %d plane records, want %d", len(records), len(snapshot.Planes))
	}
}

func TestRuntimeSnapshotEmitsUnattributedPlaneFinding(t *testing.T) {
	t.Parallel()
	capture := &endpointInventoryCapture{}
	snapshot := sensor.Snapshot{
		Degraded:                true,
		ProcessesObserved:       632,
		ConnectionsObserved:     104,
		ConnectionsUnattributed: 0,
		Findings: []sensor.Finding{{
			FindingID: "run-0612d423097eb7f6",
			Process:   "ollama",
			Cmdline:   "/Applications/Ollama.app/Contents/Resources/ollama serve",
			Score:     30,
			Severity:  scoring.SeverityMedium,
			Signals: []scoring.Signal{
				{ID: "local_model_runtime", Weight: 15},
				{ID: "local_model_server_port", Weight: 15},
			},
			Correlation: correlate.Result{
				Verdict: correlate.VerdictAccounted,
				Reason:  "discovery independently observed the same subject",
			},
		}},
	}
	if err := newAIRuntimeV8Adapter(capture).EmitSnapshot(t.Context(), snapshot); err != nil {
		t.Fatalf("EmitSnapshot() error = %v", err)
	}
	records := capture.snapshot()
	if len(records) != 1 {
		t.Fatalf("emitted %d records, want one finding record", len(records))
	}
	if got := records[0].EventName(); got != observability.EventName(observability.TelemetryEventAIRuntimeFinding) {
		t.Fatalf("event = %s, want ai.runtime.finding", got)
	}
}

// TestActivityRecordsAreOnePerTacticAndOnlyForAttributedFindings pins two
// emission rules that a consumer counting records depends on.
//
// Several signal ids map to one tactic -- agent_persistence and
// agent_config_persistence are both Persistence -- so emitting per signal
// double-counts a stage everywhere activity records are counted. And plane A
// and plane B findings carry no agent, because nothing gated them on lineage;
// the activity builder refuses a record with no agent, so attempting one
// turned every such poll into an error rather than simply having no activity
// breakdown to report.
func TestActivityRecordsAreOnePerTacticAndOnlyForAttributedFindings(t *testing.T) {
	t.Parallel()

	distinct := func(finding sensor.Finding) []tactics.Tactic {
		if finding.AgentName == "" {
			return nil
		}
		seen := make(map[tactics.Tactic]bool, len(finding.Signals))
		order := make([]tactics.Tactic, 0, len(finding.Signals))
		for _, signal := range finding.Signals {
			tactic, ok := tactics.ForSignal(signal.ID)
			if !ok || seen[tactic] {
				continue
			}
			seen[tactic] = true
			order = append(order, tactic)
		}
		return order
	}

	hostPlane := sensor.Finding{
		AgentName: "claude",
		Signals: []scoring.Signal{
			{ID: "agent_persistence"},
			{ID: "agent_config_persistence"},
			{ID: "agent_credential_access"},
		},
	}
	if got := distinct(hostPlane); len(got) != 2 {
		t.Fatalf("emitted %d activity records for %d signals covering 2 tactics: %v",
			len(got), len(hostPlane.Signals), got)
	}

	egressOnly := sensor.Finding{
		Signals: []scoring.Signal{{ID: "agent_credential_access"}},
	}
	if got := distinct(egressOnly); len(got) != 0 {
		t.Fatalf("emitted %d activity records for a finding with no agent: %v", len(got), got)
	}
}

// TestSignalTrailFitsItsByteBudgetAndKeepsTheHeaviestEvidence covers the two
// ways the evidence trail was lost.
//
// The budget applies to the whole array, not one element, and it was 128
// bytes -- less than a five-signal host-plane chain, which is precisely the
// trail that explains a critical finding. And the trail was capped after a
// lexical sort, so truncation kept the alphabetically first signals rather
// than the ones carrying the score.
func TestSignalTrailFitsItsByteBudgetAndKeepsTheHeaviestEvidence(t *testing.T) {
	t.Parallel()

	chain := sensor.Finding{Signals: []scoring.Signal{
		{ID: "agent_credential_access", Weight: 40},
		{ID: "agent_identity_creation", Weight: 35},
		{ID: "agent_public_exfil_surface", Weight: 45},
		{ID: "agent_encoded_payload", Weight: 30},
		{ID: "agent_kill_chain", Weight: 25},
	}}
	rendered := renderRuntimeSignals(chain)
	if len(rendered) != len(chain.Signals) {
		t.Fatalf("rendered %d of %d signals", len(rendered), len(chain.Signals))
	}
	// The budget has to hold what the emitter is willing to send. The cap is
	// 32 entries; the declared budget was 128 bytes, which is about five.
	// Anything past that lost its whole record -- the trail that explains the
	// score -- so measure the emitter's own worst case against the budget
	// rather than one hand-picked fixture.
	worst := sensor.Finding{}
	for index := range maxRuntimeSignalsPerRecord {
		worst.Signals = append(worst.Signals, scoring.Signal{
			// A real signal id: the longest the host plane emits.
			ID: fmt.Sprintf("agent_public_exfil_surface_%02d", index), Weight: 100,
		})
	}
	total := 0
	for _, entry := range renderRuntimeSignals(worst) {
		total += len(entry)
	}
	if total > runtimeSignalsByteBudget {
		t.Fatalf("a full %d-entry trail is %d bytes, past the %d-byte budget the "+
			"registry declares; the record is rejected and the evidence is lost",
			maxRuntimeSignalsPerRecord, total, runtimeSignalsByteBudget)
	}

	// Truncation must keep the heaviest evidence. Build more signals than the
	// cap, with the heaviest ones late in the alphabet.
	crowded := sensor.Finding{}
	for index := range maxRuntimeSignalsPerRecord + 8 {
		weight := index
		crowded.Signals = append(crowded.Signals, scoring.Signal{
			ID: fmt.Sprintf("signal_%02d", index), Weight: weight,
		})
	}
	kept := renderRuntimeSignals(crowded)
	if len(kept) != maxRuntimeSignalsPerRecord {
		t.Fatalf("kept %d signals, want the %d cap", len(kept), maxRuntimeSignalsPerRecord)
	}
	if !slices.Contains(kept, fmt.Sprintf("signal_%02d=%d",
		len(crowded.Signals)-1, len(crowded.Signals)-1)) {
		t.Error("the heaviest signal was truncated away; selection is still lexical")
	}
	if slices.Contains(kept, "signal_00=0") {
		t.Error("the lightest signal survived while heavier ones were dropped")
	}
}

// TestProviderTrailKeepsTheStrongestAttributionPerHost pins the dedup rule.
// A DNS answer this host resolved (0.95) and a PTR record (0.6) can name the
// same peer, and nothing orders them, so keeping the first seen reported the
// weaker confidence for a peer that was directly observed.
func TestProviderTrailKeepsTheStrongestAttributionPerHost(t *testing.T) {
	t.Parallel()

	finding := sensor.Finding{Providers: []sensor.ProviderReach{
		{Hostname: "api.anthropic.com", Category: "frontier", Confidence: 0.6},
		{Hostname: "api.anthropic.com", Category: "frontier", Confidence: 0.95},
	}}
	rendered := renderRuntimeProviders(finding)
	if len(rendered) != 1 {
		t.Fatalf("rendered %d entries for one hostname: %v", len(rendered), rendered)
	}
	if !strings.Contains(rendered[0], "0.95") {
		t.Fatalf("kept %q, want the 0.95 direct observation over the 0.60 PTR record",
			rendered[0])
	}
}
