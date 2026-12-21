// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	"github.com/defenseclaw/defenseclaw/internal/sensor"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tetragon"
)

func kernelEmergencyBlockedEvent() sensor.KernelEvent {
	event := kernelBlockedEvent()
	event.Control, event.RuleID = kernelEmergencyControl, ""
	event.Policy = "defenseclaw-emergency-1a2b3c4d"
	event.Path, event.Process, event.Exe = "/usr/local/bin/claude", "claude", "/usr/local/bin/claude"
	return event
}

func kernelEmergencyRuntime(t *testing.T, epoch uint64, mode emergencystop.Mode, ids ...string) *EmergencyStopRuntime {
	t.Helper()
	state := emergencystop.NewEmptyState()
	state.Epoch = epoch
	for _, id := range ids {
		state.ActiveDirectives = append(state.ActiveDirectives, emergencystop.ActiveDirective{Directive: emergencystop.Directive{
			Schema: emergencystop.DirectiveSchema, ID: id, Issuer: emergencystop.LocalAdminIssuer, Seq: 1,
			Action: emergencystop.ActionEngage, Mode: mode, Scope: emergencystop.Scope{All: true},
		}})
	}
	rt := &EmergencyStopRuntime{now: time.Now}
	rt.snap.Store(emergencystop.CompileSnapshot(state))
	return rt
}

func emitKernelEmergencyBlock(t *testing.T, admission router.Admission, event sensor.KernelEvent) map[string]any {
	t.Helper()
	adapter, emitter := newKernelTestAdapter(admission)
	if err := adapter.EmitSnapshot(t.Context(), sensor.Snapshot{
		KernelEvents: []sensor.KernelEvent{event}, Kernel: kernelTestStatus(),
	}); err != nil {
		t.Fatalf("EmitSnapshot() error = %v; build errors %v", err, emitter.errs)
	}
	records := recordsNamed(emitter.records, "enforcement.block.applied")
	if len(records) != 1 {
		t.Fatalf("got %d denial records, want 1", len(records))
	}
	if admission != router.AdmissionOrdinary {
		return nil
	}
	return kernelRecordBody(t, records[0])
}

// The Emergency Stop's kernel denial is an enforcement.block.applied record
// with emergency_stop layer kernel, rule EMERGENCY-STOP and the live
// directive, epoch and mode.
func TestKernelEmergencyDenialCarriesEmergencyStopAttribution(t *testing.T) {
	registerKernelEmergencyStop(kernelEmergencyRuntime(t, 42, emergencystop.ModeTerminate, "es-all"))
	t.Cleanup(func() { registerKernelEmergencyStop(nil) })
	body := emitKernelEmergencyBlock(t, router.AdmissionOrdinary, kernelEmergencyBlockedEvent())
	for key, want := range map[string]string{
		"defenseclaw.emergency_stop.layer":        emergencystop.LayerKernel,
		"defenseclaw.emergency_stop.mode":         string(emergencystop.ModeTerminate),
		"defenseclaw.emergency_stop.directive_id": "es-all",
		"defenseclaw.emergency_stop.epoch":        "42",
		"defenseclaw.guardrail.rule_id":           emergencystop.RuleID,
	} {
		if got := fmt.Sprint(body[key]); got != want {
			t.Errorf("%s = %v, want %q", key, body[key], want)
		}
	}
	// The mandatory floor path still builds.
	emitKernelEmergencyBlock(t, router.AdmissionFloor, kernelEmergencyBlockedEvent())
}

// Without the gateway runtime registered the denial still names the layer
// and the rule; a controls denial names no emergency layer.
func TestKernelEmergencyDenialWithoutRuntimeAndControlsDenialUntouched(t *testing.T) {
	registerKernelEmergencyStop(nil)
	body := emitKernelEmergencyBlock(t, router.AdmissionOrdinary, kernelEmergencyBlockedEvent())
	if body["defenseclaw.emergency_stop.layer"] != emergencystop.LayerKernel || body["defenseclaw.guardrail.rule_id"] != emergencystop.RuleID {
		t.Fatalf("unregistered emergency denial %v", body)
	}
	if _, ok := body["defenseclaw.emergency_stop.epoch"]; ok {
		t.Fatalf("epoch invented without a runtime: %v", body["defenseclaw.emergency_stop.epoch"])
	}
	registerKernelEmergencyStop(kernelEmergencyRuntime(t, 43, emergencystop.ModeContain, "es-all"))
	t.Cleanup(func() { registerKernelEmergencyStop(nil) })
	controls := emitKernelEmergencyBlock(t, router.AdmissionOrdinary, kernelBlockedEvent())
	for _, key := range []string{"defenseclaw.emergency_stop.layer", "defenseclaw.emergency_stop.epoch", "defenseclaw.emergency_stop.mode"} {
		if _, ok := controls[key]; ok {
			t.Errorf("a controls denial carries %s", key)
		}
	}
	if controls["defenseclaw.guardrail.rule_id"] != "PATH-SSH-KEY" {
		t.Errorf("controls rule %v", controls["defenseclaw.guardrail.rule_id"])
	}
}

// Several kernel directives list their ids and the strictest mode, and no
// single directive id; a halt-only stop is not the kernel layer's.
func TestKernelEmergencyFactsFollowKernelDirectivesOnly(t *testing.T) {
	facts := kernelEmergencyFactsAt(kernelEmergencyRuntime(t, 7, emergencystop.ModeContain, "es-b", "es-a"), time.Now())
	if ids, ok := facts.directiveIDs.Get(); !ok || fmt.Sprint(ids) != "[es-a es-b]" || facts.directiveID.IsPresent() {
		t.Fatalf("ids %v single %v", facts.directiveIDs, facts.directiveID)
	}
	halt := kernelEmergencyFactsAt(kernelEmergencyRuntime(t, 8, emergencystop.ModeHalt, "es-h"), time.Now())
	if halt.mode.IsPresent() || halt.directiveIDs.IsPresent() || !halt.epoch.IsPresent() || !halt.layer.IsPresent() {
		t.Fatalf("halt facts %+v", halt)
	}
	none := kernelEmergencyFactsAt(nil, time.Now())
	if none.epoch.IsPresent() || none.metricMode != emergencystop.ModeContain {
		t.Fatalf("nil runtime facts %+v", none)
	}
}

// The notification names the Emergency Stop rule and says what was denied;
// the gateway's control id is the mapper's.
func TestKernelEmergencyNotificationAndControlID(t *testing.T) {
	ev := kernelBlockNotification(kernelEmergencyBlockedEvent())
	if len(ev.RuleIDs) != 1 || ev.RuleIDs[0] != emergencystop.RuleID || ev.Reason != kernelDenialText(kernelEmergencyControl) {
		t.Fatalf("notification %+v", ev)
	}
	if kernelEmergencyControl != tetragon.ControlEmergencyStopExec {
		t.Fatalf("control id drift: gateway %q mapper %q", kernelEmergencyControl, tetragon.ControlEmergencyStopExec)
	}
	if !isKernelEmergencyEvent(sensor.KernelEvent{Policy: "defenseclaw-emergency-00000000", Outcome: plane.OutcomeBlocked}) ||
		isKernelEmergencyEvent(kernelBlockedEvent()) {
		t.Fatal("emergency event detection")
	}
}
