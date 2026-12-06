// Copyright 2026 Cisco Systems, Inc. and its affiliates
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
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/observability/router"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

type managedRefusalCounterCapture struct {
	sandboxStampCapture
	metrics []observability.Record
}

func (capture *managedRefusalCounterCapture) RecordRuntimeV8GeneratedMetricBatch(
	_ context.Context, operations []audit.RuntimeV8GeneratedMetric,
) error {
	for _, operation := range operations {
		record, err := operation.Build(audit.RuntimeV8BuildContext{ConfigGeneration: 1, ConfigDigest: strings.Repeat("a", 64)})
		if err != nil {
			return err
		}
		capture.metrics = append(capture.metrics, record)
	}
	return nil
}

// GAP-0774: the gateway's host-run refusal has no registration from which
// to inherit a driver, so its counter must use the configured driver.
func TestHostRunRefusalCounterCarriesConfiguredDriver(t *testing.T) {
	for _, driver := range []string{"docker", "vm"} {
		t.Run(driver, func(t *testing.T) {
			a, _ := requireSandboxTestAPI(t, "")
			a.scannerCfg.Enterprise.Sandbox.OpenShell.Driver = driver
			capture := &managedRefusalCounterCapture{}
			logger := audit.NewLogger(nil)
			logger.SetRuntimeV8Emitter(capture)
			a.logger = logger
			t.Cleanup(func() { managedSandboxRecorders.Delete(a) })
			emitRequireSandboxRecord(t.Context(), a, requireSandboxRecord{
				Connector: "codex", Reason: requireSandboxReasonRequired, Profile: "contractors",
			})
			for _, metric := range capture.metrics {
				if metric.EventName() != observability.EventName(observability.TelemetryInstrumentDefenseClawSandboxManagedRefusals) {
					continue
				}
				data, ok := metric.InstrumentData()
				if !ok {
					t.Fatal("refusal counter has no instrument data")
				}
				body, err := data.Object()
				if err != nil {
					t.Fatal(err)
				}
				labels, _ := body["attributes"].(map[string]any)
				if labels["defenseclaw.sandbox.driver"] != driver ||
					labels["defenseclaw.guardrail.profile.name"] != "contractors" ||
					labels["defenseclaw.connector.source"] != "codex" {
					t.Fatalf("refusal counter labels = %#v, want driver %q with profile and connector", labels, driver)
				}
				return
			}
			t.Fatal("host-run refusal emitted no managed refusal counter")
		})
	}
}

func managedTelemetryTestRegistration() sandboxreg.Registration {
	return sandboxreg.Registration{
		V: 1, ID: "reg-abcdefghijklmnopqrstuvwxyz", UID: 1001, UserName: "ent-alice@dclab.test",
		SubjectKey: "hmac-sha256:" + strings.Repeat("a", 64),
		Profile:    "contractors", ProfileMatch: "group", MatchedGroup: "dc-sbx-contractors@dclab.test",
		ProfileDigest: "sha256:" + strings.Repeat("b", 64), EffectiveDigest: "sha256:" + strings.Repeat("c", 64),
		Generation: 42, Connector: "claudecode", Harness: "claudecode", WorkdirMode: "copy", Driver: "docker",
		OpenShell: "0.1.3", InstallMode: "setup", SandboxID: "sb-1", SandboxName: "proj-ab12", BindingID: "bind-1",
		State: sandboxreg.StateLive, CreatedAt: time.Now().UTC(),
	}
}

// The managed gateway's stamps fit the registry, so the strict managed
// record families accept every record the gateway and the daemon produce
// (a refused stamp would lose the record).
func TestManagedSandboxStampsFitTheRegistry(t *testing.T) {
	reg := managedTelemetryTestRegistration()
	identity := sandboxRecordIdentity(reg)
	if identity.Managed.ProfileMatch != "group" || identity.Managed.InstallMode != "setup" ||
		identity.Managed.Provisional == nil || identity.Managed.PolicyGeneration != 42 || identity.Driver != "docker" {
		t.Fatalf("identity = %+v", identity)
	}
	none := reg
	none.ProfileMatch, none.InstallMode, none.Driver = "none", "bundled", "podman-ish"
	if got := sandboxRecordIdentity(none); got.Managed.ProfileMatch != "" || got.Managed.InstallMode != "" || got.Driver != "" {
		t.Fatalf("unregistered descriptive stamps kept: %+v", got)
	}
	for action, want := range map[string]string{"stopped": audit.SandboxManagedStop, "removed": audit.SandboxManagedRemove, "alerted": audit.SandboxManagedAlert, "": audit.SandboxManagedAlert} {
		if got := sandboxManagedAction(action); got != want {
			t.Errorf("action %q = %q, want %q", action, got, want)
		}
	}
}

// GAP-0470: in prerequisite mode the registration carried the configured
// OpenShell range (">=0.1.1 <0.2.0") as its version, the strict managed
// families refused the stamp, and no re-match (or resolve) was recorded.
// The range is left out and the record is made.
func TestManagedSandboxRematchRecordedUnderAVersionRange(t *testing.T) {
	capture := &rematchCapture{}
	logger := audit.NewLogger(nil)
	logger.SetRuntimeV8Emitter(capture)
	a := &APIServer{logger: logger}
	before := managedTelemetryTestRegistration()
	before.OpenShell, before.InstallMode, before.Profile = ">=0.1.1 <0.2.0", "prerequisite", "engineering"
	after := before
	after.Profile, after.Generation = "contractors", before.Generation+1
	if got := sandboxRecordIdentity(after).Managed.OpenShellVersion; got != "" {
		t.Fatalf("OpenShell version stamp = %q, want none for a range", got)
	}
	emitSandboxPolicyRematched(a, before, after)
	if capture.n != 1 {
		t.Fatalf("%d log.sandbox.policy.rematched records under a version range, want 1", capture.n)
	}
	encoded, err := capture.record.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if s := string(encoded); !strings.Contains(s, `"defenseclaw.sandbox.policy.previous_profile":"engineering"`) ||
		!strings.Contains(s, `"defenseclaw.guardrail.profile.name":"contractors"`) {
		t.Fatalf("record = %s", s)
	}
}

// A run refused because another account uses the sandboxes is recorded as an
// unavailable sandbox with the reason account_busy, stamped with the caller's
// own subject key, and names no other account (GAP-0598).
func TestManagedSandboxAccountBusyRefusalIsRecorded(t *testing.T) {
	capture := &rematchCapture{}
	logger := audit.NewLogger(nil)
	logger.SetRuntimeV8Emitter(capture)
	a := &APIServer{logger: logger}
	reg := sandboxreg.Registration{UID: 1001, UserName: "ent-carol", SubjectKey: "hmac-sha256:" + strings.Repeat("a", 64)}
	for _, harnessName := range []string{"claudecode", ""} {
		capture.n = 0
		payload, _ := json.Marshal(map[string]string{"harness": harnessName})
		emitSandboxDaemonEvent(context.Background(), a, reg, sandboxrelay.Event{Kind: sandboxrelay.EventAccountBusy, Time: time.Now(), Payload: payload})
		if capture.n != 1 {
			t.Fatalf("harness %q: %d account-busy records, want 1", harnessName, capture.n)
		}
		encoded, err := capture.record.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		s := string(encoded)
		for _, want := range []string{`"defenseclaw.sandbox.managed.reason":"account_busy"`, "host_run_unavailable",
			`"defenseclaw.subject.key":"` + reg.SubjectKey + `"`} {
			if !strings.Contains(s, want) {
				t.Errorf("harness %q: record lacks %s: %s", harnessName, want, s)
			}
		}
	}
}

func TestManagedSandboxAccountBusyNamesGatewayVerifiedHolder(t *testing.T) {
	oldHolder, oldRegistered := sandboxSlotHolder, sandboxSlotRegistered
	t.Cleanup(func() { sandboxSlotHolder, sandboxSlotRegistered = oldHolder, oldRegistered })
	sandboxSlotHolder = func(int) (int, bool) { return 5002, true }
	sandboxSlotRegistered = func(_ *APIServer, uid int) (bool, error) { return uid == 5002, nil }
	capture := &rematchCapture{}
	logger := audit.NewLogger(nil)
	logger.SetRuntimeV8Emitter(capture)
	a := &APIServer{logger: logger}
	reg := sandboxreg.Registration{UID: 5001, UserName: "caller", SubjectKey: "hmac-sha256:" + strings.Repeat("a", 64)}
	emitSandboxDaemonEvent(context.Background(), a, reg, sandboxrelay.Event{Kind: sandboxrelay.EventAccountBusy, Time: time.Now()})
	if capture.n != 1 {
		t.Fatalf("account-busy records = %d, want 1", capture.n)
	}
	encoded, err := capture.record.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	s := string(encoded)
	for _, want := range []string{`"defenseclaw.sandbox.slot.holder_account":"` + sandboxSlotAccountName(5002) + `"`,
		`"defenseclaw.sandbox.slot.recovery":"Ask the account holding the slot to stop their sandboxes or use another host"`} {
		if !strings.Contains(s, want) {
			t.Errorf("verified holder record lacks %s: %s", want, s)
		}
	}
	sandboxSlotRegistered = func(*APIServer, int) (bool, error) { return false, nil }
	capture.n = 0
	emitSandboxDaemonEvent(context.Background(), a, reg, sandboxrelay.Event{Kind: sandboxrelay.EventAccountBusy, Time: time.Now()})
	if capture.n != 1 {
		t.Fatalf("unconfirmed account-busy records = %d, want 1", capture.n)
	}
	encoded, err = capture.record.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"defenseclaw.sandbox.slot.holder_account"`) ||
		strings.Contains(string(encoded), `"defenseclaw.sandbox.slot.recovery"`) {
		t.Fatal("unconfirmed port holder was named in the administrator record")
	}
}

func TestManagedSandboxUnverifiedPortConflictRecordsNeutralReason(t *testing.T) {
	oldHolder := sandboxSlotHolder
	t.Cleanup(func() { sandboxSlotHolder = oldHolder })
	sandboxSlotHolder = func(int) (int, bool) { return -1, true }
	capture := &rematchCapture{}
	logger := audit.NewLogger(nil)
	logger.SetRuntimeV8Emitter(capture)
	a := &APIServer{logger: logger}
	reg := sandboxreg.Registration{UID: 5001, UserName: "caller", SubjectKey: "hmac-sha256:" + strings.Repeat("a", 64)}
	payload, _ := json.Marshal(map[string]string{"harness": "claudecode", "reason": SandboxPortBusyReason})
	emitSandboxDaemonEvent(context.Background(), a, reg, sandboxrelay.Event{Kind: sandboxrelay.EventAccountBusy, Time: time.Now(), Payload: payload})
	if capture.n != 1 {
		t.Fatalf("unverified port conflict records = %d, want 1", capture.n)
	}
	encoded, err := capture.record.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	s := string(encoded)
	if !strings.Contains(s, `"defenseclaw.sandbox.managed.reason":"`+SandboxPortBusyReason+`"`) ||
		strings.Contains(s, `"defenseclaw.sandbox.slot.holder_account"`) {
		t.Fatal("unverified port conflict record has the wrong reason or names an unverified holder")
	}
}

// GAP-0677: the daemon's foreign-container event names the container's
// image, and the record the gateway makes of it keeps it, so the alert says
// which image runs the agent.
func TestManagedSandboxForeignContainerRecordsTheImage(t *testing.T) {
	capture := &rematchCapture{}
	logger := audit.NewLogger(nil)
	logger.SetRuntimeV8Emitter(capture)
	a := &APIServer{logger: logger}
	reg := sandboxreg.Registration{UID: 1001, UserName: "ent-carol", SubjectKey: "hmac-sha256:" + strings.Repeat("a", 64)}
	payload, _ := json.Marshal(map[string]string{
		"container_id": "7296e42c596a", "image": "cxr4-plain-nolabel:lab", "name": "cxr4plain3", "harness": "claudecode",
	})
	emitSandboxDaemonEvent(context.Background(), a, reg, sandboxrelay.Event{Kind: sandboxrelay.EventForeignContainer, Time: time.Now(), Payload: payload})
	if capture.n != 1 {
		t.Fatalf("%d foreign-container records, want 1", capture.n)
	}
	encoded, err := capture.record.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if s := string(encoded); !strings.Contains(s, `"defenseclaw.sandbox.container.image":"cxr4-plain-nolabel:lab"`) ||
		!strings.Contains(s, `"defenseclaw.sandbox.name":"cxr4plain3"`) {
		t.Fatalf("record = %s", s)
	}
}

// rematchCapture counts the records it is given.
type rematchCapture struct {
	sandboxStampCapture
	n int
}

func (capture *rematchCapture) EmitRuntimeV8(
	ctx context.Context, meta router.Metadata, build audit.RuntimeV8Builder,
) (audit.RuntimeV8EmitOutcome, error) {
	capture.n++
	return capture.sandboxStampCapture.EmitRuntimeV8(ctx, meta, build)
}

// A payload that is not JSON, or an event kind the route does not take, is
// dropped without panicking and without a recorder.
func TestManagedSandboxDaemonEventPayloads(t *testing.T) {
	a := &APIServer{}
	reg := managedTelemetryTestRegistration()
	payload, _ := json.Marshal(map[string]any{"sandbox": "raw-1", "rules": []string{"r1", "r2"}, "action": "removed"})
	for _, ev := range []sandboxrelay.Event{
		{Kind: sandboxrelay.EventForeignRule, Time: time.Now(), Payload: payload},
		{Kind: sandboxrelay.EventForeignSandbox, Time: time.Now(), Payload: payload},
		{Kind: sandboxrelay.EventForeignContainer, Time: time.Now(), Payload: payload},
		{Kind: sandboxrelay.EventSettingsDrift, Time: time.Now(), Payload: json.RawMessage(`{"field":"version"}`)},
		{Kind: sandboxrelay.EventAccessRefused, Time: time.Now(), Payload: json.RawMessage(`{"host":"example.com","port":443}`)},
		{Kind: sandboxrelay.EventForeignRule, Time: time.Now(), Payload: json.RawMessage(`not json`)},
	} {
		emitSandboxDaemonEvent(context.Background(), a, reg, ev)
	}
	emitSandboxPolicyResolved(a, reg)
	emitSandboxPolicyRematched(a, reg, reg)
	emitRequireSandboxRecord(context.Background(), a, requireSandboxRecord{Connector: "claudecode", Reason: requireSandboxReasonRequired})
	emitRequireSandboxRecord(context.Background(), nil, requireSandboxRecord{Connector: "claudecode", Reason: requireSandboxReasonRequired})
}
