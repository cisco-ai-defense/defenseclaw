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

//go:build !windows

package manager

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/openshelltest"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// isEmergencyRefusal fails t unless err is the structured Emergency Stop
// refusal (410, ReasonEmergencyStop) naming why.
func isEmergencyRefusal(t *testing.T, what string, err error, why string) {
	t.Helper()
	var e *sandboxapi.Error
	if !sandboxapi.IsEmergencyStop(err) {
		t.Fatalf("%s under Emergency Stop: %v", what, err)
	}
	e = err.(*sandboxapi.Error)
	if e.HTTPStatus() != http.StatusGone || !strings.Contains(e.Message, "Emergency Stop") || !strings.Contains(e.Message, why) {
		t.Fatalf("%s under Emergency Stop: %+v", what, e)
	}
}

// isEmergencyEgressRefusal fails t unless the proxy refuses sandbox's
// CONNECT for Emergency Stop.
func isEmergencyEgressRefusal(t *testing.T, proxy *liveProxy, sandbox, what string) {
	t.Helper()
	code, body := proxy.connect(t, sandbox, "example.org:443")
	if code != http.StatusForbidden || body.Category != egress.CategoryEgressOff || !strings.Contains(body.Reason, "Emergency Stop") {
		t.Fatalf("%s: CONNECT = %d %+v, want the Emergency Stop refusal", what, code, body)
	}
}

// The gate (halt and up): a covered sandbox's open tunnels close at its
// next credential sync, its credential stays suspended across every later
// sync (a policy refresh cannot revive it), and no create or start of a
// covered sandbox runs; stop stays open. Once the gate clears, the sandbox
// starts again and its egress follows its policy.
func TestEmergencyGateCutsTunnelsRefusesRunsAndResumes(t *testing.T) {
	e := newEnv(t, nil)
	proxy := startLiveProxy(t, e)
	e.create(sandboxapi.CreateRequest{Name: "esbox"})
	conn, br := proxy.open(t, "esbox", "example.org:443")
	if !tunnelOpen(conn, br) {
		t.Fatal("the tunnel did not open")
	}

	var engaged atomic.Bool
	engaged.Store(true)
	var asked atomic.Value
	e.m.SetEmergencyGate(func(name, harnessName string) string {
		asked.Store(name + "/" + harnessName)
		if engaged.Load() && name != "unscoped" {
			return "INC-9: pause agents"
		}
		return ""
	})
	e.m.RefreshPolicies()
	if tunnelOpen(conn, br) {
		t.Fatal("Emergency Stop left the open tunnel open")
	}
	isEmergencyEgressRefusal(t, proxy, "esbox", "after the stop")
	// A credential refresh (a policy change, a reload) cannot revive it.
	e.m.RefreshPolicies()
	isEmergencyEgressRefusal(t, proxy, "esbox", "after another refresh")

	// No new run: a create of a covered sandbox, a start of the stopped one.
	starts := e.fake.Calls(openshelltest.MethodStartSandbox)
	_, err := e.tryCreate(sandboxapi.CreateRequest{Name: "esbox2", Project: e.otherProject("es2")})
	isEmergencyRefusal(t, "create", err, "INC-9")
	if got, _ := asked.Load().(string); !strings.HasSuffix(got, "/claudecode") {
		t.Fatalf("the gate was not told the harness: %q", got)
	}
	e.stopBox("esbox")
	_, err = e.m.Start(context.Background(), "esbox", sandboxapi.StartRequest{})
	isEmergencyRefusal(t, "start", err, "INC-9")
	if e.fake.Calls(openshelltest.MethodStartSandbox) != starts {
		t.Fatal("OpenShell was asked to start a sandbox under Emergency Stop")
	}
	// A sandbox the directive does not cover runs.
	e.create(sandboxapi.CreateRequest{Name: "unscoped", Project: e.otherProject("unscoped")})

	// Released: the sandbox starts and its web egress comes back.
	engaged.Store(false)
	e.startBox("esbox", sandboxapi.StartRequest{})
	if code, body := proxy.connect(t, "esbox", "example.org:443"); code != http.StatusOK {
		t.Fatalf("CONNECT after the release = %d %+v", code, body)
	}
	e.m.SetEmergencyGate(nil)
	e.create(sandboxapi.CreateRequest{Name: "esbox3", Project: e.otherProject("es3")})
}

// A hold (HoldEgress: a managed daemon's ended or suspended registration)
// closes the open tunnels at once, before any stop, and no credential sync
// lifts it; ReleaseEgress gives the running sandbox its egress back.
// EmergencySuspend with stop also stops the sandbox (contain, terminate),
// and the hold stays on the stopped sandbox until it is released.
func TestEmergencyHoldCutsTunnelsAtOnceAndReleases(t *testing.T) {
	e := newEnv(t, nil)
	proxy := startLiveProxy(t, e)
	e.create(sandboxapi.CreateRequest{Name: "heldbox"})
	conn, br := proxy.open(t, "heldbox", "example.org:443")

	if !e.m.HoldEgress("heldbox", "INC-10: pause") {
		t.Fatal("HoldEgress did not find the sandbox")
	}
	if tunnelOpen(conn, br) {
		t.Fatal("the hold left the open tunnel open")
	}
	isEmergencyEgressRefusal(t, proxy, "heldbox", "held")
	e.m.RefreshPolicies()
	isEmergencyEgressRefusal(t, proxy, "heldbox", "held after a refresh")
	if held := e.m.EmergencyHeld(); !slices.Equal(held, []string{"heldbox"}) {
		t.Fatalf("held = %v", held)
	}
	if !e.m.ReleaseEgress("heldbox") || e.m.ReleaseEgress("heldbox") {
		t.Fatal("ReleaseEgress must lift the hold once")
	}
	if code, body := proxy.connect(t, "heldbox", "example.org:443"); code != http.StatusOK {
		t.Fatalf("CONNECT after the release = %d %+v", code, body)
	}
	if e.m.HoldEgress("nosuchbox", "x") {
		t.Fatal("HoldEgress held an unknown sandbox")
	}

	// contain / terminate: suspended and stopped, the workspace kept.
	stops := e.fake.Calls(openshelltest.MethodStopSandbox)
	if err := e.m.EmergencySuspend(context.Background(), "heldbox", "INC-11: contain", true); err != nil {
		t.Fatalf("EmergencySuspend: %v", err)
	}
	if e.fake.Calls(openshelltest.MethodStopSandbox) != stops+1 {
		t.Fatal("EmergencySuspend with stop did not stop the sandbox")
	}
	if b := e.boxOf("heldbox"); b == nil || b.phase == audit.SandboxPhaseReady || b.egressHold == "" {
		t.Fatalf("after the emergency stop: %+v", b)
	}
	isEmergencyEgressRefusal(t, proxy, "heldbox", "stopped and held")
	if err := e.m.EmergencySuspend(context.Background(), "nosuchbox", "x", true); !sandboxapi.IsCode(err, sandboxapi.CodeNotFound) {
		t.Fatalf("EmergencySuspend of an unknown sandbox: %v", err)
	}
	// Released: it starts again (its network restored) and has egress.
	e.m.ReleaseEgress("heldbox")
	e.startBox("heldbox", sandboxapi.StartRequest{})
	if code, body := proxy.connect(t, "heldbox", "example.org:443"); code != http.StatusOK {
		t.Fatalf("CONNECT after the release and start = %d %+v", code, body)
	}
}
