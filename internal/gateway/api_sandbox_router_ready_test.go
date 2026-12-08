// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type readyRouteBackend struct {
	*fakeSandboxController
	name, prefix string
}

type nilStatusRouteBackend struct{ *readyRouteBackend }

func (*nilStatusRouteBackend) Status(context.Context) (*sandboxapi.Status, error) { return nil, nil }

type registeredOpenShellController struct{ *fakeSandboxController }

type ingressRequiredController struct{ *fakeSandboxController }

type unavailableActivityController struct{ *fakeSandboxController }

func (*unavailableActivityController) SubscribeActivity(uint64, string) ([]sandboxapi.ActivityEvent, <-chan sandboxapi.ActivityEvent, func(), bool) {
	return nil, nil, nil, false
}

func TestSandboxUnavailableActivityFeedIsNotReportedAsCapacity(t *testing.T) {
	ctl := &unavailableActivityController{fakeSandboxController: &fakeSandboxController{}}
	_, h := sandboxTestAPI(t, ctl, true)
	w := serve(h, sandboxRequest("GET", sandboxapi.PathActivity+"?follow=true", ""))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "feed is unavailable") {
		t.Fatalf("absent feed looked like capacity: status=%d body=%s", w.Code, w.Body.String())
	}
}

func (*ingressRequiredController) RegisteredBackends() []string { return []string{sandboxbackend.Box} }
func (*ingressRequiredController) SandboxIngressRequired(name string) bool {
	return name == sandboxbackend.Box
}
func TestSandboxCreateRequiresLiveIngress(t *testing.T) {
	ctl := &ingressRequiredController{fakeSandboxController: &fakeSandboxController{}}
	api, h := sandboxTestAPI(t, ctl, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("POST", sandboxapi.PathSandboxes,
		`{"name":"needs-ingress","harness":"codex"}`))
	if w.Code != http.StatusServiceUnavailable || len(ctl.calls) != 0 {
		t.Fatalf("create launched without a live ingress listener: status=%d calls=%v", w.Code, ctl.calls)
	}
	st := &sandboxIngressState{}
	st.serving.Store(true)
	api.sandboxIngressMu.Lock()
	api.sandboxIngress = st
	api.sandboxIngressMu.Unlock()
	w = serve(h, sandboxRequest("POST", sandboxapi.PathSandboxes,
		`{"name":"needs-ingress","harness":"codex"}`))
	if w.Code != http.StatusOK || len(ctl.calls) != 1 {
		t.Fatalf("create did not reach a live ingress backend: status=%d calls=%v", w.Code, ctl.calls)
	}
}

func TestSandboxWrappedControllerKeepsIngressRequirement(t *testing.T) {
	ctl := &ingressRequiredController{fakeSandboxController: &fakeSandboxController{}}
	wrapped := &sandboxStatusController{SandboxController: ctl}
	api, h := sandboxTestAPI(t, wrapped, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("POST", sandboxapi.PathSandboxes,
		`{"name":"needs-ingress","harness":"codex"}`))
	if w.Code != http.StatusServiceUnavailable || len(ctl.calls) != 0 {
		t.Fatalf("wrapped controller lost the ingress gate: status=%d calls=%v", w.Code, ctl.calls)
	}
}

func (*registeredOpenShellController) RegisteredBackends() []string {
	return []string{sandboxbackend.OpenShell}
}

func (b *readyRouteBackend) Name() string              { return b.name }
func (b *readyRouteBackend) ApprovalPrefix() string    { return b.prefix }
func (b *readyRouteBackend) Holds(string) backend.Hold { return backend.NotHeld }
func (b *readyRouteBackend) CreateName(req sandboxapi.CreateRequest) (string, error) {
	return req.Name, nil
}
func (b *readyRouteBackend) Run(context.Context) error { return nil }

func TestSandboxReadyUsesRequestedRegisteredBackend(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}
	router, err := backend.NewRouter(sandboxbackend.Box, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("POST", sandboxapi.PathReady, `{"harness":"codex","backend":"openshell"}`))
	if w.Code != http.StatusOK || len(osb.calls) != 1 || osb.calls[0] != "status" || len(bx.calls) != 0 {
		t.Fatalf("explicit OpenShell ready: status=%d, openshell=%v, box=%v", w.Code, osb.calls, bx.calls)
	}
}

func TestSandboxCreatePinsOneConfigSnapshotForAdmissionAndDispatch(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}
	router, err := backend.NewRouter(sandboxbackend.OpenShell, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	openCfg, boxCfg := config.DefaultConfig(), config.DefaultConfig()
	boxCfg.Sandbox.Backend = sandboxbackend.Box
	reads := 0
	api.configSnapshot = func() *config.Config {
		reads++
		if reads == 1 {
			return openCfg
		}
		return boxCfg
	}
	w := serve(h, sandboxRequest("POST", sandboxapi.PathSandboxes, `{"name":"snapshot","harness":"codex"}`))
	if w.Code != http.StatusOK || reads != 1 || len(osb.calls) != 1 || len(bx.calls) != 0 ||
		osb.createReq.Backend != sandboxbackend.OpenShell {
		t.Fatalf("config reload changed dispatch: status=%d, reads=%d, openshell=%v, box=%v, selected=%q", w.Code, reads, osb.calls, bx.calls, osb.createReq.Backend)
	}
}
func TestSandboxStatusUsesCurrentConfiguredRegisteredBackend(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}
	router, err := backend.NewRouter(sandboxbackend.OpenShell, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus, ""))
	if w.Code != http.StatusOK || len(bx.calls) != 1 || bx.calls[0] != "status" || len(osb.calls) != 0 {
		t.Fatalf("current Box status: status=%d, box=%v, openshell=%v", w.Code, bx.calls, osb.calls)
	}
}

func TestSandboxStatusAndReadyPinOneConfigSnapshot(t *testing.T) {
	for _, method := range []string{"GET status", "POST ready"} {
		t.Run(method, func(t *testing.T) {
			osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
			bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}
			router, err := backend.NewRouter(sandboxbackend.OpenShell, feed.New(16, nil), osb, bx)
			if err != nil {
				t.Fatal(err)
			}
			api, h := sandboxTestAPI(t, router, true)
			first, later := config.DefaultConfig(), config.DefaultConfig()
			if method == "GET status" {
				first.Sandbox.Backend = "invalid"
			} else {
				first.Sandbox.Backend = sandboxbackend.OpenShell
			}
			later.Sandbox.Backend = sandboxbackend.Box
			reads := 0
			api.configSnapshot = func() *config.Config {
				reads++
				if reads == 1 {
					return first
				}
				return later
			}
			path, verb, body := sandboxapi.PathStatus, "GET", ""
			if method == "POST ready" {
				path, verb, body = sandboxapi.PathReady, "POST", `{"harness":"codex","backend":"openshell"}`
			}
			w := serve(h, sandboxRequest(verb, path, body))
			if w.Code != http.StatusOK || reads != 1 {
				t.Fatalf("status used multiple config snapshots: code=%d reads=%d", w.Code, reads)
			}
			var st sandboxapi.Status
			if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
				t.Fatal(err)
			}
			if method == "GET status" && st.Backend != "" || method == "POST ready" && st.Backend != sandboxbackend.OpenShell {
				t.Fatalf("status label does not match selected snapshot: %q", st.Backend)
			}
		})
	}
}

func TestSandboxStatusForExplicitBackendIgnoresUnhealthyDefault(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{err: sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box records cannot be read")}, name: sandboxbackend.Box, prefix: "box-"}
	router, err := backend.NewRouter(sandboxbackend.Box, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus+"?backend=openshell", ""))
	var st sandboxapi.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != http.StatusOK ||
		!st.Available || st.Backend != sandboxbackend.OpenShell || len(osb.calls) != 1 || len(bx.calls) != 0 {
		t.Fatalf("selected status inherited unhealthy Box default: status=%d body=%s openshell=%v box=%v error=%v", w.Code, w.Body.String(), osb.calls, bx.calls, err)
	}
}

func TestSandboxStatusRefusesAnEmptyBackendAnswer(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &nilStatusRouteBackend{&readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}}
	router, err := backend.NewRouter(sandboxbackend.Box, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus+"?backend=box", ""))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("empty Box status was not refused: code=%d body=%s", w.Code, w.Body.String())
	}
}

func TestSandboxStatusKeepsRegisteredBackendVisibleWhenDefaultIsUnregistered(t *testing.T) {
	ctl := &fakeSandboxController{}
	api, h := sandboxTestAPI(t, ctl, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus, ""))
	var st sandboxapi.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || !st.Available || st.Sandboxes != 1 ||
		st.Backend != sandboxbackend.Box || len(st.Backends) != 1 || st.Backends[0] != sandboxbackend.OpenShell ||
		len(ctl.calls) != 1 || ctl.calls[0] != "status" {
		t.Fatalf("registered OpenShell status lost with Box default: status=%d, response=%+v, calls=%v", w.Code, st, ctl.calls)
	}
	if !strings.Contains(st.Reason, sandboxapi.BoxRunsUnsupported) || strings.Contains(st.Reason, "not set up") {
		t.Fatalf("unregistered Box default status reason = %q; want the Preview run limit", st.Reason)
	}
	selected := serve(h, sandboxRequest("GET", sandboxapi.PathStatus+"?backend=openshell", ""))
	var selectedStatus sandboxapi.Status
	if err := json.Unmarshal(selected.Body.Bytes(), &selectedStatus); err != nil || selected.Code != http.StatusOK ||
		selectedStatus.Backend != sandboxbackend.OpenShell || !selectedStatus.Available {
		t.Fatalf("explicit OpenShell status with unregistered Box default: code=%d status=%+v error=%v", selected.Code, selectedStatus, err)
	}
}

func TestSandboxStatusPinsUnavailableDefaultAcrossConfigReload(t *testing.T) {
	ctl := &registeredSandboxController{fakeSandboxController: &fakeSandboxController{}}
	api, h := sandboxTestAPI(t, ctl, true)
	boxCfg, openCfg := config.DefaultConfig(), config.DefaultConfig()
	boxCfg.Sandbox.Backend = sandboxbackend.Box
	reads := 0
	api.configSnapshot = func() *config.Config {
		reads++
		if reads == 1 {
			return boxCfg
		}
		return openCfg
	}
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus, ""))
	var st sandboxapi.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || st.Backend != sandboxbackend.Box || st.Available ||
		!strings.Contains(st.Reason, sandboxapi.BoxRunsUnsupported) || len(ctl.calls) != 0 {
		t.Fatalf("unavailable default changed with config reload: status=%d backend=%q available=%v calls=%v", w.Code, st.Backend, st.Available, ctl.calls)
	}
}
func TestSandboxReadyLabelsTheSelectedBackend(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}
	router, err := backend.NewRouter(sandboxbackend.Box, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("POST", sandboxapi.PathReady, `{"harness":"codex","backend":"openshell"}`))
	var st sandboxapi.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != http.StatusOK || st.Backend != sandboxbackend.OpenShell {
		t.Fatalf("selected OpenShell ready = status %d, backend %q, error %v", w.Code, st.Backend, err)
	}
}

func TestSandboxExplainNamedOpenShellWorksWhenBoxIsUnregistered(t *testing.T) {
	ctl := &fakeSandboxController{}
	api, h := sandboxTestAPI(t, ctl, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("GET", sandboxapi.PathPolicyExplain+"?sandbox=old", ""))
	var ex sandboxapi.Explain
	if err := json.Unmarshal(w.Body.Bytes(), &ex); err != nil || w.Code != http.StatusOK || ex.Backend != sandboxbackend.OpenShell || len(ctl.calls) != 1 {
		t.Fatalf("named OpenShell explain = status %d, backend %q, calls %v, error %v", w.Code, ex.Backend, ctl.calls, err)
	}
}
func TestUnnamedPolicyCallsUseReloadedBackend(t *testing.T) {
	osb := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.OpenShell}
	bx := &readyRouteBackend{fakeSandboxController: &fakeSandboxController{}, name: sandboxbackend.Box, prefix: "box-"}
	router, err := backend.NewRouter(sandboxbackend.Box, feed.New(16, nil), osb, bx)
	if err != nil {
		t.Fatal(err)
	}
	api, h := sandboxTestAPI(t, router, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.OpenShell
	api.configSnapshot = func() *config.Config { return cfg }
	for _, tc := range []struct{ path, body string }{
		{sandboxapi.PathEgressUnblock, `{"host":"example.invalid","always":true}`},
		{sandboxapi.PathPolicyDecision, `{"host":"example.invalid","kind":"web"}`},
		{sandboxapi.PathPolicyTest, `{"checks":[{"host":"example.invalid","port":443}]}`},
	} {
		w := serve(h, sandboxRequest("POST", tc.path, tc.body))
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
	}
	if len(osb.calls) != 3 || len(bx.calls) != 0 {
		t.Fatalf("reload used stale backend: openshell=%v box=%v", osb.calls, bx.calls)
	}
}

func TestUnnamedPolicyCallsKeepRegisteredOpenShellWithUnregisteredBoxDefault(t *testing.T) {
	osb := &registeredOpenShellController{fakeSandboxController: &fakeSandboxController{}}
	api, h := sandboxTestAPI(t, osb, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = sandboxbackend.Box
	api.configSnapshot = func() *config.Config { return cfg }
	for _, tc := range []struct{ path, body string }{
		{sandboxapi.PathEgressUnblock, `{"host":"example.invalid","always":true}`},
		{sandboxapi.PathPolicyDecision, `{"host":"example.invalid","kind":"web"}`},
		{sandboxapi.PathPolicyTest, `{"checks":[{"host":"example.invalid","port":443}]}`},
	} {
		w := serve(h, sandboxRequest("POST", tc.path, tc.body))
		if w.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
	}
	if len(osb.calls) != 3 {
		t.Fatalf("registered OpenShell policy calls blocked with Box default: %v", osb.calls)
	}
}

func TestSandboxStatusNamesTheOrganizationForAManagedBoxDefault(t *testing.T) {
	ctl := &fakeSandboxController{}
	api, h := sandboxTestAPI(t, ctl, true)
	cfg := config.DefaultConfig()
	cfg.DeploymentMode = "managed_enterprise"
	cfg.Enterprise.Profile = "standalone"
	cfg.Sandbox.Backend = sandboxbackend.Box
	cfg.Sandbox.Admin.RequestAccess = "it-security@example.com"
	if !cfg.StandaloneEnterprise() {
		t.Skip("fixture is not a standalone managed config on this platform")
	}
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus, ""))
	var st sandboxapi.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.Reason, sandboxapi.BoxRunsUnsupported) || !strings.Contains(st.Reason, "it-security@example.com") ||
		strings.Contains(st.Reason, "sandbox.backend: openshell") {
		t.Fatalf("managed Box default status reason = %q; want the organization's contact", st.Reason)
	}
}
