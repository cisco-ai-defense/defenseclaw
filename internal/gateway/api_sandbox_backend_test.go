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
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type registeredSandboxController struct {
	*fakeSandboxController
	backends []string
}

func (c *registeredSandboxController) RegisteredBackends() []string {
	return slices.Clone(c.backends)
}

func TestSandboxAPIUsesOnlyRegisteredRuntimeBackends(t *testing.T) {
	for _, tc := range []struct{ name, method, path, body, call string }{
		{"create", "POST", sandboxapi.PathSandboxes, `{"harness":"claudecode","project":"/p"}`, "create"},
		{"ready", "POST", sandboxapi.PathReady, `{"harness":"codex"}`, "status"},
		{"explain", "GET", sandboxapi.PathPolicyExplain + "?harness=codex", "", "explain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctl := &registeredSandboxController{fakeSandboxController: &fakeSandboxController{},
				backends: []string{sandboxbackend.Box, sandboxbackend.OpenShell}}
			api, h := sandboxTestAPI(t, ctl, true)
			cfg := config.DefaultConfig()
			cfg.Sandbox.Backend = sandboxbackend.Box
			api.configSnapshot = func() *config.Config { return cfg }
			w := serve(h, sandboxRequest(tc.method, tc.path, tc.body))
			if w.Code != http.StatusOK || !slices.Equal(ctl.calls, []string{tc.call}) {
				t.Fatalf("registered Box %s = %d, calls %v", tc.name, w.Code, ctl.calls)
			}
			switch tc.name {
			case "create":
				if ctl.createReq.Backend != sandboxbackend.Box {
					t.Fatalf("create was dispatched with backend %q", ctl.createReq.Backend)
				}
			case "explain":
				if ctl.explain.Backend != sandboxbackend.Box {
					t.Fatalf("explain was dispatched with backend %q", ctl.explain.Backend)
				}
			}
			status := serve(h, sandboxRequest("GET", sandboxapi.PathStatus, ""))
			var st sandboxapi.Status
			if err := json.Unmarshal(status.Body.Bytes(), &st); err != nil || status.Code != http.StatusOK {
				t.Fatalf("registered status response = %d, %v", status.Code, err)
			}
			if st.Backend != sandboxbackend.Box || !slices.Equal(st.Backends, ctl.backends) {
				t.Fatalf("registered status = %+v", st)
			}
		})
	}
}

// The daemon checks the backend a create, ready or explain names against
// the backends it set up; an empty one uses the configured backend, and a refused one never
// reaches the controller.
func TestSandboxAPIChecksTheRequestBackend(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		call                     string
	}{
		{"create", "POST", sandboxapi.PathSandboxes, `{"harness":"claudecode","project":"/p","backend":"%s"}`, "create"},
		{"ready", "POST", sandboxapi.PathReady, `{"harness":"claudecode","backend":"%s"}`, "status"},
		{"explain", "GET", sandboxapi.PathPolicyExplain + "?harness=codex&backend=%s", "", "explain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, backend := range []string{"", "openshell"} {
				ctl := &fakeSandboxController{}
				_, h := sandboxTestAPI(t, ctl, true)
				path, body := strings.ReplaceAll(tc.path, "%s", backend), strings.ReplaceAll(tc.body, "%s", backend)
				if w := serve(h, sandboxRequest(tc.method, path, body)); w.Code != http.StatusOK || len(ctl.calls) != 1 {
					t.Fatalf("backend %q: %d %s, calls %v", backend, w.Code, w.Body, ctl.calls)
				}
			}
			ctl := &fakeSandboxController{}
			_, h := sandboxTestAPI(t, ctl, true)
			path, body := strings.ReplaceAll(tc.path, "%s", "box"), strings.ReplaceAll(tc.body, "%s", "box")
			w := serve(h, sandboxRequest(tc.method, path, body))
			e := decodeSandboxError(t, w)
			if w.Code != http.StatusBadRequest || e.Code != sandboxapi.CodeBackendUnsupported ||
				!strings.Contains(e.Message, sandboxapi.BoxRunsUnsupported) ||
				!strings.Contains(e.Message, "(reason: sandbox."+sandboxapi.ReasonBackendPreviewRun+")") || len(ctl.calls) != 0 {
				t.Fatalf("Box run was not refused by the Preview run limit: %d %+v, calls %v", w.Code, e, ctl.calls)
			}
		})
	}
}

// An old client omits backend. The configured default still controls its
// request, so an unregistered Box cannot fall through to OpenShell.
func TestSandboxAPIImplicitBoxRequiresRegisteredRuntime(t *testing.T) {
	for _, harness := range []string{"claudecode", "codex"} {
		for _, tc := range []struct {
			name, method, path, body string
		}{
			{"create", "POST", sandboxapi.PathSandboxes, `{"harness":"` + harness + `","project":"/p"}`},
			{"ready", "POST", sandboxapi.PathReady, `{"harness":"` + harness + `"}`},
			{"explain", "GET", sandboxapi.PathPolicyExplain + "?harness=" + harness, ""},
		} {
			t.Run(harness+"/"+tc.name, func(t *testing.T) {
				ctl := &fakeSandboxController{}
				api, h := sandboxTestAPI(t, ctl, true)
				cfg := config.DefaultConfig()
				cfg.Sandbox.Backend = sandboxbackend.Box
				api.configSnapshot = func() *config.Config { return cfg }
				w := serve(h, sandboxRequest(tc.method, tc.path, tc.body))
				e := decodeSandboxError(t, w)
				if w.Code != http.StatusBadRequest || e.Code != sandboxapi.CodeBackendUnsupported ||
					!strings.Contains(e.Message, sandboxapi.BoxRunsUnsupported) ||
					!strings.Contains(e.Message, "(reason: sandbox."+sandboxapi.ReasonBackendPreviewRun+")") || len(ctl.calls) != 0 {
					t.Fatalf("implicit Box: %d %+v, calls %v", w.Code, e, ctl.calls)
				}
				st := &sandboxapi.Status{}
				api.stampSandboxBackends(st, cfg)
				if st.Backend != sandboxbackend.Box || !slices.Equal(st.Backends, []string{sandboxbackend.OpenShell}) {
					t.Fatalf("status backend=%q backends=%v", st.Backend, st.Backends)
				}
			})
		}
	}
}

// On a managed computer the refusal names the organization, never a setup
// step, and ends with its contact.
func TestSandboxBackendCheckOnAManagedDaemon(t *testing.T) {
	ctl := &fakeSandboxController{}
	api, _ := sandboxTestAPI(t, ctl, true)
	cfg := api.runtimeConfigSnapshot()
	if cfg == nil {
		t.Skip("the test API has no runtime config")
	}
	if _, err := api.checkedSandboxBackend(""); err != nil {
		t.Fatalf("no backend: %v", err)
	}
	if _, err := api.checkedSandboxBackend("openshell"); err != nil {
		t.Fatalf("the configured backend: %v", err)
	}
	r := sandboxapi.CheckBackend("openshell", nil, true, "it-security@example.com")
	if r == nil || strings.Contains(r.Error(), "sandbox setup") || !strings.Contains(r.Error(), "Contact it-security@example.com") {
		t.Fatalf("managed refusal = %v", r)
	}
}

func TestUnnamedPolicyCallRefusesInvalidConfiguredBackend(t *testing.T) {
	ctl := &registeredOpenShellController{fakeSandboxController: &fakeSandboxController{}}
	api, h := sandboxTestAPI(t, ctl, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = "unknown-runtime"
	api.configSnapshot = func() *config.Config { return cfg }
	w := serve(h, sandboxRequest("POST", sandboxapi.PathEgressUnblock,
		`{"host":"example.invalid","always":true}`))
	if w.Code != http.StatusBadRequest || len(ctl.calls) != 0 {
		t.Fatalf("invalid configured backend reached OpenShell: status=%d calls=%v", w.Code, ctl.calls)
	}
	chosen := serve(h, sandboxRequest("POST", sandboxapi.PathEgressUnblock,
		`{"sandbox":"old","host":"example.invalid","always":true}`))
	if chosen.Code != http.StatusBadRequest || len(ctl.calls) != 0 {
		t.Fatalf("named policy call bypassed invalid configured backend: status=%d calls=%v", chosen.Code, ctl.calls)
	}
}

func TestExplicitBackendRefusesInvalidConfiguredDefault(t *testing.T) {
	ctl := &registeredOpenShellController{fakeSandboxController: &fakeSandboxController{}}
	api, h := sandboxTestAPI(t, ctl, true)
	cfg := config.DefaultConfig()
	cfg.Sandbox.Backend = "unknown-runtime"
	api.configSnapshot = func() *config.Config { return cfg }
	if _, err := api.checkedSandboxBackend("openshell", ctl); !sandboxapi.IsCode(err, sandboxapi.CodeInvalid) {
		t.Fatalf("explicit backend bypassed invalid daemon config: %v", err)
	}
	w := serve(h, sandboxRequest("GET", sandboxapi.PathStatus+"?backend=openshell", ""))
	if w.Code != http.StatusBadRequest || len(ctl.calls) != 0 {
		t.Fatalf("selected status bypassed invalid daemon config: status=%d calls=%v", w.Code, ctl.calls)
	}
}

// The Box Preview run refusal never takes OpenShell away: with Box as the
// configured default, a request that names OpenShell still reaches it.
func TestSandboxAPIExplicitOpenShellPassesWithUnregisteredBoxDefault(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
	}{
		{"create", "POST", sandboxapi.PathSandboxes, `{"harness":"claudecode","project":"/p","backend":"openshell"}`},
		{"ready", "POST", sandboxapi.PathReady, `{"harness":"codex","backend":"openshell"}`},
		{"explain", "GET", sandboxapi.PathPolicyExplain + "?harness=codex&backend=openshell", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctl := &fakeSandboxController{}
			api, h := sandboxTestAPI(t, ctl, true)
			cfg := config.DefaultConfig()
			cfg.Sandbox.Backend = sandboxbackend.Box
			api.configSnapshot = func() *config.Config { return cfg }
			if w := serve(h, sandboxRequest(tc.method, tc.path, tc.body)); w.Code != http.StatusOK || len(ctl.calls) != 1 {
				t.Fatalf("explicit OpenShell with Box default: %d %s, calls %v", w.Code, w.Body, ctl.calls)
			}
		})
	}
}
