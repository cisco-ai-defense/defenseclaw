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
	"net/http"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The daemon checks the backend a create, ready or explain names against
// the backends it set up; an empty one passes, and a refused one never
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
				!strings.Contains(e.Message, "(reason: sandbox."+sandboxapi.ReasonBackendUnknown+")") || len(ctl.calls) != 0 {
				t.Fatalf("unknown backend: %d %+v, calls %v", w.Code, e, ctl.calls)
			}
		})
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
	if err := api.checkSandboxBackend(""); err != nil {
		t.Fatalf("no backend: %v", err)
	}
	if err := api.checkSandboxBackend("openshell"); err != nil {
		t.Fatalf("the configured backend: %v", err)
	}
	r := sandboxapi.CheckBackend("openshell", nil, true, "it-security@example.com")
	if r == nil || strings.Contains(r.Error(), "sandbox setup") || !strings.Contains(r.Error(), "Contact it-security@example.com") {
		t.Fatalf("managed refusal = %v", r)
	}
}
