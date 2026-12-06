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
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The status names the configured backend and the backends set up; an
// explain names the backend it explains.
func TestSandboxStatusAndExplainNameTheBackend(t *testing.T) {
	ctl := &fakeSandboxController{}
	_, h := sandboxTestAPI(t, ctl, true)
	w := serve(h, sandboxRequest(http.MethodGet, sandboxapi.PathStatus, ""))
	var st sandboxapi.Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != http.StatusOK ||
		st.Backend != "openshell" || !slices.Equal(st.Backends, []string{"openshell"}) {
		t.Fatalf("status %d %s (%v)", w.Code, w.Body, err)
	}
	w = serve(h, sandboxRequest(http.MethodGet, sandboxapi.PathPolicyExplain+"?harness=codex", ""))
	var ex sandboxapi.Explain
	if err := json.Unmarshal(w.Body.Bytes(), &ex); err != nil || w.Code != http.StatusOK || ex.Backend != "openshell" {
		t.Fatalf("explain %d %s (%v)", w.Code, w.Body, err)
	}

	// Sandboxes off: the status still names the configured backend.
	_, off := sandboxTestAPI(t, nil, true)
	w = serve(off, sandboxRequest(http.MethodGet, sandboxapi.PathStatus, ""))
	st = sandboxapi.Status{}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || st.Backend != "openshell" {
		t.Fatalf("off status %d %s (%v)", w.Code, w.Body, err)
	}
}

func TestSandboxBackendHelpers(t *testing.T) {
	if sandboxapi.BackendName("") != "openshell" || sandboxapi.BackendText("") != "OpenShell" || sandboxapi.BackendText("nonesuch") != "nonesuch" {
		t.Fatal("backend helpers")
	}
	if sandboxapi.BackendColumn(nil) || sandboxapi.BackendColumn(&sandboxapi.Status{Backends: []string{"openshell"}}) ||
		!sandboxapi.BackendColumn(&sandboxapi.Status{Backends: []string{"openshell", "elsewhere"}}) {
		t.Fatal("BackendColumn")
	}
}
