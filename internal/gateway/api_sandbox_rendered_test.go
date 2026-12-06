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
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestSandboxRenderedPolicyRoute(t *testing.T) {
	ctl := &fakeSandboxController{}
	_, h := sandboxTestAPI(t, ctl, true)
	if w := serve(h, sandboxRequest(http.MethodGet, sandboxapi.PathPolicyRendered, "")); w.Code != http.StatusBadRequest || len(ctl.calls) != 0 {
		t.Fatalf("no name = %d %s, calls %v", w.Code, w.Body, ctl.calls)
	}
	w := serve(h, sandboxRequest(http.MethodGet, sandboxapi.PathPolicyRendered+"?name=box", ""))
	var rp sandboxapi.RenderedPolicy
	if err := json.Unmarshal(w.Body.Bytes(), &rp); err != nil || w.Code != http.StatusOK || rp.Sandbox != "box" ||
		!slices.Equal(ctl.calls, []string{"rendered box"}) {
		t.Fatalf("rendered = %d %s (%v), calls %v", w.Code, w.Body, err, ctl.calls)
	}
	// Sandbox credentials and missing tokens are refused like on every
	// sandbox route (the route matrix lists it).
	noToken := sandboxRequest(http.MethodGet, sandboxapi.PathPolicyRendered+"?name=box", "")
	noToken.Header.Del("Authorization")
	if w := serve(h, noToken); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token = %d", w.Code)
	}
}

// The route is a read: the caller limits count it in the sandbox read
// budget, as policy explain.
func TestSandboxRenderedPolicyCallerBudget(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, sandboxapi.PathPolicyRendered+"?name=box", nil)
	e := httptest.NewRequest(http.MethodGet, sandboxapi.PathPolicyExplain, nil)
	if got, want := hookCallerAdmissionKey("acct", r), hookCallerAdmissionKey("acct", e); got != want || got != "acct"+hookCallerSandboxRead {
		t.Fatalf("rendered budget %q, explain budget %q", got, want)
	}
}
