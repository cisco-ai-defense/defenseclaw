// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

type boxAdmissionMatcher map[string]sandboxauth.Binding

func (m boxAdmissionMatcher) Match(token string) (sandboxauth.Binding, error) {
	if binding, ok := m[token]; ok {
		return binding, nil
	}
	return sandboxauth.Binding{}, sandboxauth.ErrUnauthenticated
}

func TestSandboxIngressRejectsUnregisteredBoxBinding(t *testing.T) {
	bindings := boxAdmissionMatcher{
		"box-token":  {ID: "binding-box", SandboxID: "box:bx-000000000011", SandboxName: "box-one", Connector: "claudecode"},
		"open-token": {ID: "binding-open", SandboxID: "openshell:one", SandboxName: "open-one", Connector: "claudecode"},
	}
	st := &sandboxIngressState{bindings: bindings}
	reached := 0
	h := (&APIServer{}).sandboxIngressAuthenticate(st, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(token string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/claude-code/hook", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := request("box-token"); got != http.StatusForbidden || reached != 0 {
		t.Fatalf("unregistered Box binding: status=%d reached=%d", got, reached)
	}
	if got := request("open-token"); got != http.StatusNoContent || reached != 1 {
		t.Fatalf("existing OpenShell binding changed: status=%d reached=%d", got, reached)
	}
	st.admitBoxBinding = func(binding sandboxauth.Binding) bool {
		return binding.ID == "a different binding"
	}
	if got := request("box-token"); got != http.StatusForbidden || reached != 1 {
		t.Fatalf("foreign Box binding: status=%d reached=%d", got, reached)
	}
	st.admitBoxBinding = func(binding sandboxauth.Binding) bool {
		return binding.ID == "binding-box" && binding.SandboxID == "box:bx-000000000011"
	}
	if got := request("box-token"); got != http.StatusNoContent || reached != 2 {
		t.Fatalf("registered Box binding: status=%d reached=%d", got, reached)
	}
}
