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

package backend

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// While Emergency Stop covers a sandbox the router refuses its create and
// start on every backend (Box included) with the structured 410 before the
// backend is asked; stop, delete, reads and a model-key refresh of a
// running sandbox stay open. Once the gate clears, runs go through again.
func TestRouterEmergencyGateRefusesNewRunsUntilReleased(t *testing.T) {
	osb := newFake("openshell", "", "legacy")
	box := newFake("box", "box-", "boxed")
	r, _ := router(t, "openshell", osb, box)

	var engaged atomic.Bool
	engaged.Store(true)
	r.SetEmergencyGate(func(name, _ string) string {
		if engaged.Load() && name != "unscoped" {
			return "INC-1: pause agents"
		}
		return ""
	})

	isRefusal := func(what string, err error) {
		t.Helper()
		var e *sandboxapi.Error
		if !sandboxapi.IsEmergencyStop(err) || !errorsAs(err, &e) || e.HTTPStatus() != http.StatusGone ||
			!strings.Contains(e.Message, "Emergency Stop") || !strings.Contains(e.Message, "INC-1") {
			t.Fatalf("%s under Emergency Stop: %v", what, err)
		}
	}
	_, err := r.Create(t.Context(), sandboxapi.CreateRequest{Name: "fresh"})
	isRefusal("create on the configured backend", err)
	_, err = r.Create(t.Context(), sandboxapi.CreateRequest{Name: "fresh-box", Backend: "box"})
	isRefusal("create on box", err)
	_, err = r.Create(t.Context(), sandboxapi.CreateRequest{})
	isRefusal("unnamed create", err)
	_, err = r.Start(t.Context(), "boxed", sandboxapi.StartRequest{})
	isRefusal("start on box", err)
	_, err = r.Start(t.Context(), "legacy", sandboxapi.StartRequest{})
	isRefusal("start on openshell", err)
	if slices.ContainsFunc(append(osb.callsOf(), box.callsOf()...), func(c string) bool {
		return strings.HasPrefix(c, "Create ") || strings.HasPrefix(c, "Start ")
	}) {
		t.Fatalf("a backend was asked to run a sandbox under Emergency Stop: %v %v", osb.callsOf(), box.callsOf())
	}

	// What a person needs during the stop stays open.
	if _, err := r.Stop(t.Context(), "boxed"); err != nil {
		t.Fatalf("stop under Emergency Stop: %v", err)
	}
	if _, err := r.Get(t.Context(), "legacy"); err != nil {
		t.Fatalf("get under Emergency Stop: %v", err)
	}
	if _, err := r.Start(t.Context(), "legacy", sandboxapi.StartRequest{RefreshOnly: true}); err != nil {
		t.Fatalf("a model-key refresh under Emergency Stop: %v", err)
	}
	// A directive that does not cover the sandbox leaves it alone.
	if _, err := r.Create(t.Context(), sandboxapi.CreateRequest{Name: "unscoped"}); err != nil {
		t.Fatalf("create of a sandbox the stop does not cover: %v", err)
	}

	engaged.Store(false)
	if _, err := r.Create(t.Context(), sandboxapi.CreateRequest{Name: "after"}); err != nil {
		t.Fatalf("create after release: %v", err)
	}
	if _, err := r.Start(t.Context(), "boxed", sandboxapi.StartRequest{}); err != nil {
		t.Fatalf("start after release: %v", err)
	}
	r.SetEmergencyGate(nil)
	if _, err := r.Start(t.Context(), "legacy", sandboxapi.StartRequest{}); err != nil {
		t.Fatalf("start without a gate: %v", err)
	}
}

func errorsAs(err error, target **sandboxapi.Error) bool {
	e, ok := err.(*sandboxapi.Error)
	if ok {
		*target = e
	}
	return ok
}
