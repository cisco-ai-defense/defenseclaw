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
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backendtest"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// The OpenShell manager over the fake gateway meets the backend contract,
// unmanaged and managed.
func TestOpenShellMeetsTheBackendContract(t *testing.T) {
	contractEnv := func(e *harnessEnv) backendtest.Env {
		e.run()
		return backendtest.Env{
			Backend: e.m,
			Request: func(name string) sandboxapi.CreateRequest {
				return sandboxapi.CreateRequest{Name: name, Harness: "claudecode", Project: e.otherProject(name)}
			},
			// A host-port proposal is an operator ask (triage decides a :443 host).
			Ask: func(t *testing.T, name string) {
				e.watch.waitStarted(t, name)
				e.addChunk(name, chunk("allow_pg", "host.openshell.internal", 5432))
				e.draft(name)
			},
		}
	}
	backendtest.Run(t, func(t *testing.T) backendtest.Env { return contractEnv(newEnv(t, nil)) })
	t.Run("Managed", func(t *testing.T) {
		backendtest.RunManaged(t, func(t *testing.T) backendtest.Env {
			e, _ := managedEnv(t, nil)
			return contractEnv(e)
		})
	})
}

// A create in flight holds its name before OpenShell has the sandbox, and a
// failed one releases it; Holds never asks the gateway, so it answers the
// same while the gateway is unreachable.
func TestOpenShellHoldsCreatesInFlightAndWithoutTheGateway(t *testing.T) {
	e := newEnv(t, nil)
	b, err := e.m.reserve("inflight", e.project, "")
	must(t, err)
	if h := e.m.Holds("inflight"); h != backend.Held {
		t.Fatalf("Holds of a reserved name = %v, want Held", h)
	}
	e.m.release("inflight", b)
	if h := e.m.Holds("inflight"); h != backend.NotHeld {
		t.Fatalf("Holds after the reservation was dropped = %v, want NotHeld", h)
	}

	e.run()
	e.create(sandboxapi.CreateRequest{Name: "kept"})
	// A new daemon over the same data dir, its gateway unreachable and its
	// Run loop (so its reconcile) never started.
	e.stop()
	e.connErr = sandboxapi.Errorf(sandboxapi.CodeUnavailable, "gateway down")
	e.m = e.newManager()
	if h := e.m.Holds("kept"); h != backend.Held {
		t.Fatalf("Holds of a recorded sandbox with the gateway down = %v, want Held", h)
	}
	if e.m.Name() != "openshell" || e.m.ApprovalPrefix() != "" {
		t.Fatalf("Name, ApprovalPrefix = %q, %q", e.m.Name(), e.m.ApprovalPrefix())
	}
}
