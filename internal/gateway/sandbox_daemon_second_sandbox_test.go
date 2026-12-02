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

//go:build linux || darwin

package gateway

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// rel-1-0-3:GAP-0008: the same account's second managed sandbox, under the
// same organization policy, was refused while the first ran ("your
// organization's policy for this run differs from the policy of your running
// sandboxes"). Each run is resolved on its own and the daemon no longer
// compares it with the running sandboxes' floor: the second create goes past
// the policy to OpenShell (here the fixture's missing gateway), and the
// running sandbox's registration and floor stay as they were. The managed
// gateway keeps up to sandboxreg.MaxLivePerUID live registrations per
// account (TestStoreCapsOneAccountsLiveRegistrations).
func TestSandboxDaemonSecondSandboxOfTheAccountIsRegistered(t *testing.T) {
	f := newSandboxDaemonFixture(t)
	runPastRevalidate(t, f)
	no := false
	floor := config.OpenShellAdminConfig{MinProfile: "balanced", AllowYolo: &no}
	if err := f.d.regs.put(daemonRegistration{ID: "reg-first", Sandbox: "first", Confirmed: true, Floor: floor,
		Digest: "sha256:same", UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f.relay.resolve = func(sandboxrelay.ResolveRequest) (sandboxrelay.ResolveResponse, error) {
		return sandboxrelay.ResolveResponse{V: 1, Registration: sandboxrelay.RegistrationView{ID: "reg-second"},
			Banner:    sandboxrelay.BannerView{Profile: "balanced", PolicyDigest: "sha256:same"},
			Effective: json.RawMessage(`{"profile":"balanced","floor":{"min_profile":"balanced","allow_yolo":false}}`)}, nil
	}
	resolved := 0
	resolve := f.relay.resolve
	f.relay.resolve = func(r sandboxrelay.ResolveRequest) (sandboxrelay.ResolveResponse, error) {
		resolved++
		return resolve(r)
	}
	ctl := &managedSandboxController{Manager: f.d.rt.manager, d: f.d}
	_, err := ctl.Create(t.Context(), sandboxapi.CreateRequest{Harness: "claudecode", Project: t.TempDir()})
	if err == nil || strings.Contains(err.Error(), "differs from the policy") || sandboxapi.IsCode(err, sandboxapi.CodeAdminViolation) {
		t.Fatalf("second create: %v; want past the policy, to the fixture's missing OpenShell gateway", err)
	}
	if !strings.Contains(err.Error(), "the OpenShell gateway is not available") || resolved != 1 || f.os.prepared.Load() == 0 {
		t.Fatalf("second create stopped before OpenShell: %v (resolved %d, prepared %d)", err, resolved, f.os.prepared.Load())
	}
	first, ok := f.d.regs.get("first")
	if !ok || first.ID != "reg-first" || first.Floor.MinProfile != "balanced" || !first.Confirmed {
		t.Fatalf("the running sandbox's registration changed: %+v (%v)", first, ok)
	}
}
