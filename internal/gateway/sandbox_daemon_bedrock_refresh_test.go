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
	"context"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxapi"
)

func TestManagedBedrockRefreshKeepsLiveRegistration(t *testing.T) {
	f := newSandboxDaemonFixture(t)
	ctl := &managedSandboxController{Manager: f.d.rt.manager, d: f.d}
	if err := f.d.regs.put(daemonRegistration{ID: "reg-live", Sandbox: "bedrock", UpdatedAt: time.Now(), Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	// The manager has no sandbox in this fixture, so renewal fails. Even on
	// that failure, a refresh must not replace or report-stop a live
	// registration. The manager's own test covers the provider update.
	_, err := ctl.Start(context.Background(), "bedrock", sandboxapi.StartRequest{RefreshOnly: true, LLM: &sandboxapi.LLMCredential{HostMintedBedrock: true}})
	if err == nil {
		t.Fatal("missing sandbox accepted the credential renewal")
	}
	if len(f.relay.restarts) != 0 || len(f.relay.reported()) != 0 {
		t.Fatalf("refresh restarted or reported a running sandbox: restarts=%v reports=%v", f.relay.restarts, f.relay.reported())
	}
	if reg, ok := f.d.regs.get("bedrock"); !ok || reg.ID != "reg-live" || reg.Revoked {
		t.Fatalf("refresh changed live registration: %+v, %v", reg, ok)
	}
}
