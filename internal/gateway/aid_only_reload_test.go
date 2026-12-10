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
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// A hot reload that changes hook_fail_mode must reach the proxy lane.
func TestAIDOnly_ReloadReappliesFailMode(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil} // AID unavailable
	g.SetCiscoInspector(stub)
	proxy := newTestProxy(t, &mockProvider{}, g, "action")
	proxy.SetAIDOnly(false) // boot: fail open

	inspect := func() *ScanVerdict {
		return g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "action")
	}
	if v := inspect(); v == nil || v.Action != "allow" {
		t.Fatalf("boot fail-open: got %+v, want allow", v)
	}

	proxy.ApplyGuardrailConfig(&config.GuardrailConfig{Mode: "action", ScannerMode: "remote", AIDOnly: true, HookFailMode: "closed"})
	if v := inspect(); v == nil || v.Action != "block" {
		t.Fatalf("after reload to closed: got %+v, want block", v)
	}

	proxy.ApplyGuardrailConfig(&config.GuardrailConfig{Mode: "action", ScannerMode: "remote", AIDOnly: true, HookFailMode: "open"})
	if v := inspect(); v == nil || v.Action != "allow" {
		t.Fatalf("after reload to open: got %+v, want allow", v)
	}
}

// managed_enterprise keeps its fail-open contract across reloads, even if
// the config also says aid_only + closed.
func TestManaged_ReloadDoesNotArmFailClosed(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &stubAIDInspector{verdict: nil}
	proxy := newTestProxy(t, &mockProvider{}, g, "action")
	proxy.SetManagedInspection(true, stub)

	proxy.ApplyGuardrailConfig(&config.GuardrailConfig{Mode: "action", ScannerMode: "remote", AIDOnly: true, HookFailMode: "closed"})

	v := g.Inspect(context.Background(), "prompt", "hello", []ChatMessage{{Role: "user", Content: "hello"}}, "gpt", "action")
	if v == nil || v.Action != "allow" {
		t.Fatalf("managed_enterprise after reload: got %+v, want allow (fail open)", v)
	}
}
