// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterpriseunix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// kernelTestConfig is tetragonTestConfig with the block written under
// enterprise.kernel, the new name.
func kernelTestConfig(t *testing.T, h *testHost, block string, planeC bool) string {
	t.Helper()
	old := tetragonTestConfig(t, h, block, planeC)
	data, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(data), "\n  tetragon:\n", "\n  kernel:\n", 1)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func installDropin(t *testing.T, config func(*testing.T, *testHost, string, bool) string, block string) string {
	t.Helper()
	h := newTestHost(t, "linux")
	requireOK(t, h.run(Options{Action: ActionInstall, PayloadDir: h.payload("1.0.0"), ConfigFile: config(t, h, block, true)}))
	return h.read(tetragonDropinPath)
}

// The same settings under enterprise.kernel render the same drop-in as under
// enterprise.tetragon, except for the header naming the key; an old config
// renders exactly the drop-in it always did, so an upgraded host is not
// restarted by the rename.
func TestKernelBlockRendersTheSameDropinAsTheOldName(t *testing.T) {
	const block = "    mode: enforce\n    burn_in: 24h\n    customer_events: \"off\"\n"
	old := installDropin(t, tetragonTestConfig, block)
	if want := expectedTetragonDropin("enforce", "24h", "", "claudecode",
		kernelpolicy.EnvCustomerEvents+"=off", machinePolicyAnchorsLine); old != want {
		t.Fatalf("old-name drop-in changed:\n%s\nwant:\n%s", old, want)
	}
	renamed := installDropin(t, kernelTestConfig, block)
	if want := strings.Replace(old, "defenseclaw-derived: enterprise.tetragon ", "defenseclaw-derived: enterprise.kernel ", 1); renamed != want {
		t.Fatalf("enterprise.kernel drop-in:\n%s\nwant:\n%s", renamed, want)
	}
}

// A named backend reaches the helper; auto (the default) adds no line.
func TestKernelBlockRendersTheBackend(t *testing.T) {
	auto := installDropin(t, kernelTestConfig, "    mode: observe\n    backend: auto\n")
	if strings.Contains(auto, kernelpolicy.EnvKernelBackend) {
		t.Fatalf("backend auto rendered a line:\n%s", auto)
	}
	named := installDropin(t, kernelTestConfig, "    mode: observe\n    backend: shirudo\n")
	if !strings.Contains(named, "Environment="+kernelpolicy.EnvKernelBackend+"=shirudo\n") {
		t.Fatalf("backend shirudo not rendered:\n%s", named)
	}
	// A block that only names a backend is written: the helper must hear it.
	only := installDropin(t, kernelTestConfig, "    backend: native\n")
	if !strings.Contains(only, "Environment="+kernelpolicy.EnvKernelBackend+"=native\n") ||
		!strings.Contains(only, "Environment="+kernelpolicy.EnvMode+"=consume\n") {
		t.Fatalf("backend-only block:\n%s", only)
	}
}

// Status and verify name the key the config writes, so the fix an
// administrator copies never adds a second block that the loader refuses.
func TestKernelMessagesNameTheWrittenKey(t *testing.T) {
	if got := keyed("set enterprise.tetragon.enforce_ack: x", "enterprise.kernel"); got != "set enterprise.kernel.enforce_ack: x" {
		t.Fatalf("keyed = %q", got)
	}
	for _, key := range []string{"", oldKernelKey} {
		if got := keyed("set enterprise.tetragon.enforce_ack: x", key); got != "set enterprise.tetragon.enforce_ack: x" {
			t.Fatalf("keyed(%q) = %q", key, got)
		}
	}
	findings := tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true,
		Intent: tetragonIntent{Key: "enterprise.kernel", Mode: "enforce", Configured: "enforce"}})
	var named bool
	for _, finding := range findings {
		if finding.Code == kernelpolicy.WarnEnforceAckMissing {
			named = strings.Contains(finding.Message, "enterprise.kernel.enforce_ack") && !strings.Contains(finding.Message, "enterprise.tetragon")
		}
	}
	if !named {
		t.Fatalf("enforce_ack missing finding does not name enterprise.kernel: %+v", findings)
	}
}

// A backend this build does not run is a problem status names (no kernel
// control loads, and nothing falls back to Tetragon); native is a warning.
func TestKernelStatusNamesABackendThatLoadsNothing(t *testing.T) {
	find := func(backend string) *tetragonFinding {
		for _, finding := range tetragonFindings(tetragonInputs{GOOS: "linux", HaveIntent: true,
			Intent: tetragonIntent{Key: "enterprise.kernel", Backend: backend, Mode: "observe", Configured: "observe"}}) {
			if strings.HasPrefix(finding.Code, "kernel_backend_") {
				finding := finding
				return &finding
			}
		}
		return nil
	}
	for _, backend := range []string{"", "auto", "tetragon"} {
		if got := find(backend); got != nil {
			t.Fatalf("backend %q: %+v", backend, *got)
		}
	}
	shirudo := find("shirudo")
	if shirudo == nil || shirudo.Code != "kernel_backend_unavailable" || !shirudo.Problem ||
		!strings.Contains(shirudo.Message, "enterprise.kernel.backend is shirudo") {
		t.Fatalf("shirudo: %+v", shirudo)
	}
	native := find("native")
	if native == nil || native.Code != "kernel_backend_native" || native.Problem {
		t.Fatalf("native: %+v", native)
	}
}

// Opt-in controls reach the helper as expanded ids, and the drop-in header,
// status and the approval name the digest of that selection: the built-in
// set's ack does not approve it.
func TestKernelControlsRenderAndChangeTheDigest(t *testing.T) {
	dropin := installDropin(t, kernelTestConfig, "    mode: observe\n    controls: [kernel.agent_hook_config_write]\n")
	want := kernel.DigestOf(kernel.Selection{Controls: []string{kernel.ControlAgentHookConfigWrite}})
	if want == kernelpolicy.Digest() || !strings.Contains(dropin, "kernel_policy="+want+"\n") ||
		!strings.Contains(dropin, "Environment="+kernelpolicy.EnvKernelControls+"=kernel.agent_hook_config_write\n") {
		t.Fatalf("drop-in:\n%s", dropin)
	}
	intent := tetragonIntent{Mode: "enforce", EnforceAck: []string{kernelpolicy.Digest()}, Controls: []string{kernel.ControlAgentHookConfigWrite}}
	if got := approvalOf(intent); got != "stale" {
		t.Fatalf("approval with the built-in ack = %s", got)
	}
	intent.EnforceAck = []string{want}
	if got := approvalOf(intent); got != "approved" {
		t.Fatalf("approval with the selection ack = %s", got)
	}
	if (tetragonIntent{}).digest() != kernelpolicy.Digest() {
		t.Fatal("no opt-in changed the digest")
	}
}
