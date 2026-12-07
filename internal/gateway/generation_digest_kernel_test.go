// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"reflect"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// enterprise.kernel digests like its old name: an absent block and one that
// spells out the defaults (backend auto included) are the same intent;
// any other value, a named backend included, moves the digest. Digesting
// never changes the config.
func TestConfigDigestNormalizesKernelDefaults(t *testing.T) {
	digest := func(block config.EnterpriseKernelConfig) string {
		t.Helper()
		cfg := &config.Config{DeploymentMode: "managed_enterprise", DataDir: "/var/lib/defenseclaw"}
		cfg.Enterprise.Profile = managed.ProfileStandalone
		cfg.Enterprise.Kernel = block
		got, err := configDigest(cfg, newDigestScope(cfg, "", ""))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(cfg.Enterprise.Kernel, block) {
			t.Fatalf("configDigest changed the config: %+v, want %+v", cfg.Enterprise.Kernel, block)
		}
		return got
	}
	absent := digest(config.EnterpriseKernelConfig{})
	for _, same := range []config.EnterpriseKernelConfig{
		{Mode: "consume", Backend: "auto"}, {Backend: "AUTO"}, {BurnIn: "168h"}, {CustomerEvents: "agent"},
	} {
		if got := digest(same); got != absent {
			t.Errorf("%+v digests %s, the absent block %s", same, got, absent)
		}
	}
	seen := map[string]config.EnterpriseKernelConfig{absent: {}}
	for _, different := range []config.EnterpriseKernelConfig{
		{Backend: "tetragon"}, {Backend: "shirudo"}, {Backend: "native"}, {Mode: "observe"},
		{Mode: "observe", Backend: "shirudo"}, {CustomerEvents: "off"},
	} {
		got := digest(different)
		if previous, dup := seen[got]; dup {
			t.Errorf("%+v and %+v digest the same", different, previous)
		}
		seen[got] = different
	}
}
