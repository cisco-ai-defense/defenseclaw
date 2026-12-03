// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func managedKernelConfig(block EnterpriseKernelConfig) Config {
	return Config{DeploymentMode: "managed_enterprise", Enterprise: EnterpriseConfig{Kernel: block}}
}

// enterprise.tetragon is the old name of enterprise.kernel: a config that
// writes only the old block runs exactly as the same block under the new
// name, with backend auto (Tetragon on every host the old block ran on), and
// keeps its own caps.
func TestEnterpriseKernelAliasRunsTheSame(t *testing.T) {
	planeC := AIRuntimeConfig{Enabled: true, EnableHostPlane: true}
	for _, old := range []EnterpriseTetragonConfig{
		{},
		{Mode: "observe"},
		{Mode: "enforce", BurnIn: "24h", EnforceAck: acks(tetragonAck, tetragonNextAck), CustomerEvents: "off"},
		{Mode: "OFF", BurnIn: "0"},
	} {
		oldCfg := managedTetragonConfig("standalone", old)
		oldCfg.AIDiscovery.Runtime = planeC
		newCfg := managedKernelConfig(EnterpriseKernelConfig{Mode: old.Mode, BurnIn: old.BurnIn, EnforceAck: old.EnforceAck, CustomerEvents: old.CustomerEvents})
		newCfg.Enterprise.Profile = "standalone"
		newCfg.AIDiscovery.Runtime = planeC
		if got, want := oldCfg.Enterprise.KernelBlock().Effective(), newCfg.Enterprise.KernelBlock().Effective(); !reflect.DeepEqual(got, want) {
			t.Errorf("old %+v runs as %+v, the new block as %+v", old, got, want)
		}
		if got := oldCfg.Enterprise.KernelBlock().Effective().Backend; got != KernelBackendAuto {
			t.Errorf("old %+v backend = %q, want auto", old, got)
		}
		// The old block's own Effective is unchanged by the alias.
		e := old.Effective()
		k := oldCfg.Enterprise.KernelBlock().Effective()
		if e.Mode != k.Mode || e.BurnIn != k.BurnIn || !reflect.DeepEqual(e.EnforceAck, k.EnforceAck) || e.CustomerEvents != k.CustomerEvents {
			t.Errorf("old Effective %+v differs from the kernel view %+v", e, k)
		}
		for _, goos := range []string{"linux", "darwin", "windows"} {
			om, or := oldCfg.TetragonMode(goos)
			nm, nr := newCfg.TetragonMode(goos)
			if om != nm || or != nr {
				t.Errorf("%s: old %+v mode %s/%s, new %s/%s", goos, old, om, or, nm, nr)
			}
		}
		if old.IsDefault() != newCfg.Enterprise.Kernel.IsDefault() {
			t.Errorf("IsDefault differs for %+v", old)
		}
	}
	key := managedTetragonConfig("", EnterpriseTetragonConfig{Mode: "observe"}).Enterprise.KernelBlockKey()
	if key != "enterprise.tetragon" {
		t.Fatalf("key of an old-only config = %q", key)
	}
	for _, cfg := range []Config{managedKernelConfig(EnterpriseKernelConfig{Mode: "observe"}), {}} {
		if key := cfg.Enterprise.KernelBlockKey(); key != "enterprise.kernel" {
			t.Fatalf("key = %q, want enterprise.kernel", key)
		}
	}
}

// Writing both names is refused with a reason that names both; never merged.
func TestEnterpriseKernelAndTetragonTogetherAreRefused(t *testing.T) {
	cfg := Config{DeploymentMode: "managed_enterprise", Enterprise: EnterpriseConfig{
		Tetragon: EnterpriseTetragonConfig{Mode: "enforce"},
		Kernel:   EnterpriseKernelConfig{Mode: "observe"},
	}}
	err := resolveEnterpriseConfig(&cfg, "linux", "")
	if err == nil || !strings.Contains(err.Error(), "enterprise.kernel and enterprise.tetragon are both set") {
		t.Fatalf("both blocks: %v", err)
	}
	// Even a block that spells out a default counts as written.
	cfg.Enterprise.Tetragon = EnterpriseTetragonConfig{CustomerEvents: "agent"}
	if err := resolveEnterpriseConfig(&cfg, "linux", ""); err == nil {
		t.Fatal("both blocks with a default value were accepted")
	}
}

func TestEnterpriseKernelValidation(t *testing.T) {
	for _, block := range []EnterpriseKernelConfig{
		{Backend: "auto"}, {Backend: "tetragon"}, {Backend: "shirudo"}, {Backend: "native"}, {Backend: "Tetragon"},
		{Mode: "enforce", Backend: "shirudo", EnforceAck: acks(tetragonAck)},
	} {
		cfg := managedKernelConfig(block)
		if err := resolveEnterpriseConfig(&cfg, "linux", ""); err != nil {
			t.Errorf("rejected %+v: %v", block, err)
		}
	}
	for _, tc := range []struct {
		key   string
		block EnterpriseKernelConfig
	}{
		{"enterprise.kernel.backend", EnterpriseKernelConfig{Backend: "falco"}},
		{"enterprise.kernel.mode", EnterpriseKernelConfig{Mode: "audit"}},
		{"enterprise.kernel.burn_in", EnterpriseKernelConfig{BurnIn: "12h"}},
		{"enterprise.kernel.enforce_ack", EnterpriseKernelConfig{EnforceAck: acks("3f9c2a7d41b0")}},
		{"enterprise.kernel.customer_events", EnterpriseKernelConfig{CustomerEvents: "all"}},
	} {
		cfg := managedKernelConfig(tc.block)
		if err := resolveEnterpriseConfig(&cfg, "linux", ""); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%+v: error = %v, want one naming %s", tc.block, err, tc.key)
		}
	}
	// A kernel-only config is a standalone knob like the old block.
	unmanaged := Config{Enterprise: EnterpriseConfig{Kernel: EnterpriseKernelConfig{Mode: "observe"}}}
	if err := resolveEnterpriseConfig(&unmanaged, "linux", ""); err == nil {
		t.Fatal("an unmanaged config accepted enterprise.kernel")
	}
}

func TestEnterpriseKernelEffectiveDefaults(t *testing.T) {
	got := EnterpriseKernelConfig{}.Effective()
	want := EnterpriseKernelConfig{Mode: "consume", Backend: "auto", BurnIn: "168h", CustomerEvents: "agent"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults = %+v, want %+v", got, want)
	}
	if !(EnterpriseKernelConfig{Backend: "AUTO", Mode: "consume"}).IsDefault() || (EnterpriseKernelConfig{Backend: "tetragon"}).IsDefault() {
		t.Fatal("IsDefault does not treat backend auto as the default")
	}
}

func TestEnterpriseKernelSchema(t *testing.T) {
	if got, want := yamlFieldNames(reflect.TypeOf(EnterpriseKernelConfig{})), schemaObjectProperties(t, "enterprise", "kernel"); !reflect.DeepEqual(got, want) {
		t.Fatalf("EnterpriseKernelConfig yaml keys = %v, schema enterprise.kernel = %v", got, want)
	}
	validate := func(name, doc string) error {
		document, err := ParseV8YAML(name, []byte(doc))
		if err != nil {
			return err
		}
		return validateV8Schema(name, document)
	}
	const head = "config_version: 8\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n  kernel:\n"
	for _, body := range []string{"    backend: shirudo\n", "    mode: enforce\n    backend: tetragon\n    enforce_ack: " + tetragonAck + "\n"} {
		if err := validate("ok.yaml", head+body); err != nil {
			t.Errorf("schema rejected %q: %v", body, err)
		}
	}
	for _, body := range []string{"    backend: falco\n", "    socket: /x\n"} {
		if err := validate("bad.yaml", head+body); err == nil {
			t.Errorf("schema accepted %q", body)
		}
	}
}

func TestEnterpriseKernelDecodes(t *testing.T) {
	doc := "enterprise:\n  kernel:\n    backend: shirudo\n    mode: observe\n    enforce_ack: [" + tetragonAck + ", " + tetragonNextAck + "]\n"
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(bytes.NewReader([]byte(doc))); err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		t.Fatal(err)
	}
	want := EnterpriseKernelConfig{Mode: "observe", Backend: "shirudo", EnforceAck: acks(tetragonAck, tetragonNextAck)}
	if !reflect.DeepEqual(cfg.Enterprise.Kernel.Effective(), want.Effective()) {
		t.Fatalf("decoded %+v", cfg.Enterprise.Kernel)
	}
}

// enterprise.kernel.controls takes the opt-in family names and ids (any
// case, repeats folded); anything else is refused by name. Effective is the
// expanded, sorted id list, and only a block with controls is not default.
func TestEnterpriseKernelControls(t *testing.T) {
	cfg := managedKernelConfig(EnterpriseKernelConfig{Controls: []string{"kernel.credential_file_read", "KERNEL.AGENT_HOOK_CONFIG_WRITE"}})
	if err := resolveEnterpriseConfig(&cfg, "linux", ""); err != nil {
		t.Fatal(err)
	}
	got := cfg.Enterprise.Kernel.Effective().Controls
	if len(got) != 7 || got[0] != "kernel.agent_hook_config_write" || cfg.Enterprise.Kernel.IsDefault() {
		t.Fatalf("effective controls = %v", got)
	}
	for _, bad := range [][]string{{"kernel.ssh_private_key_read"}, {"kernel.everything"}, {"kernel.credential_file_read.npmrc"}} {
		cfg := managedKernelConfig(EnterpriseKernelConfig{Controls: bad})
		if err := resolveEnterpriseConfig(&cfg, "linux", ""); err == nil || !strings.Contains(err.Error(), "enterprise.kernel.controls") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if (EnterpriseKernelConfig{Controls: []string{}}).Written() {
		t.Fatal("an empty controls list writes the block")
	}
}
