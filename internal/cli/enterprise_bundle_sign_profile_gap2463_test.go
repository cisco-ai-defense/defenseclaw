// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// gap2463SubstrateConfig is a managed config_version 9 Substrate bundle
// source that names no enterprise profile (bundle apply refuses an
// enterprise block, so it cannot name one).
const gap2463SubstrateConfig = "config_version: 9\ndeployment_mode: managed_enterprise\nguardrail:\n  enabled: true\n  mode: action\n"

func signGAP2463Bundle(t *testing.T, platform string) (string, int) {
	t.Helper()
	e := newBundleCLIEnv(t)
	in := filepath.Join(e.dir, "policy-"+platform)
	if err := os.MkdirAll(in, 0o755); err != nil {
		t.Fatal(err)
	}
	writeBundleTestFile(t, filepath.Join(in, "config.yaml"), []byte(gap2463SubstrateConfig))
	return runBundle(t, "sign", "--in", in, "--out", filepath.Join(e.dir, platform+".dcbundle"), "--platform", platform,
		"--tenant", "acme", "--device-group", "eng", "--version", "3", "--created-by", "operator:alice",
		"--key", filepath.Join(e.dir, "key.pem"), "--key-id", "k1", "--json")
}

// GAP-2463: bundle sign --platform linux read config_version 9 against the
// signing host's managed profile. A Secure Client workstation pins
// secure_client (and a Windows or macOS host defaults to it), so a Linux
// bundle signed there was refused, though Linux has no Secure Client. A
// Linux bundle now resolves its profile for Linux with none of the signer's
// environment.
func TestGAP2463LinuxBundleSignIgnoresTheSignersPinnedProfile(t *testing.T) {
	t.Setenv(managed.EnterpriseProfileEnv, managed.ProfileSecureClient)
	t.Setenv(managed.DeploymentModeEnv, "managed_enterprise")
	if out, code := signGAP2463Bundle(t, "linux"); code != 0 {
		t.Fatalf("a Linux bundle signed on a Secure Client workstation is refused: exit %d\n%s", code, out)
	}
}

// The device side is unchanged: a host pinned to secure_client still reads
// a config_version 9 source as Secure Client and refuses it. A Linux host
// refuses it at enterprise.profile; a Windows host, where Secure Client
// stays on config_version 8, refuses its config_version.
func TestGAP2463HostConfigCheckKeepsThePinnedProfile(t *testing.T) {
	t.Setenv(managed.EnterpriseProfileEnv, managed.ProfileSecureClient)
	err := config.ValidateV8SchemaBytes("config.yaml", []byte(gap2463SubstrateConfig))
	want := ""
	switch runtime.GOOS {
	case "linux":
		want = "enterprise.profile"
	case "windows":
		want = "config_version_unsupported"
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("a host pinned to secure_client must still refuse the source (%s): %v", want, err)
	}
}
