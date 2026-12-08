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
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// GAP-2463: on a Windows or macOS signing host a managed config_version 9
// source with no enterprise.profile resolves to Secure Client (the default
// profile there, or the host's pin), which config_version 9 refuses, and
// sign --platform linux read it so. A Linux bundle resolves for Linux; the
// host's own reading and the other targets are unchanged.
func TestGAP2463LinuxBundleParseResolvesForLinuxOnEverySigner(t *testing.T) {
	const source = "config_version: 9\ndeployment_mode: managed_enterprise\nguardrail:\n  enabled: true\n"
	previous := runningV8ProfileHost
	t.Cleanup(func() { runningV8ProfileHost = previous })
	for _, signer := range []string{"windows", "darwin"} {
		for _, pin := range []string{"", managed.ProfileSecureClient} {
			t.Run(signer+"/pin="+pin, func(t *testing.T) {
				runningV8ProfileHost = func() v8ProfileHost { return v8ProfileHost{goos: signer} }
				t.Setenv(managed.EnterpriseProfileEnv, pin)
				if _, err := ParseV8YAMLForPlatform("config.yaml", []byte(source), "linux"); err != nil {
					t.Fatalf("a Linux bundle signed on %s is refused: %v", signer, err)
				}
				if err := ValidateV8SchemaBytesForPlatform("config.yaml", []byte(source), "linux"); err != nil {
					t.Fatalf("schema check of a Linux bundle signed on %s: %v", signer, err)
				}
				// The signing host's own reading keeps its profile.
				if _, err := parseV8YAMLFor(runningV8ProfileHost(), "config.yaml", []byte(source)); err == nil || !strings.Contains(err.Error(), "config_version") {
					t.Fatalf("the %s host's own reading must stay Secure Client: %v", signer, err)
				}
				// A bundle for a Windows or macOS device keeps the signer's
				// checks (Secure Client signing is unchanged).
				for _, target := range []string{"windows", "darwin"} {
					if _, err := ParseV8YAMLForPlatform("config.yaml", []byte(source), target); err == nil {
						t.Fatalf("a %s bundle signed on %s must keep today's refusal", target, signer)
					}
				}
			})
		}
	}
	// A Linux bundle that declares secure_client is still refused.
	declared := source + "enterprise:\n  profile: secure_client\n"
	if _, err := ParseV8YAMLForPlatform("config.yaml", []byte(declared), "linux"); err == nil || !strings.Contains(err.Error(), "enterprise.profile") {
		t.Fatalf("a Linux bundle that declares secure_client must be refused at enterprise.profile: %v", err)
	}
}
