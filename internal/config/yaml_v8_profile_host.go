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
	"os"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// v8ProfileHost is where a config document's enterprise profile resolves:
// the running host (its OS, its pinned enterprise profile and its
// deployment-mode override), or a Linux device an offline bundle is signed
// for, which reads none of the signer's environment. A managed
// config_version 9 document with no enterprise.profile is a Secure Client
// source on a Windows or macOS host (the default profile there, or the
// host's pin) and a standalone one on Linux, which has no Secure Client, so
// a Linux bundle signed on Windows or macOS was refused.
type v8ProfileHost struct {
	goos string
	// target marks a bundle's target device: no environment.
	target bool
}

// runningV8ProfileHost is the running host; tests replace its OS.
var runningV8ProfileHost = func() v8ProfileHost { return v8ProfileHost{goos: runtime.GOOS} }

// v8ProfileHostFor is the profile host of a bundle signed for goos. A
// Linux device resolves as Linux with none of the signer's environment
// (Linux has one profile, standalone). Any other target keeps the signing
// host's checks: a Windows or macOS device's profile is fixed when it is
// installed, which the signer cannot see, and Secure Client signing is left
// as it was.
func v8ProfileHostFor(goos string) v8ProfileHost {
	if goos == "linux" {
		return v8ProfileHost{goos: goos, target: true}
	}
	return runningV8ProfileHost()
}

func (h v8ProfileHost) getenv(key string) string {
	if h.target {
		return ""
	}
	return os.Getenv(key)
}

// deploymentMode is the document's deployment_mode, or the host's pin.
func (h v8ProfileHost) deploymentMode(root *yaml.Node) string {
	mode := normalizeDeploymentMode(yamlScalarValue(v8YAMLMapValue(root, "deployment_mode")))
	if env := strings.TrimSpace(h.getenv(managed.DeploymentModeEnv)); env != "" {
		mode = normalizeDeploymentMode(env)
	}
	return mode
}

// managedDocument reports whether the document is a managed deployment, on
// either profile.
func (h v8ProfileHost) managedDocument(root *yaml.Node) bool {
	return managed.IsManagedEnterprise(h.deploymentMode(root))
}

// secureClientDocument reports whether the document is a managed deployment
// on the Secure Client profile (pinned or configured) on this host.
func (h v8ProfileHost) secureClientDocument(root *yaml.Node) bool {
	if !h.managedDocument(root) {
		return false
	}
	mode := h.deploymentMode(root)
	declared := yamlScalarValue(v8YAMLMapValue(v8YAMLMapValue(root, "enterprise"), "profile"))
	profile, err := managed.ResolveEnterpriseProfile(h.goos, mode, h.getenv(managed.EnterpriseProfileEnv), declared)
	if err != nil {
		// An unresolvable pin is never treated as permission to move rows.
		return !managed.IsStandaloneProfile(managed.NormalizeEnterpriseProfile(declared))
	}
	return managed.IsSecureClientProfile(profile)
}

// ParseV8YAMLForPlatform is ParseV8YAML for a bundle signed for goos
// (v8ProfileHostFor): for a Linux device the enterprise profile resolves
// for Linux, with none of the signing host's pinned profile or deployment
// mode. For any other goos it is ParseV8YAML.
func ParseV8YAMLForPlatform(source string, data []byte, goos string) (*V8YAMLDocument, error) {
	host := v8ProfileHostFor(goos)
	if !host.target {
		return ParseV8YAML(source, data)
	}
	return parseV8YAMLFor(host, source, data)
}
