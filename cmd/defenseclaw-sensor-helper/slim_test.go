// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestSensorHelperLinksNoHeavyGatewayOrHookPackages ensures the root kernel
// sensor helper stays lean and never re-links schemas, internal/enterprisehooks,
// internal/gateway/connector, internal/actionfacts, internal/effects, or the
// shell parser.
func TestSensorHelperLinksNoHeavyGatewayOrHookPackages(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps .: %v\n%s", err, out)
	}
	forbidden := []string{
		"github.com/defenseclaw/defenseclaw/schemas",
		"github.com/defenseclaw/defenseclaw/internal/enterprisehooks",
		"github.com/defenseclaw/defenseclaw/internal/gateway/connector",
		"github.com/defenseclaw/defenseclaw/internal/actionfacts",
		"github.com/defenseclaw/defenseclaw/internal/effects",
		"github.com/defenseclaw/defenseclaw/internal/hookpaths",
		"mvdan.cc/sh/v3",
	}
	allowed := map[string]bool{
		"github.com/defenseclaw/defenseclaw/internal/enterprisehooks/ehmanifest":      true,
		"github.com/defenseclaw/defenseclaw/internal/gateway/connector/connectormeta": true,
	}
	var hits []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep := strings.TrimSpace(line)
		if allowed[dep] {
			continue
		}
		for _, bad := range forbidden {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				hits = append(hits, dep)
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("cmd/defenseclaw-sensor-helper linked forbidden heavy packages:\n%s", strings.Join(hits, "\n"))
	}
}
