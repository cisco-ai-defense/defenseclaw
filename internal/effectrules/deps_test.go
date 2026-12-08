// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules_test

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoHookpathsOrActionfactsDeps enforces that internal/effectrules never
// imports internal/hookpaths or internal/actionfacts (directly or transitively).
// All filesystem link resolution flows through internal/effects/fsres, and
// shared protected file lists live in internal/protectedsets.
func TestNoHookpathsOrActionfactsDeps(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps . failed: %v\n%s", err, out)
	}
	forbidden := []string{
		"github.com/defenseclaw/defenseclaw/internal/hookpaths",
		"github.com/defenseclaw/defenseclaw/internal/actionfacts",
	}
	for _, dep := range strings.Fields(string(out)) {
		for _, bad := range forbidden {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				t.Errorf("internal/effectrules transitively depends on forbidden package %s", dep)
			}
		}
	}
}
