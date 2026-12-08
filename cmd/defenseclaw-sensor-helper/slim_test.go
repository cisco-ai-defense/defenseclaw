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

package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestSensorHelperDependencyBoundary guards the privileged sensor helper
// binary footprint by ensuring it never pulls in the gateway, OPA, SQLite,
// AWS SDK, or OpenTelemetry dependency graphs.
func TestSensorHelperDependencyBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps .: %v\n%s", err, out)
	}

	forbiddenExact := []string{
		"github.com/defenseclaw/defenseclaw/internal/gateway",
	}
	forbiddenPrefixes := []string{
		"github.com/open-policy-agent/opa",
		"modernc.org/sqlite",
		"github.com/aws/aws-sdk-go-v2",
		"go.opentelemetry.io/otel",
	}

	var violations []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep := strings.TrimSpace(line)
		if dep == "" {
			continue
		}
		for _, exact := range forbiddenExact {
			if dep == exact {
				violations = append(violations, dep)
			}
		}
		for _, prefix := range forbiddenPrefixes {
			if dep == prefix || strings.HasPrefix(dep, prefix+"/") {
				violations = append(violations, dep)
			}
		}
	}
	if len(violations) > 0 {
		t.Fatalf("cmd/defenseclaw-sensor-helper pulled forbidden heavy dependencies:\n%s", strings.Join(violations, "\n"))
	}
}
