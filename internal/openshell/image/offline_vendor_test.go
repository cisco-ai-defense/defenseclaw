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

package image

import (
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/openshell/harness"
)

func TestOfflineClaudeBuildRequiresPinnedStagedBinary(t *testing.T) {
	spec := offlineVendorSpec()
	spec.Offline = true
	if _, err := NewContext(spec); err == nil || !strings.Contains(err.Error(), "stage-images") {
		t.Fatalf("missing staged vendor binary: %v", err)
	}
	spec.StagedClaude = []byte("wrong binary")
	if _, err := NewContext(spec); err == nil || !strings.Contains(err.Error(), "pinned release") {
		t.Fatalf("unverified staged vendor binary: %v", err)
	}
}

func TestOnlineClaudeBuildIgnoresStaleStagedBinary(t *testing.T) {
	spec := offlineVendorSpec()
	spec.StagedClaude = []byte("an old release binary")
	c, err := NewContext(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range c.Files {
		if f.Name == "staged-claude" {
			t.Fatal("online build included a stale vendor binary")
		}
	}
}

// Keep this fixture in a Windows-buildable file. The shared image test
// fixture lives behind !windows, while these offline checks are portable.
func offlineVendorSpec() BuildSpec {
	return BuildSpec{
		Harness: harness.ClaudeCode, UID: 1000, GID: 1000, IngressPort: 18971,
		DefenseClawVersion: "1.2.3", Repository: "e-defenseclaw-sandbox", Owner: "e0e0e0e0e0e0e0e0",
	}
}
