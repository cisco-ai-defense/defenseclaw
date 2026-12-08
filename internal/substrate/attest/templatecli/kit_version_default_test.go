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

package templatecli

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/substrate/controller"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

// A template built without --kit-version carried "dev", and a controller
// of a release refuses a kit with no major.minor (sandbox.kit_refused: the
// agent gets no network). The default is now the version of the
// DefenseClaw that builds the template, the same version its controller
// judges kits by; a dev build still says dev.
func TestBuildKitVersionDefaultIsThisRelease(t *testing.T) {
	t.Cleanup(version.ResetForTesting)
	for _, tc := range []struct{ binary, want string }{
		{"1.0.12", "1.0.12"},
		{"v1.0.12", "v1.0.12"},
		{"dev", "dev"},
	} {
		version.SetBinaryVersion(tc.binary)
		got := buildKitVersionDefault()
		if got != tc.want {
			t.Errorf("binary %q: --kit-version default %q, want %q", tc.binary, got, tc.want)
		}
		if tc.binary != "dev" && !controller.KitAccepted(tc.binary, got) {
			t.Errorf("binary %q: a controller of the same release refuses the default kit %q", tc.binary, got)
		}
	}
}
