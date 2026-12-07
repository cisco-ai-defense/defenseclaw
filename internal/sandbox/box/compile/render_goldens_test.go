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

package compile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The Linux goldens pin the complete native and Dogwood output for each
// built-in pack and supported harness. The macOS facts gate must pass before
// adding macOS goldens or enabling that backend.
func TestRenderBoxLinuxGoldens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Strands Box launches only on Linux: Render requires an executable launch command, and Windows file modes have no execute bit")
	}
	for _, pack := range []string{"open", "balanced", "strict"} {
		for _, harness := range []string{"claudecode", "codex"} {
			t.Run(pack+"/"+harness, func(t *testing.T) {
				plan := renderFixture(t)
				plan.Files.GOOS = "linux"
				if harness == "claudecode" {
					program := filepath.Join(filepath.Dir(plan.Files.BoxDir), "agent", "bin", "claude")
					if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
						t.Fatal(err)
					}
					plan.Files.Executables = []string{program}
					plan.Command = []string{program, "--version"}
				}
				eff := resolvedNetwork(t, pack, harness)
				out, err := Render(eff, plan)
				if err != nil {
					t.Fatal(err)
				}
				root := filepath.Dir(plan.Files.OperatorHome)
				for suffix, actual := range map[string]string{
					"box.toml":  out.TOML,
					"policy.dw": out.Policy,
				} {
					actual = strings.ReplaceAll(actual, root, "${ROOT}")
					path := filepath.Join("testdata", pack+"_"+harness+"_linux."+suffix+".golden")
					if os.Getenv("BOX_UPDATE_GOLDENS") == "1" {
						if err := os.MkdirAll("testdata", 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(path, []byte(actual), 0o644); err != nil {
							t.Fatal(err)
						}
					}
					want, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					if actual != string(want) {
						t.Errorf("%s changed: got %d bytes, golden %d bytes", path, len(actual), len(want))
					}
				}
			})
		}
	}
}
