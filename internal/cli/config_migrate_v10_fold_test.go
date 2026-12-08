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

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func runConfigMigrateTo(t *testing.T, path string, to int) {
	t.Helper()
	previousPath, previousTo, previousJSON := configMigratePath, configMigrateTo, configMigrateJSON
	t.Cleanup(func() { configMigratePath, configMigrateTo, configMigrateJSON = previousPath, previousTo, previousJSON })
	configMigratePath, configMigrateTo, configMigrateJSON = path, to, false
	previousOut := configMigrateCmd.OutOrStdout()
	configMigrateCmd.SetOut(&strings.Builder{})
	t.Cleanup(func() { configMigrateCmd.SetOut(previousOut) })
	if err := configMigrateCmd.RunE(configMigrateCmd, nil); err != nil {
		t.Fatalf("config migrate --to %d: %v", to, err)
	}
}

// `config migrate --to 10` folds a legacy custom-providers.json on a file
// that is on 9 or already on 10, and the file ends on 10: the fold never runs
// `--to 9`, which moves a config_version 10 file back.
func TestConfigMigrateTo10FoldsTheProvidersOverlayAndEndsOn10(t *testing.T) {
	for _, version := range []int{9, 10} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			t.Setenv("DEFENSECLAW_DEPLOYMENT_MODE", "")
			t.Setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "")
			dir := t.TempDir()
			t.Setenv("DEFENSECLAW_HOME", dir)
			path := filepath.Join(dir, "config.yaml")
			source := fmt.Sprintf("config_version: %d\ndata_dir: %s\nobservability: {}\n", version, dir)
			if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			overlay := filepath.Join(dir, config.ProvidersOverlayFile)
			if err := os.WriteFile(overlay, []byte(`{"providers":[{"name":"b11-new","domains":["b11-new.example.test"],"env_keys":["B11_NEW_KEY"]}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			runConfigMigrateTo(t, path, config.ConfigVersionV10)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := config.SourceConfigVersion(raw); got != config.ConfigVersionV10 {
				t.Fatalf("config_version = %d after --to 10, want 10:\n%s", got, raw)
			}
			if !strings.Contains(string(raw), "b11-new") {
				t.Fatalf("the overlay's provider was not folded:\n%s", raw)
			}
			if _, err := os.Stat(overlay); !os.IsNotExist(err) {
				t.Fatalf("%s is still a live input: %v", overlay, err)
			}
		})
	}
}

// A managed configuration is the administrator's: `config migrate --to 10`
// leaves it on config_version 9.
func TestConfigMigrateTo10LeavesAManagedConfigOn9(t *testing.T) {
	t.Setenv("DEFENSECLAW_DEPLOYMENT_MODE", "")
	t.Setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	source := []byte("config_version: 9\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\n" +
		"data_dir: " + dir + "\nobservability: {}\nopenshell:\n  enabled: false\n")
	if !config.StandaloneManagedSource(source) {
		t.Fatal("the fixture is not a managed standalone source")
	}
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	runConfigMigrateTo(t, path, config.ConfigVersionV10)
	if raw, _ := os.ReadFile(path); string(raw) != string(source) {
		t.Fatalf("config migrate --to 10 changed a managed config:\n%s", raw)
	}
	if _, err := os.Stat(config.MigrationV10RecordPath(path)); !os.IsNotExist(err) {
		t.Fatalf("a v10 record was written for a managed config: %v", err)
	}
}
