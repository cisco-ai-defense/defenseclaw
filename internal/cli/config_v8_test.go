// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/legacyconnector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability"
)

func TestReadConfigErrorDoesNotNameOldVersion(t *testing.T) {
	_, err := readConfigV8Source(filepath.Join(t.TempDir(), "missing-config.yaml"))
	if err == nil || strings.Contains(err.Error(), "v8") || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("config read error = %v", err)
	}
}

func TestV9ValidationFailureNamesCurrentVersion(t *testing.T) {
	err := &config.V8SchemaError{
		Version: 9, Path: "$.guardrail.mode", Keyword: "enum",
		Summary: "configuration violates the enum constraint",
		Action:  "inspect the config_version 9 settings reference and correct this field",
	}
	failure := configV8ValidationFailure(err)
	if failure.ConfigVersion != 9 || strings.Contains(failure.Reason, "v8") ||
		!strings.Contains(failure.Reason, "config_version 9") {
		t.Fatalf("v9 validation failure = %+v", failure)
	}
}

func TestRetiredConfigKeyDiagnosticsNameMigration(t *testing.T) {
	err := config.ValidateV8SchemaBytes("config.yaml", []byte("config_version: 9\naudit_sinks: []\n"))
	if err == nil {
		t.Fatal("retired key accepted")
	}
	const want = "audit_sinks was retired in config_version 8; use observability.destinations"
	failure := configV8ValidationFailure(err)
	if failure.Path != "$.audit_sinks" || !strings.Contains(failure.Reason, want) || strings.Contains(failure.Reason, "suggested field") {
		t.Fatalf("validate diagnostic = %+v, want %q", failure, want)
	}
	problem, ok := configSchemaProblem(err)
	if !ok || !strings.Contains(problem, want) || strings.Contains(problem, "did you mean") {
		t.Fatalf("status diagnostic = %q (%t), want %q", problem, ok, want)
	}
}

func TestLoadConfigV8FileValidatesTargetRuntimeConnectorRoster(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	raw := []byte(`config_version: 8
data_dir: ` + directory + `
guardrail:
  enabled: true
  mode: observe
  connectors:
    codex: {}
    claudecode: {}
observability: {}
`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfigV8File(path, directory)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"claudecode", "codex"}
	if got := loaded.runtime.ActiveConnectors(); !reflect.DeepEqual(got, want) {
		t.Fatalf("staged target runtime connectors = %v, want %v", got, want)
	}
}

// The gateway loads config through this v8 loader. A roster that still names
// the retired Desktop connector must load as the replacement connector instead
// of failing the roster check, or every gateway command refuses to start
// until `defenseclaw migrate` rewrites the file.
func TestLoadConfigV8FileAcceptsRetiredConnectorKey(t *testing.T) {
	retired := legacyconnector.RetiredDesktopID
	replacement := legacyconnector.Replacement
	cases := []struct {
		name       string
		connectors string
		want       []string
		wantMode   string
	}{
		{
			name:       "retired key renamed",
			connectors: "    codex: {}\n    " + retired + ":\n      mode: action\n",
			want:       []string{"codex", replacement},
			wantMode:   "action",
		},
		{
			name:       "explicit replacement wins",
			connectors: "    " + replacement + ":\n      mode: observe\n    " + retired + ":\n      mode: action\n",
			want:       []string{replacement},
			wantMode:   "observe",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "config.yaml")
			raw := []byte("config_version: 8\ndata_dir: " + directory + "\nguardrail:\n  enabled: true\n  mode: observe\n  connectors:\n" +
				tc.connectors + "observability: {}\n")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := loadConfigV8File(path, directory)
			if err != nil {
				t.Fatalf("loadConfigV8File: %v", err)
			}
			if got := loaded.runtime.ActiveConnectors(); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("staged target runtime connectors = %v, want %v", got, tc.want)
			}
			if got := loaded.runtime.Guardrail.Connectors[replacement].Mode; got != tc.wantMode {
				t.Fatalf("%s mode = %q, want %q", replacement, got, tc.wantMode)
			}
		})
	}
}

func TestValidateRuntimeV8ConnectorRosterReportsExactSafePath(t *testing.T) {
	document, err := config.ParseV8YAML("candidate.yaml", []byte(`config_version: 8
guardrail:
  connectors:
    codex: {}
observability: {}
`))
	if err != nil {
		t.Fatal(err)
	}
	err = validateRuntimeV8ConnectorRoster(document, &config.Config{})
	var semanticError *config.V8SemanticError
	if !errors.As(err, &semanticError) {
		t.Fatalf("connector roster error = %T, want *config.V8SemanticError: %v", err, err)
	}
	if semanticError.Path != "$.guardrail.connectors.codex" ||
		semanticError.Summary != "target runtime did not retain the configured connector" {
		t.Fatalf("connector roster diagnostic = %+v", semanticError)
	}
	failure := configV8ValidationFailure(err)
	if failure.Path != "$.guardrail.connectors.codex" ||
		!strings.Contains(failure.Reason, "target runtime did not retain the configured connector") ||
		!strings.Contains(failure.Reason, "refuse activation and keep the live configuration unchanged") {
		t.Fatalf("connector roster wire diagnostic = %+v", failure)
	}
}

func TestCompileConfigV8FileUsesCanonicalMaskedPlan(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	raw := `config_version: 8
data_dir: ` + directory + `
observability:
  destinations:
    - name: collector
      kind: otlp
      endpoint: https://collector.example.test
      headers:
        authorization: static-secret-value
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	compiled, source, gatewayAPIPort, err := compileConfigV8File(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if source != path || compiled.DataDir != directory || gatewayAPIPort != config.DefaultGatewayAPIPort {
		t.Fatalf("source/data dir/API port = %q/%q/%d", source, compiled.DataDir, gatewayAPIPort)
	}
	effective := string(compiled.Plan.EffectiveJSON())
	for _, secret := range []string{"static-secret-value"} {
		if strings.Contains(effective, secret) {
			t.Fatalf("effective plan contains display secret %q: %s", secret, effective)
		}
	}
	if !strings.Contains(effective, "[REDACTED]") {
		t.Fatalf("effective plan did not mark masked values: %s", effective)
	}
	if got := compiled.Plan.Snapshot().Destinations[1].SelectedSignals; len(got) != 3 {
		t.Fatalf("general OTLP selected signals = %v, want all three", got)
	}
}

func TestConfigV8ValidateEmitsValueSafeStructuredFailure(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	secretLikeInvalidValue := "private-invalid-temporality"
	raw := "config_version: 8\nobservability:\n  metric_policy:\n    temporality: " + secretLikeInvalidValue + "\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
	previousOutput := configV8ValidateCmd.OutOrStdout()
	configV8ConfigPath, configV8DataDir = path, directory
	t.Cleanup(func() {
		configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
		configV8ValidateCmd.SetOut(previousOutput)
	})
	output := &strings.Builder{}
	configV8ValidateCmd.SetOut(output)
	err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil)
	if err == nil {
		t.Fatal("config-v8 validate accepted an invalid candidate")
	}
	if strings.Contains(err.Error(), secretLikeInvalidValue) || strings.Contains(output.String(), secretLikeInvalidValue) {
		t.Fatalf("structured validation failure leaked the rejected value: err=%v output=%s", err, output)
	}
	var failure configV8WireFailure
	if decodeErr := json.Unmarshal([]byte(output.String()), &failure); decodeErr != nil {
		t.Fatalf("decode structured failure: %v", decodeErr)
	}
	if failure.WireVersion != configV8WireVersion || failure.Kind != "validation_error" ||
		failure.ConfigVersion != config.ObservabilityV8ConfigVersion ||
		failure.Path != "$.observability.metric_policy.temporality" ||
		!strings.Contains(failure.Reason, "config_schema_invalid") ||
		!strings.Contains(failure.Reason, "expected one of") {
		t.Fatalf("structured validation failure = %+v", failure)
	}
}

// A value the schema refuses is reported at its field, with what the field
// takes, before the runtime loader's own check of it (which reached the wire
// only as "configuration could not be compiled safely" at "$", the #1019
// retest), and still without the rejected value.
func TestConfigV8ValidateNamesTheFieldAndWhatItTakes(t *testing.T) {
	for _, c := range []struct {
		source, value, path, want string
	}{
		{"openshell:\n  workdir: {undo_ignored: {enabled: true, max_mb: 2000000}}\n", "2000000",
			"$.openshell.workdir.undo_ignored.max_mb", "expected a number between 0 and 1048576"},
		{"openshell:\n  workdir: {undo_ignored: {max_mb: -5}}\n", "-5",
			"$.openshell.workdir.undo_ignored.max_mb", "expected a number between 0 and 1048576"},
		{"openshell:\n  llm: bogus\n", "bogus",
			"$.openshell.llm", `expected one of ["auto","none","anthropic","claude-oauth","openai","bedrock","gemini"]`},
	} {
		directory := t.TempDir()
		path := filepath.Join(directory, "config.yaml")
		if err := os.WriteFile(path, []byte("config_version: 8\ndata_dir: "+directory+"\n"+c.source), 0o600); err != nil {
			t.Fatal(err)
		}
		previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
		previousOutput := configV8ValidateCmd.OutOrStdout()
		configV8ConfigPath, configV8DataDir = path, directory
		output := &strings.Builder{}
		configV8ValidateCmd.SetOut(output)
		err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil)
		configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
		configV8ValidateCmd.SetOut(previousOutput)
		if err == nil {
			t.Fatalf("%s: config-v8 validate accepted it", c.path)
		}
		var failure configV8WireFailure
		if decodeErr := json.Unmarshal([]byte(output.String()), &failure); decodeErr != nil {
			t.Fatalf("decode structured failure: %v (%s)", decodeErr, output)
		}
		if failure.Path != c.path || !strings.Contains(failure.Reason, "config_schema_invalid") || !strings.Contains(failure.Reason, c.want) {
			t.Fatalf("structured validation failure = %+v\nwant %s: %s", failure, c.path, c.want)
		}
		if strings.Contains(failure.Reason, c.value) {
			t.Fatalf("the failure names the rejected value %s: %+v", c.value, failure)
		}
	}
}

// GAP-0044: a per-user config that carries a managed snippet
// (enterprise.tetragon from the Tetragon guide) is refused at
// $.enterprise with the reason and the way out, not as a config that
// "could not be compiled safely" at $.
func TestConfigV8ValidateNamesTheEnterpriseBlockOfAPerUserConfig(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	source := "config_version: 8\ndata_dir: " + directory + "\nenterprise:\n  tetragon:\n    mode: observe\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
	previousOutput := configV8ValidateCmd.OutOrStdout()
	configV8ConfigPath, configV8DataDir = path, directory
	output := &strings.Builder{}
	configV8ValidateCmd.SetOut(output)
	err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil)
	configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
	configV8ValidateCmd.SetOut(previousOutput)
	if err == nil {
		t.Fatal("config-v8 validate accepted an enterprise block in a per-user config")
	}
	var failure configV8WireFailure
	if decodeErr := json.Unmarshal([]byte(output.String()), &failure); decodeErr != nil {
		t.Fatalf("decode structured failure: %v (%s)", decodeErr, output)
	}
	if failure.Path != "$.enterprise" || !strings.Contains(failure.Reason, "requires deployment_mode managed_enterprise") ||
		!strings.Contains(failure.Reason, "remove the enterprise block") {
		t.Fatalf("structured validation failure = %+v", failure)
	}
}

// GAP-0288: an assignment naming a profile that guardrail.profiles does not
// define reached the wire only as "configuration could not be compiled
// safely" at "$". It now names the assignment's field and the profile.
func TestConfigV8ValidateNamesTheUnknownProfile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	source := "config_version: 8\ndata_dir: " + directory + "\nguardrail:\n  profiles:\n    ihs-a: {mode: observe}\n" +
		"  profile_assignments:\n    - profile: ihs-nope\n      match: {groups: [dc-s-a]}\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
	previousOutput := configV8ValidateCmd.OutOrStdout()
	configV8ConfigPath, configV8DataDir = path, directory
	output := &strings.Builder{}
	configV8ValidateCmd.SetOut(output)
	err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil)
	configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
	configV8ValidateCmd.SetOut(previousOutput)
	if err == nil {
		t.Fatal("config-v8 validate accepted an assignment of an undefined profile")
	}
	var failure configV8WireFailure
	if decodeErr := json.Unmarshal([]byte(output.String()), &failure); decodeErr != nil {
		t.Fatalf("decode structured failure: %v (%s)", decodeErr, output)
	}
	if failure.Path != "$.guardrail.profile_assignments[0].profile" ||
		!strings.Contains(failure.Reason, `unknown profile "ihs-nope"`) || !strings.Contains(failure.Reason, "defines ihs-a") {
		t.Fatalf("structured validation failure = %+v", failure)
	}
}

func TestConfigV8BlankProfileSelectorNamesThePathOnce(t *testing.T) {
	for _, selector := range []string{"groups", "users"} {
		t.Run(selector, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "config.yaml")
			source := "config_version: 9\ndata_dir: " + directory + "\nguardrail:\n  profiles:\n    contractors: {mode: action}\n" +
				"  profile_assignments:\n    - profile: contractors\n      match: {" + selector + ": [\" \" ]}\n"
			if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
			previousOutput := configV8ValidateCmd.OutOrStdout()
			configV8ConfigPath, configV8DataDir = path, directory
			output := &strings.Builder{}
			configV8ValidateCmd.SetOut(output)
			t.Cleanup(func() {
				configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
				configV8ValidateCmd.SetOut(previousOutput)
			})
			err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil)
			setting := "guardrail.profile_assignments[0].match." + selector
			if err == nil || strings.Count(err.Error(), setting) != 1 || !strings.Contains(err.Error(), "an entry is empty") {
				t.Fatalf("plain selector refusal: %v", err)
			}
			var failure configV8WireFailure
			if err := json.Unmarshal([]byte(output.String()), &failure); err != nil {
				t.Fatal(err)
			}
			if strings.Count(failure.Reason, setting) > 0 || failure.Path != "$."+setting {
				t.Fatalf("structured selector refusal repeats or loses the setting: %+v", failure)
			}
		})
	}
}

// GAP-0553: a standalone config whose default OpenShell gateway port collides
// with gateway.api_port was refused only as "configuration could not be
// compiled safely" at "$". It names enterprise.sandbox.openshell.gateway_port and the
// port it collides with, and the same file with the managed API port validates.
func TestConfigV8ValidateNamesTheOpenShellPortCollision(t *testing.T) {
	validate := func(apiPort int) (configV8WireFailure, error) {
		directory := t.TempDir()
		path := filepath.Join(directory, "config.yaml")
		source := fmt.Sprintf("config_version: 9\ndata_dir: %s\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: standalone\ngateway:\n  api_port: %d\n", directory, apiPort)
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
		previousOutput := configV8ValidateCmd.OutOrStdout()
		configV8ConfigPath, configV8DataDir = path, directory
		output := &strings.Builder{}
		configV8ValidateCmd.SetOut(output)
		err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil)
		configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
		configV8ValidateCmd.SetOut(previousOutput)
		var failure configV8WireFailure
		if err != nil {
			if decodeErr := json.Unmarshal([]byte(output.String()), &failure); decodeErr != nil {
				t.Fatalf("decode structured failure: %v (%s)", decodeErr, output)
			}
		}
		return failure, err
	}
	failure, err := validate(config.DefaultEnterpriseOpenShellGatewayPort)
	if err == nil {
		t.Fatal("config-v8 validate accepted the default OpenShell port on the API port")
	}
	if failure.Path != "$.enterprise.openshell.gateway_port" ||
		!strings.Contains(failure.Reason, "collides with gateway.api_port") ||
		!strings.Contains(failure.Reason, strconv.Itoa(config.DefaultEnterpriseOpenShellGatewayPort)) {
		t.Fatalf("structured validation failure = %+v", failure)
	}
	// The control is the managed API port, the only one ensure accepts
	// (GAP-0601).
	if _, err := validate(18970); err != nil {
		t.Fatalf("the control with the managed API port does not validate: %v", err)
	}
}

func TestCompileConfigV8FileLoadsInstallationDotEnvForValidationOnly(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	secretName := "DEFENSECLAW_TEST_KEY"
	t.Setenv(secretName, "")
	if err := os.WriteFile(filepath.Join(directory, ".env"), []byte(secretName+"=resolved-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := `config_version: 8
data_dir: ` + directory + `
observability:
  destinations:
    - name: collector
      kind: otlp
      endpoint: https://collector.example.test
      headers:
        authorization: {env: ` + secretName + `}
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	compiled, _, _, err := compileConfigV8File(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(compiled.Plan.EffectiveJSON()), "resolved-value") {
		t.Fatal("resolved secret entered effective output")
	}
}

func TestConfigV8MachineCommandsBypassRuntimeInitialization(t *testing.T) {
	if configV8Cmd.PersistentPreRunE == nil || configV8Cmd.PersistentPostRun == nil {
		t.Fatal("config-v8 helper must override root runtime hooks")
	}
	// Other tests of the package leave the runtime state set; start from
	// none, so the check below sees only what the helper's hook set
	// (rel-1-0-6 GAP-0306), and put it back after.
	previousCfg, previousStore, previousLog := cfg, auditStore, auditLog
	cfg, auditStore, auditLog = nil, nil, nil
	t.Cleanup(func() { cfg, auditStore, auditLog = previousCfg, previousStore, previousLog })
	if err := configV8Cmd.PersistentPreRunE(configV8Cmd, nil); err != nil {
		t.Fatal(err)
	}
	if cfg != nil || auditStore != nil || auditLog != nil {
		t.Fatal("offline config helper initialized runtime state")
	}
	var schema map[string]any
	if err := json.Unmarshal(publicSchemaForTest(t), &schema); err != nil {
		t.Fatal(err)
	}
	if schema["$id"] == nil {
		t.Fatal("embedded schema is missing its identity")
	}
}

func TestConfigV8EffectiveWireEnvelopeIsVersioned(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	raw := "config_version: 8\ndata_dir: " + directory + "\ngateway:\n  api_port: 29071\nobservability: {}\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
	configV8ConfigPath, configV8DataDir = path, ""
	t.Cleanup(func() { configV8ConfigPath, configV8DataDir = previousPath, previousDataDir })
	output := &strings.Builder{}
	configV8EffectiveCmd.SetOut(output)
	if err := configV8EffectiveCmd.RunE(configV8EffectiveCmd, nil); err != nil {
		t.Fatal(err)
	}
	var response configV8WireResponse
	if err := json.Unmarshal([]byte(output.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.WireVersion != configV8WireVersion || response.Kind != "effective" || len(response.Effective) == 0 {
		t.Fatalf("unexpected helper response: %+v", response)
	}
	if response.GatewayAPIPort != 29071 {
		t.Fatalf("gateway API port = %d, want 29071", response.GatewayAPIPort)
	}
	if response.NetworkValidation != "offline_syntax_and_literal_policy_only" {
		t.Fatalf("network validation marker = %q", response.NetworkValidation)
	}
}

func TestConfigV8EffectiveWireProvenanceIsLeafCompleteAndSecretSafe(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	const secret = "provenance-bridge-secret"
	raw := "config_version: 8\ndata_dir: " + directory + `
observability:
  destinations:
    - name: collector
      kind: otlp
      endpoint: https://collector.example.test
      headers:
        authorization: ` + secret + `
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
	configV8ConfigPath, configV8DataDir = path, ""
	t.Cleanup(func() { configV8ConfigPath, configV8DataDir = previousPath, previousDataDir })
	output := &strings.Builder{}
	configV8EffectiveCmd.SetOut(output)
	if err := configV8EffectiveCmd.RunE(configV8EffectiveCmd, nil); err != nil {
		t.Fatal(err)
	}
	encoded := output.String()
	if strings.Contains(encoded, secret) {
		t.Fatal("effective provenance wire leaked source secret")
	}
	if !strings.Contains(encoded, `"value_path":"observability.destinations[1].transport.endpoint"`) ||
		!strings.Contains(encoded, "[REDACTED]") {
		t.Fatalf("effective provenance wire omitted leaf coverage or masking: %s", encoded)
	}
}

func TestConfigV8ReadOnlyManagedPlanAndStatusUseEffectiveConfig(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.yaml")
	// The service definition pins the mode; a .env cannot (GAP-0082).
	t.Setenv(managed.DeploymentModeEnv, managed.DeploymentModeManagedEnterprise)
	raw := []byte("config_version: 8\ndata_dir: " + directory + `
observability:
  buckets:
    platform.health:
      collect: {logs: false}
    ai.discovery:
      collect: {logs: false}
    diagnostic:
      collect: {logs: false}
`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	base, err := config.ParseCompileObservabilityV8(
		path,
		raw,
		config.ObservabilityV8CompileOptions{DefaultDataDir: directory},
	)
	if err != nil {
		t.Fatal(err)
	}
	managedPlan, err := config.WithObservabilityV8ManagedMetricTemporality(
		base.Plan, managed.DeploymentModeManagedEnterprise, "")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := config.WithObservabilityV8ManagedAIDDestination(
		managedPlan,
		config.ObservabilityV8ManagedAIDOptions{
			DeploymentMode: managed.DeploymentModeManagedEnterprise,
			// Without an enterprise block the host default applies:
			// standalone on Linux (no Secure Client sink), Secure Client
			// elsewhere.
			Profile:  managed.DefaultEnterpriseProfile(runtime.GOOS),
			Endpoint: config.DefaultConfig().CiscoAIDefense.Endpoint,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	previousPath, previousDataDir := configV8ConfigPath, configV8DataDir
	previousValidateOut := configV8ValidateCmd.OutOrStdout()
	previousEffectiveOut := configV8EffectiveCmd.OutOrStdout()
	configV8ConfigPath, configV8DataDir = path, ""
	t.Cleanup(func() {
		configV8ConfigPath, configV8DataDir = previousPath, previousDataDir
		configV8ValidateCmd.SetOut(previousValidateOut)
		configV8EffectiveCmd.SetOut(previousEffectiveOut)
	})

	validationOutput := &strings.Builder{}
	configV8ValidateCmd.SetOut(validationOutput)
	if err := configV8ValidateCmd.RunE(configV8ValidateCmd, nil); err != nil {
		t.Fatal(err)
	}
	var validation configV8WireResponse
	if err := json.Unmarshal([]byte(validationOutput.String()), &validation); err != nil {
		t.Fatal(err)
	}

	effectiveOutput := &strings.Builder{}
	configV8EffectiveCmd.SetOut(effectiveOutput)
	if err := configV8EffectiveCmd.RunE(configV8EffectiveCmd, nil); err != nil {
		t.Fatal(err)
	}
	var effective configV8WireResponse
	if err := json.Unmarshal([]byte(effectiveOutput.String()), &effective); err != nil {
		t.Fatal(err)
	}
	if validation.PlanDigest != expected.Digest() || effective.PlanDigest != expected.Digest() {
		t.Fatalf(
			"read-only managed digests = validate %q, effective %q; want %q",
			validation.PlanDigest,
			effective.PlanDigest,
			expected.Digest(),
		)
	}
	if !bytes.Equal(effective.Effective, expected.EffectiveJSON()) {
		t.Fatalf("read-only effective plan does not match generated managed plan")
	}

	if managed.IsStandaloneProfile(managed.DefaultEnterpriseProfile(runtime.GOOS)) {
		if _, ok := expected.RuntimeDestination(config.ObservabilityV8ManagedAIDDestinationName); ok {
			t.Fatal("standalone managed plan gained the Secure Client AI Defense destination")
		}
		return
	}

	snapshot := expected.Snapshot()
	destination, ok := expected.RuntimeDestination(config.ObservabilityV8ManagedAIDDestinationName)
	if !ok || !destination.Generated || destination.Transport.Endpoint !=
		config.DefaultConfig().CiscoAIDefense.Endpoint+config.ObservabilityV8ManagedAIDIngestPath {
		t.Fatalf("generated managed destination = %+v, present=%v", destination, ok)
	}
	for bucket, detail := range map[observability.Bucket]string{
		observability.BucketPlatformHealth: "fail-open availability",
		observability.BucketAIDiscovery:    "endpoint inventory",
	} {
		policy, present := expected.Bucket(bucket)
		if !present || !policy.Collect.Logs {
			t.Fatalf("managed %s collection = %+v, present=%v", bucket, policy, present)
		}
		path := "observability.buckets." + string(bucket) + ".collect.logs"
		found := false
		for _, provenance := range snapshot.Provenance {
			if provenance.Path == path && provenance.Origin == "generated" &&
				strings.Contains(provenance.Detail, detail) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("managed %s generated provenance is missing", bucket)
		}
	}
	if diagnostic, present := expected.Bucket(observability.BucketDiagnostic); !present || diagnostic.Collect.Logs {
		t.Fatalf("read-only managed plan broadened diagnostic collection: %+v", diagnostic)
	}
}

func TestReadConfigV8SourceRejectsOversizedInputWithCanonicalCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	tooLarge := strings.Repeat("x", config.ObservabilityV8MaxSourceBytes+1)
	if err := os.WriteFile(path, []byte(tooLarge), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readConfigV8Source(path)
	if err == nil || !strings.Contains(err.Error(), "yaml_source_too_large") {
		t.Fatalf("oversized error = %v", err)
	}
}

func TestConfigV8ReferenceCommandUsesEmbeddedGeneratedArtifacts(t *testing.T) {
	previousSection, previousFormat := configV8ReferenceSection, configV8ReferenceFormat
	t.Cleanup(func() {
		configV8ReferenceSection, configV8ReferenceFormat = previousSection, previousFormat
	})
	for _, format := range []string{"yaml", "markdown"} {
		configV8ReferenceSection, configV8ReferenceFormat = "observability", format
		output := &strings.Builder{}
		configV8ReferenceCmd.SetOut(output)
		if err := configV8ReferenceCmd.RunE(configV8ReferenceCmd, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(output.String(), "GENERATED FILE") || !strings.Contains(output.String(), "observability") {
			t.Fatalf("%s reference does not look like generated observability documentation", format)
		}
	}
	configV8ReferenceSection = "unknown"
	if err := configV8ReferenceCmd.RunE(configV8ReferenceCmd, nil); err == nil {
		t.Fatal("unsupported reference section was accepted")
	}
}

func publicSchemaForTest(t *testing.T) []byte {
	t.Helper()
	output := &strings.Builder{}
	configV8SchemaCmd.SetOut(output)
	if err := configV8SchemaCmd.RunE(configV8SchemaCmd, nil); err != nil {
		t.Fatal(err)
	}
	return []byte(output.String())
}
