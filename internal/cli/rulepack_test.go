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
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

func TestRulePackValidateWireProtocol(t *testing.T) {
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput := rulePackValidateCmd.OutOrStdout()
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
	})

	rulePackValidateDir = shippedRulePackForCLITest(t, "default")
	rulePackValidateJSON = true
	output := &strings.Builder{}
	rulePackValidateCmd.SetOut(output)
	if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
		t.Fatal(err)
	}

	var response rulePackWireResponse
	if err := json.Unmarshal([]byte(output.String()), &response); err != nil {
		t.Fatal(err)
	}
	if response.WireVersion != rulePackWireVersion ||
		response.Kind != "validation" ||
		!response.Valid ||
		response.Summary == nil ||
		response.Summary.RuleFileCount == 0 ||
		response.Summary.RuleCount == 0 ||
		len(response.Summary.Digest) != 64 ||
		response.Error != nil {
		t.Fatalf("unexpected validation response: %+v", response)
	}
}

func TestRulePackValidateNamesCustomerToolCallRegexRule(t *testing.T) {
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput, previousErr := rulePackValidateCmd.OutOrStdout(), rulePackValidateCmd.ErrOrStderr()
	previousProblem := rulePackServiceReadProblemFn
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
		rulePackValidateCmd.SetErr(previousErr)
		rulePackServiceReadProblemFn = previousProblem
	})
	rulePackServiceReadProblemFn = func(context.Context, string) string { return "" }
	rulePackValidateJSON = false
	output, warnings := &strings.Builder{}, &strings.Builder{}
	rulePackValidateCmd.SetOut(output)
	rulePackValidateCmd.SetErr(warnings)
	for _, tier := range []string{"default", "permissive", "strict"} {
		rulePackValidateDir = shippedRulePackForCLITest(t, tier)
		output.Reset()
		warnings.Reset()
		if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
			t.Fatal(err)
		}
		if warnings.Len() != 0 || strings.Contains(output.String(), "tool_call_only") {
			t.Fatalf("shipped %s pack warned: %s%s", tier, output.String(), warnings.String())
		}
	}

	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	rules := "version: 1\ncategory: command\nrules:\n  - id: CUSTOMER-MARKER\n    tool_call_only: true\n    pattern: marker\n    title: Marker\n    severity: HIGH\n    confidence: 0.9\n    tags: [test]\n"
	if err := os.WriteFile(filepath.Join(directory, "rules", "customer.yaml"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	rulePackValidateDir = directory
	warnings.Reset()
	if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warnings.String(), "CUSTOMER-MARKER") || !strings.Contains(warnings.String(), "detection-only and cannot block") ||
		strings.Contains(warnings.String(), "12 enabled") {
		t.Fatalf("customer rule warning = %q", warnings.String())
	}

	// GAP-0942: the JSON result carries the same warning, so the
	// defenseclaw guardrail validate-pack wrapper prints it too.
	rulePackValidateJSON = true
	output.Reset()
	if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
		t.Fatal(err)
	}
	var response rulePackWireResponse
	if err := json.Unmarshal([]byte(output.String()), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Warnings) != 1 || !strings.Contains(response.Warnings[0], "CUSTOMER-MARKER") ||
		!strings.Contains(response.Warnings[0], "detection-only and cannot block") {
		t.Fatalf("JSON warnings = %q", response.Warnings)
	}

	// An operator's regex must keep its warning even when it reuses the ID
	// of a shipped Windows rule whose inert regex has an action-fact block.
	rulePackValidateJSON = false
	for id := range shippedWindowsActionFallbackIDs {
		if err := os.WriteFile(filepath.Join(directory, "rules", "customer.yaml"),
			[]byte(strings.ReplaceAll(rules, "CUSTOMER-MARKER", id)), 0o600); err != nil {
			t.Fatal(err)
		}
		output.Reset()
		warnings.Reset()
		if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(warnings.String(), "customer rule "+id) ||
			!strings.Contains(warnings.String(), "detection-only and cannot block") {
			t.Errorf("customer rule %s warning = %q", id, warnings.String())
		}
	}
}

func TestRulePackValidateFailureIsStructuredAndValueSafe(t *testing.T) {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	const secretLikeSeverity = "private-secret-like-severity"
	raw := `version: 1
category: command
rules:
  - id: TEST-COMMAND
    pattern: '\btrue\b'
    title: Test command
    severity: ` + secretLikeSeverity + `
    confidence: 0.9
    tags: [test]
`
	if err := os.WriteFile(filepath.Join(directory, "rules", "commands.yaml"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput := rulePackValidateCmd.OutOrStdout()
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
	})

	rulePackValidateDir = directory
	rulePackValidateJSON = true
	output := &strings.Builder{}
	rulePackValidateCmd.SetOut(output)
	err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil)
	if err == nil {
		t.Fatal("rulepack validate accepted an invalid severity")
	}
	if strings.Contains(err.Error(), secretLikeSeverity) || strings.Contains(output.String(), secretLikeSeverity) {
		t.Fatalf("validation diagnostic leaked rejected value: err=%v output=%s", err, output)
	}

	var response rulePackWireResponse
	if decodeErr := json.Unmarshal([]byte(output.String()), &response); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if response.WireVersion != rulePackWireVersion ||
		response.Kind != "validation_error" ||
		response.Valid ||
		response.Error == nil ||
		response.Error.Code == "" ||
		response.Error.Path == "" ||
		response.Error.Reason == "" ||
		response.Summary != nil {
		t.Fatalf("unexpected validation failure: %+v", response)
	}
}

func TestRulePackMachineCommandBypassesRuntimeInitialization(t *testing.T) {
	previousConfig, previousStore, previousLog := cfg, auditStore, auditLog
	cfg, auditStore, auditLog = nil, nil, nil
	t.Cleanup(func() {
		cfg, auditStore, auditLog = previousConfig, previousStore, previousLog
	})
	if rulePackCmd.PersistentPreRunE == nil || rulePackCmd.PersistentPostRun == nil {
		t.Fatal("rulepack helper must override root runtime hooks")
	}
	if err := rulePackCmd.PersistentPreRunE(rulePackCmd, nil); err != nil {
		t.Fatal(err)
	}
	if cfg != nil || auditStore != nil || auditLog != nil {
		t.Fatal("offline rulepack helper initialized runtime state")
	}
}

func TestRulePackDiagnosticRejectsUnsafeExportedErrorFields(t *testing.T) {
	diagnostic := rulePackDiagnostic(errors.New("unstructured secret-like failure"))
	if diagnostic.Path != "$" ||
		diagnostic.Code != "rulepack_invalid" ||
		diagnostic.Reason != "rule pack could not be validated safely" {
		t.Fatalf("unexpected fallback diagnostic: %+v", diagnostic)
	}

	diagnostic = rulePackDiagnostic(&guardrail.RulePackError{
		Path:   "rules/\nsecret.yaml",
		Code:   "Not-Safe",
		Reason: "unsafe\rreason",
	})
	if diagnostic.Path != "$" ||
		diagnostic.Code != "rulepack_invalid" ||
		diagnostic.Reason != "rule pack could not be validated safely" {
		t.Fatalf("unsafe diagnostic fields were not rejected: %+v", diagnostic)
	}
}

func shippedRulePackForCLITest(t *testing.T, profile string) string {
	t.Helper()
	return filepath.Join(cliTestRepoRoot(t), "policies", "guardrail", profile)
}

// The validator is the rule-pack check enterprise hosts have (they ship no
// defenseclaw CLI), so it is listed in help.
func TestRulePackValidateIsAVisibleCommand(t *testing.T) {
	command, _, err := rootCmd.Find([]string{"rulepack", "validate"})
	if err != nil || command != rulePackValidateCmd {
		t.Fatalf("rulepack validate is not registered: %v", err)
	}
	for current := command; current != nil && current != rootCmd; current = current.Parent() {
		if current.Hidden {
			t.Fatalf("%q is hidden from help", current.CommandPath())
		}
	}
	if rulePackValidateCmd.Flags().Lookup("dir") == nil || rulePackValidateCmd.Flags().Lookup("json") == nil {
		t.Fatal("rulepack validate lost its --dir or --json flag")
	}
}

// GAP-1274: a pack the service account cannot read is not "valid" with exit 0
// in text mode; --json keeps its validity-only contract.
func TestRulePackValidateFailsWhenTheGatewayCannotLoadThePack(t *testing.T) {
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput, previousProblem := rulePackValidateCmd.OutOrStdout(), rulePackServiceReadProblemFn
	previousErr := rulePackValidateCmd.ErrOrStderr()
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
		rulePackValidateCmd.SetErr(previousErr)
		rulePackServiceReadProblemFn = previousProblem
	})
	rulePackServiceReadProblemFn = func(context.Context, string) string { return "the folder is 0700" }
	rulePackValidateDir = shippedRulePackForCLITest(t, "default")

	rulePackValidateJSON = false
	output := &strings.Builder{}
	rulePackValidateCmd.SetOut(output)
	rulePackValidateCmd.SetErr(&strings.Builder{})
	err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "the gateway cannot load this pack: the folder is 0700") {
		t.Fatalf("text mode err = %v", err)
	}
	if strings.Contains(output.String(), "valid rule pack:") || !strings.Contains(output.String(), "syntax is valid") {
		t.Fatalf("text mode output = %q", output.String())
	}
	// GAP-0757: the pin is printed even though the check fails.
	if !strings.Contains(output.String(), "custom_packs pin: sha256:") {
		t.Fatalf("text mode output has no custom_packs pin: %q", output.String())
	}

	rulePackValidateJSON = true
	output.Reset()
	if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
		t.Fatalf("json mode err = %v", err)
	}
}

// GAP-1405: a missing --dir is named in the text output and the error, not
// reported "at .".
func TestRulePackValidateMissingDirNamesTheDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent-rs3")
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput := rulePackValidateCmd.OutOrStdout()
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
	})
	rulePackValidateDir = missing
	rulePackValidateJSON = false
	output := &strings.Builder{}
	rulePackValidateCmd.SetOut(output)
	err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil)
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("error = %v, want it to name %s", err, missing)
	}
	if !strings.Contains(output.String(), "at "+missing+":") {
		t.Fatalf("text output does not name the directory:\n%s", output)
	}
}

func TestRulePackValidateSecureClientTextMatchesMain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("config_version: 8\ndeployment_mode: managed_enterprise\nenterprise:\n  profile: secure_client\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_CONFIG", path)
	summary := guardrail.RulePackSummary{RuleFileCount: 2, RuleCount: 3, Digest: strings.Repeat("a", 64)}
	output := &strings.Builder{}
	if err := writeRulePackValidation(output, rulePackWireResponse{Valid: true, Summary: &rulePackWireSummary{RulePackSummary: summary}}, false); err != nil {
		t.Fatal(err)
	}
	want := "valid rule pack: 2 files, 3 rules, digest " + strings.Repeat("a", 64) + "\n"
	if output.String() != want {
		t.Fatalf("Secure Client validation = %q, want %q", output.String(), want)
	}
}

// A valid pack with more detection-only rules than the validate-pack bridge
// accepts warnings for keeps its JSON result within that limit: the last
// warning counts the rest.
func TestRulePackValidateJSONBoundsItsWarnings(t *testing.T) {
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput, previousErr := rulePackValidateCmd.OutOrStdout(), rulePackValidateCmd.ErrOrStderr()
	previousProblem := rulePackServiceReadProblemFn
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
		rulePackValidateCmd.SetErr(previousErr)
		rulePackServiceReadProblemFn = previousProblem
	})
	rulePackServiceReadProblemFn = func(context.Context, string) string { return "" }
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	const count = maxRulePackWireWarnings + 44
	var rules strings.Builder
	rules.WriteString("version: 1\ncategory: command\nrules:\n")
	for i := range count {
		rules.WriteString("  - id: CUSTOMER-MARKER-" + strconv.Itoa(1000+i) + "\n    tool_call_only: true\n    pattern: marker" +
			strconv.Itoa(i) + "\n    title: Marker\n    severity: HIGH\n    confidence: 0.9\n    tags: [test]\n")
	}
	if err := os.WriteFile(filepath.Join(directory, "rules", "customer.yaml"), []byte(rules.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	rulePackValidateDir, rulePackValidateJSON = directory, true
	output := &strings.Builder{}
	rulePackValidateCmd.SetOut(output)
	rulePackValidateCmd.SetErr(&strings.Builder{})
	if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
		t.Fatal(err)
	}
	var response rulePackWireResponse
	if err := json.Unmarshal([]byte(output.String()), &response); err != nil {
		t.Fatal(err)
	}
	if !response.Valid || len(response.Warnings) != maxRulePackWireWarnings {
		t.Fatalf("valid %t with %d warnings, want valid with %d", response.Valid, len(response.Warnings), maxRulePackWireWarnings)
	}
	// The count covers every kind of warning, so it names none.
	if last := response.Warnings[len(response.Warnings)-1]; !strings.HasPrefix(last, "45 more warnings") {
		t.Fatalf("last warning = %q, want the count of the warnings left out", last)
	}
}

// A pack whose steering the gateway would leave out is valid, and both
// outputs name each part left out as the gateway does.
func TestRulePackValidateWarnsAboutSteeringTheGatewayLeavesOut(t *testing.T) {
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousOutput, previousErr := rulePackValidateCmd.OutOrStdout(), rulePackValidateCmd.ErrOrStderr()
	previousProblem := rulePackServiceReadProblemFn
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateCmd.SetOut(previousOutput)
		rulePackValidateCmd.SetErr(previousErr)
		rulePackServiceReadProblemFn = previousProblem
	})
	rulePackServiceReadProblemFn = func(context.Context, string) string { return "" }
	const good = "  - id: OPS-GOOD\n    finding_pattern: CMD-SUDO\n    instead: Ask the user to run the privileged step.\n"
	for _, tc := range []struct {
		name, steering string
		want           []string
	}{
		{"valid", "version: 1\nsteering:\n" + good, nil},
		{"bad entries", "version: 1\nsteering:\n" + good +
			"  - id: OPS-BAD\n    finding_pattern: 'CMD-('\n    instead: Ask the user which files to delete first.\n" +
			"  - id: OPS-SHORT\n    finding_pattern: CMD-RM-RF\n    instead: Ask.\n", []string{
			"steering_invalid OPS-BAD: finding_pattern is not a valid Go regular expression",
			"steering_invalid OPS-SHORT: instead is shorter than 16 bytes, too short to strip from scanned text",
		}},
		{"unusable file", "version: 2\n", []string{"steering_invalid steering: the pack's steering.yaml must declare version: 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rulePackValidateDir = t.TempDir()
			if err := os.WriteFile(filepath.Join(rulePackValidateDir, "steering.yaml"), []byte(tc.steering), 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(asJSON bool) (stdout, stderr string) {
				t.Helper()
				rulePackValidateJSON = asJSON
				var out, errOut strings.Builder
				rulePackValidateCmd.SetOut(&out)
				rulePackValidateCmd.SetErr(&errOut)
				if err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil); err != nil {
					t.Fatalf("the pack is not valid: %v", err)
				}
				return out.String(), errOut.String()
			}
			wire, _ := run(true)
			var response rulePackWireResponse
			if err := json.Unmarshal([]byte(wire), &response); err != nil {
				t.Fatal(err)
			}
			if !response.Valid || !slices.Equal(response.Warnings, tc.want) {
				t.Errorf("JSON: valid %t with warnings %q, want valid with %q", response.Valid, response.Warnings, tc.want)
			}
			var lines string
			for _, warning := range tc.want {
				lines += "warning: " + warning + "\n"
			}
			if stdout, stderr := run(false); !strings.HasPrefix(stdout, "valid rule pack") || stderr != lines {
				t.Errorf("text: %q with warnings %q, want a valid pack with %q", stdout, stderr, lines)
			}
		})
	}
}

// TestRulePackValidateComposesLayersJSON checks --layers-json, the check
// `guardrail protection enable` runs: every scope's guardrail.rules layer is
// composed over the pack as the gateway does on reload, so packs enabled at
// different scopes add up and a bad override fails (rel-1-0-10:GAP-0050).
func TestRulePackValidateComposesLayersJSON(t *testing.T) {
	previousDir, previousJSON := rulePackValidateDir, rulePackValidateJSON
	previousLayers := rulePackValidateLayersJSON
	previousOutput := rulePackValidateCmd.OutOrStdout()
	t.Cleanup(func() {
		rulePackValidateDir, rulePackValidateJSON = previousDir, previousJSON
		rulePackValidateLayersJSON = previousLayers
		rulePackValidateCmd.SetOut(previousOutput)
	})
	rulePackValidateDir = shippedRulePackForCLITest(t, "strict")
	rulePackValidateJSON = true
	run := func(layers string) (rulePackWireResponse, error) {
		t.Helper()
		rulePackValidateLayersJSON = layers
		output := &strings.Builder{}
		rulePackValidateCmd.SetOut(output)
		err := rulePackValidateCmd.RunE(rulePackValidateCmd, nil)
		var response rulePackWireResponse
		if output.Len() > 0 {
			if jsonErr := json.Unmarshal([]byte(output.String()), &response); jsonErr != nil {
				t.Fatalf("output is not JSON: %v", jsonErr)
			}
		}
		return response, err
	}

	base, err := run("")
	if err != nil || !base.Valid || base.Summary == nil {
		t.Fatalf("base: err=%v response=%+v", err, base)
	}
	layered, err := run(`[{"protections":["active-directory-protection"]},` +
		`{"protections":["infrastructure-destruction-protection"],"severity_overrides":{"impact.iac_full_destroy":"HIGH"}}]`)
	if err != nil || !layered.Valid || layered.Summary == nil || layered.Summary.RuleCount <= base.Summary.RuleCount {
		t.Fatalf("layered: err=%v response=%+v base rules=%d", err, layered, base.Summary.RuleCount)
	}
	bad, err := run(`[{"severity_overrides":{"no.such_rule":"HIGH"}}]`)
	if err == nil || bad.Valid || bad.Error == nil {
		t.Fatalf("an override of an unknown rule composed: err=%v response=%+v", err, bad)
	}
	if _, err := run(`{"protections":[]}`); err == nil || !strings.Contains(err.Error(), "--layers-json") {
		t.Fatalf("malformed --layers-json err = %v", err)
	}
}
