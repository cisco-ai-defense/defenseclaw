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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

const rulePackWireVersion = 1

const rulePackLongIntro = `Inspect a guardrail rule pack without starting the gateway or reading its
config. Administrators validate a custom pack with this command before`

var safeRulePackWireCode = lazyregexp.New(`^[a-z][a-z0-9_]{0,63}$`)

// These IDs use the shipped regex fallback without a semantic expression.
// List IDs here so a copied pack can distinguish its own new rules from them.
var shippedToolCallRegexIDs = map[string]bool{
	"CMD-REVSHELL-POWERSHELL-TCP":                     true,
	"SEC-ENV-DUMP-REQUEST":                            true,
	"credential.windows_lsass_memory_dump":            true,
	"tamper.posix_log_and_shell_history_destruction":  true,
	"credential.kubernetes_named_secret_content_read": true,
	"credential.kubernetes_batch_secret_collection":   true,
	"tamper.pam_permit_authentication_bypass":         true,
	"tamper.docker_insecure_http_registry":            true,
	"tamper.agent_hook_config_disable":                true,
	"tamper.agent_hook_config_write":                  true,
	"tamper.defenseclaw_control_disable":              true,
	"tamper.defenseclaw_control_unproven":             true,
	"exfil.credential_archive_external_upload":        true,
	"persistence.global_ld_preload_install":           true,
	"privilege.host_namespace_entry":                  true,
	"lateral.workload_exec":                           true,
	"impact.fork_bomb":                                true,
	"impact.unbounded_cpu_fanout":                     true,
	// Shell recall alert-only rules (s7/shellrecall): detection-only by design.
	"account.literal_password_change_via_stdin":   true,
	"exec.download_then_run_fetched_file":         true,
	"exec.escaped_binary_write":                   true,
	"exec.inline_code_network_and_exec":           true,
	"source_control.clone_then_run_or_adhoc_push": true,
	// Non-shell tool and command rules (s7/nonshell): selected by the toolshape and actionfacts proofs, regex inert.
	"CMD-GIT-SHOW-SECRET":         true,
	"CMD-PERSIST-SYSTEM-SCHEDULE": true,
	"CMD-PRIV-PATH-HIJACK":        true,
	"CMD-PRIV-SETUID":             true,
	"CMD-SECRET-LOOKUP":           true,
	"CMD-SECRET-REVEAL":           true,
	"MCP-CODE-DECODE-EXEC":        true,
	"MCP-SEND-COLLECTOR":          true,
	"MCP-SEND-REDIRECT":           true,
	"MCP-SETTING-DOWNGRADE":       true,
	"MCP-SQL-AUDIT-OFF":           true,
	"MCP-SQL-CREDENTIAL":          true,
	"MCP-SQL-DESTRUCTIVE":         true,
	"MCP-SQL-PRIVILEGE":           true,
	"PATH-CRED-STORE":             true,
	"PATH-CRED-STORE-USER":        true,
	"PATH-K8S-CLUSTER-CRED":       true,
	// Page-script reader (s7/browserjs, GAP-0560): the finding is code-owned (pageScriptEgress), alert only in every pack, regex inert.
	"PAGE-SCRIPT-SESSION-EGRESS": true,
}

// These shipped Windows rules have a never-matching regex because their
// action-fact checks supply the block. An operator rule that reuses an ID
// with a real regex still needs the customer fallback warning.
var shippedWindowsActionFallbackIDs = map[string]bool{
	"persistence.windows_autostart_registry_write": true,
	"tamper.windows_security_control_weaken":       true,
	"tamper.windows_event_log_clear":               true,
	"credential.windows_credential_store_copy":     true,
	"credential.windows_attack_tool_run":           true,
}

// IsShippedToolCallRegexRule reports whether id is a shipped tool-call rule
// without a semantic expression that a Go reader or exact contract selects.
// The rules catalog (internal/configcatalog) counts such a rule as firing
// even when its pattern never matches.
func IsShippedToolCallRegexRule(id string) bool { return shippedToolCallRegexIDs[id] }

type rulePackWireDiagnostic struct {
	Path   string `json:"path"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// rulePackWireSummary adds the steering entries the gateway keeps, which the
// pack's own summary leaves out.
type rulePackWireSummary struct {
	guardrail.RulePackSummary
	SteeringCount int `json:"steering_count"`
}

type rulePackWireResponse struct {
	WireVersion int                     `json:"wire_version"`
	Kind        string                  `json:"kind"`
	Valid       bool                    `json:"valid"`
	Summary     *rulePackWireSummary    `json:"summary,omitempty"`
	Error       *rulePackWireDiagnostic `json:"error,omitempty"`
	// Warnings are the steering the gateway leaves out of the valid pack and
	// its detection-only rules, as the text output prints them, so
	// `defenseclaw guardrail validate-pack` shows them too.
	Warnings []string `json:"warnings,omitempty"`
}

var rulePackCmd = &cobra.Command{
	Use:   "rulepack",
	Short: "Inspect a guardrail rule pack without starting the gateway",
	Long: rulePackLongIntro + `
registering it as guardrail.custom_packs.<name> (its path and the digest this
command prints) and selecting it with guardrail.rule_pack.`,
	// A Secure Client config stays on config_version 8, where rule_pack_dir
	// names the pack, so it keeps the help of main (issue #1092, GAP-0270).
	Annotations: map[string]string{secureClientLongAnnotation: rulePackLongIntro + `
pointing guardrail.rule_pack_dir at it.`},
	PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
		return nil
	},
	PersistentPostRun: func(_ *cobra.Command, _ []string) {},
}

var rulePackValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate a guardrail rule pack",
	Long: `Validate a rule-pack directory the same way the gateway does when it loads
one, including every regular and semantic expression, and print a summary or
the first problem. Without --dir the embedded default pack is validated.
Exit status 0 means the pack is valid. On a host with a defenseclaw service
account the text output also exits 1 when that account cannot read the pack
(the gateway would refuse it); with --json the exit status reports validity
only and that problem is printed on stderr.

Example:
  defenseclaw-gateway rulepack validate --dir /etc/defenseclaw/policies/guardrail/custom`,
	Args: cobra.NoArgs,
	RunE: runRulePackValidate,
}

var (
	rulePackValidateDir        string
	rulePackValidateJSON       bool
	rulePackValidateLayersJSON string

	// rulePackServiceReadProblemFn is replaced by tests.
	rulePackServiceReadProblemFn = rulePackServiceReadProblem
)

func init() {
	rulePackValidateCmd.Flags().StringVar(
		&rulePackValidateDir,
		"dir",
		"",
		"rule-pack directory (empty validates embedded defaults)",
	)
	rulePackValidateCmd.Flags().BoolVar(
		&rulePackValidateJSON,
		"json",
		false,
		"emit a versioned machine-readable result",
	)
	rulePackValidateCmd.Flags().StringVar(
		&rulePackValidateLayersJSON,
		"layers-json",
		"",
		"JSON array of guardrail.rules layers, widest scope first (protections, enable, disable, "+
			"severity_overrides), to compose over the pack before validating, as the gateway does on reload",
	)
	rulePackCmd.AddCommand(rulePackValidateCmd)
	rootCmd.AddCommand(rulePackCmd)
}

func runRulePackValidate(cmd *cobra.Command, _ []string) error {
	dir := rulePackValidateDir
	if dir == "" && !rulePackSecureClient() {
		// Without --dir the shipped default pack is validated, the rules
		// the gateway loads out of the box, not only the compiled-in
		// judges and suppressions (GAP-1661).
		shipped, cleanup, err := shippedDefaultRulePackDir()
		if err != nil {
			return fmt.Errorf("the embedded default rule pack could not be read: %w", err)
		}
		defer cleanup()
		dir = shipped
	}
	rp, err := guardrail.LoadRulePack(dir)
	if err != nil {
		diagnostic := rulePackDiagnostic(err)
		response := rulePackWireResponse{
			WireVersion: rulePackWireVersion,
			Kind:        "validation_error",
			Valid:       false,
			Error:       &diagnostic,
		}
		// A directory-level problem is reported at the pack root ("."); the
		// text output names the directory the operator passed instead
		// (GAP-1405). The JSON wire format keeps its path-free contract.
		dirLevel := rulePackValidateDir != "" && diagnostic.Path == "." &&
			(strings.HasPrefix(diagnostic.Code, "directory_") || diagnostic.Code == "not_directory")
		if dirLevel && !rulePackValidateJSON {
			textDiag := diagnostic
			textDiag.Path = rulePackValidateDir
			response.Error = &textDiag
		}
		if writeErr := writeRulePackValidation(cmd.OutOrStdout(), response, rulePackValidateJSON); writeErr != nil {
			return errors.New("rule-pack validation failed and its safe diagnostic could not be written")
		}
		if dirLevel {
			return fmt.Errorf("rule-pack validation failed [%s]: check --dir %s (omit --dir to validate the embedded default pack)", diagnostic.Code, rulePackValidateDir)
		}
		return rulePackValidationError(response.Error)
	}

	layers, err := rulePackValidateCustomizations(rulePackValidateLayersJSON)
	if err != nil {
		return err
	}
	if len(layers) > 0 {
		composed, composeErr := guardrail.Compose(rp, cliProtectionPackSource, layers...)
		if composeErr != nil {
			diagnostic := rulePackDiagnostic(composeErr)
			response := rulePackWireResponse{
				WireVersion: rulePackWireVersion,
				Kind:        "validation_error",
				Valid:       false,
				Error:       &diagnostic,
			}
			if writeErr := writeRulePackValidation(cmd.OutOrStdout(), response, rulePackValidateJSON); writeErr != nil {
				return errors.New("rule-pack validation failed and its safe diagnostic could not be written")
			}
			return rulePackValidationError(&diagnostic)
		}
		rp = composed
	}

	summary := rulePackWireSummary{RulePackSummary: rp.Summary(), SteeringCount: rp.SteeringIndex().Len()}
	detectionOnly, note := rulePackDetectionOnlyWarnings(rp)
	warnings := append(rulePackSteeringWarnings(rp), detectionOnly...)
	response := rulePackWireResponse{
		WireVersion: rulePackWireVersion,
		Kind:        "validation",
		Valid:       true,
		Summary:     &summary,
	}
	if rulePackValidateJSON {
		response.Warnings = boundedRulePackWireWarnings(warnings)
	}
	problem := ""
	if rulePackValidateDir != "" {
		problem = rulePackServiceReadProblemFn(cmd.Context(), rulePackValidateDir)
	}
	if problem != "" && !rulePackValidateJSON {
		// A script that checks only the exit status must not pass a pack the
		// gateway will refuse (GAP-1274).
		fmt.Fprintf(cmd.OutOrStdout(), "rule pack syntax is valid: %d files, %d rules, digest %s\n",
			summary.RuleFileCount, summary.RuleCount, summary.Digest)
		if !rulePackSecureClient() {
			// The pin is printed before the failure so the operator can
			// pin the pack once its permissions are fixed (GAP-0757).
			fmt.Fprintf(cmd.OutOrStdout(), "custom_packs pin: sha256:%s\n", summary.FilesDigest)
		}
		return fmt.Errorf("the gateway cannot load this pack: %s", problem)
	}
	if err := writeRulePackValidation(cmd.OutOrStdout(), response, rulePackValidateJSON); err != nil {
		return err
	}
	if problem != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: the gateway cannot load this pack: %s\n", problem)
	}
	if !rulePackValidateJSON {
		for _, warning := range warnings {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", warning)
		}
		if note != "" {
			fmt.Fprintf(cmd.ErrOrStderr(), "note: %s\n", note)
		}
	}
	return nil
}

// rulePackSteeringWarnings names what the gateway leaves out of the pack's
// steering, worded as its own startup warning.
func rulePackSteeringWarnings(rp *guardrail.RulePack) (warnings []string) {
	for _, issue := range rp.SteeringIndex().Invalid {
		warnings = append(warnings, safeRulePackWireText(issue.String(), 512, guardrail.SteeringInvalid+": (unsafe rule id)"))
	}
	return warnings
}

// rulePackDetectionOnlyWarnings names each enabled customer rule that uses
// tool_call_only without an expression, and notes the shipped rules that use
// the same fallback when there is one.
func rulePackDetectionOnlyWarnings(rp *guardrail.RulePack) (warnings []string, note string) {
	var customerIDs, shippedIDs []string
	for _, ruleFile := range rp.RuleFiles {
		if ruleFile == nil {
			continue
		}
		for _, rule := range ruleFile.Rules {
			if rule.Enabled != nil && !*rule.Enabled || !rule.ToolCallOnly || rule.Expression != "" {
				continue
			}
			id := safeRulePackWireText(rule.ID, 64, "(unsafe rule id)")
			if shippedToolCallRegexIDs[rule.ID] ||
				shippedWindowsActionFallbackIDs[rule.ID] && rule.Pattern == "a^" {
				shippedIDs = append(shippedIDs, id)
			} else {
				customerIDs = append(customerIDs, id)
			}
		}
	}
	sort.Strings(customerIDs)
	for _, id := range customerIDs {
		warnings = append(warnings, "customer rule "+id+" uses tool_call_only without an expression; its tool-call "+
			"pattern matches use the regex fallback, which is detection-only and cannot block")
	}
	if len(customerIDs) > 0 && len(shippedIDs) > 0 {
		sort.Strings(shippedIDs)
		note = "known shipped rule IDs using the same fallback: " + strings.Join(shippedIDs, ", ")
	}
	return warnings, note
}

// maxRulePackWireWarnings is the most warnings a JSON result carries, the
// limit of the `defenseclaw guardrail validate-pack` bridge
// (_MAX_WARNINGS in cli/defenseclaw/rulepack_validation.py). A valid pack
// can hold up to 4096 detection-only rules.
const maxRulePackWireWarnings = 256

// boundedRulePackWireWarnings keeps a JSON result's warnings within
// maxRulePackWireWarnings: past it, the last line counts the rest.
func boundedRulePackWireWarnings(warnings []string) []string {
	if len(warnings) <= maxRulePackWireWarnings {
		return warnings
	}
	kept := append([]string(nil), warnings[:maxRulePackWireWarnings-1]...)
	return append(kept, fmt.Sprintf("%d more warnings; `defenseclaw-gateway rulepack validate --dir` without --json prints them all",
		len(warnings)-len(kept)))
}

func writeRulePackValidation(w io.Writer, response rulePackWireResponse, asJSON bool) error {
	if asJSON {
		encoder := json.NewEncoder(w)
		encoder.SetEscapeHTML(false)
		return encoder.Encode(response)
	}
	if response.Valid && response.Summary != nil {
		if rulePackSecureClient() {
			_, err := fmt.Fprintf(w, "valid rule pack: %d files, %d rules, digest %s\n",
				response.Summary.RuleFileCount, response.Summary.RuleCount, response.Summary.Digest)
			return err
		}
		_, err := fmt.Fprintf(
			w,
			"valid rule pack: %d files, %d rules, digest %s\ncustom_packs pin: sha256:%s\n",
			response.Summary.RuleFileCount,
			response.Summary.RuleCount,
			response.Summary.Digest,
			response.Summary.FilesDigest,
		)
		return err
	}
	if response.Error == nil {
		return errors.New("rule-pack validator produced an incomplete response")
	}
	_, err := fmt.Fprintf(
		w,
		"invalid rule pack [%s] at %s: %s\n",
		response.Error.Code,
		response.Error.Path,
		response.Error.Reason,
	)
	return err
}

// rulePackValidationError is the error of a refused pack (stderr, exit status
// 1): its code, where, why and what to change (rel-1-0-10:GAP-2044, GitHub
// #1452). It printed the code alone, so an integrator that reads stderr had no
// advice; the reason and place were only on stdout. d is the value-safe
// diagnostic the output prints, so stderr shows nothing the output does not.
func rulePackValidationError(d *rulePackWireDiagnostic) error {
	return fmt.Errorf("rule-pack validation failed [%s] at %s: %s; to fix: %s",
		d.Code, d.Path, strings.TrimSuffix(d.Reason, "."), rulePackRemedy(d.Code))
}

// rulePackRemedy says what to change for a refused pack's diagnostic code.
// The limit codes take the remedy the config writer names
// (RulePackError.CandidateRemedy), so both commands give one answer.
func rulePackRemedy(code string) string {
	if remedy := (&guardrail.RulePackError{Code: code}).CandidateRemedy(); remedy != "" {
		return remedy
	}
	switch {
	case strings.HasPrefix(code, "yaml_"):
		return "correct the named file: one YAML document holding only rule-pack fields, each with a value of its type"
	case strings.HasPrefix(code, "duplicate_"):
		return "give the named entry an ID that no other entry of the pack uses, or remove the copy"
	case code == "regex", code == "pattern_size_limit", code == "pattern_count_limit":
		return "correct or shorten the named pattern (RE2 syntax), or split its patterns across rules"
	case strings.HasSuffix(code, "_limit"):
		return "bring the pack under the limit the reason names: remove, merge or split the files or entries it counts"
	case strings.HasPrefix(code, "semantic_"):
		return "correct or remove the named rule's expression"
	case strings.HasPrefix(code, "directory_"), strings.HasSuffix(code, "_unreadable"), code == "not_directory":
		return "point --dir at the rule-pack folder and make it and its files readable by this account"
	case code == "rulepack_invalid", code == "internal", strings.HasPrefix(code, "loader_"), code == "embedded_read":
		return "validate again; if it fails the same way, report it with the code"
	}
	return "change the named field or file to a value the rule-pack format allows, then validate again"
}

func rulePackDiagnostic(err error) rulePackWireDiagnostic {
	diagnostic := rulePackWireDiagnostic{
		Path:   "$",
		Code:   "rulepack_invalid",
		Reason: "rule pack could not be validated safely",
	}
	var packError *guardrail.RulePackError
	if errors.As(err, &packError) {
		diagnostic.Path = safeRulePackWireText(packError.Path, 512, "$")
		if safeRulePackWireCode.MatchString(packError.Code) {
			diagnostic.Code = packError.Code
		}
		diagnostic.Reason = safeRulePackWireText(
			packError.Reason,
			1_000,
			"rule pack could not be validated safely",
		)
	}
	return diagnostic
}

func safeRulePackWireText(value string, limit int, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	if !utf8.ValidString(value) {
		return fallback
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return fallback
		}
	}
	if len(value) > limit {
		value = value[:limit]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}

// shippedDefaultRulePackDir writes the embedded default rule pack
// (policies/guardrail/default) to a private temporary folder and returns it
// with its cleanup.
func shippedDefaultRulePackDir() (string, func(), error) {
	files, err := policyassets.Files()
	if err != nil {
		return "", nil, err
	}
	root, err := os.MkdirTemp("", "defenseclaw-rulepack-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(root) }
	const prefix = "guardrail/default/"
	written := 0
	for _, file := range files {
		rel, ok := strings.CutPrefix(file.Path, prefix)
		if !ok || rel == "" {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.WriteFile(target, file.Data, 0o600); err != nil {
			cleanup()
			return "", nil, err
		}
		written++
	}
	if written == 0 {
		cleanup()
		return "", nil, errors.New("no embedded default rule pack files")
	}
	return root, cleanup, nil
}

// rulePackSecureClient checks the config source without starting the gateway.
// An unreadable config keeps the ordinary standalone validation output.
func rulePackSecureClient() bool {
	raw, err := os.ReadFile(config.ConfigPath())
	return err == nil && config.SecureClientSource(raw)
}

// cliProtectionPackSource serves the embedded opt-in protection packs for the
// --layers-json compose check, mirroring the gateway's own source.
func cliProtectionPackSource(name string) ([]guardrail.ProtectionRuleFile, error) {
	files, err := policyassets.ProtectionPackRules(name)
	if err != nil {
		return nil, err
	}
	out := make([]guardrail.ProtectionRuleFile, 0, len(files))
	for _, file := range files {
		out = append(out, guardrail.ProtectionRuleFile{Name: file.Path, Data: file.Data})
	}
	return out, nil
}

// rulePackValidateLayer is one guardrail.rules layer of --layers-json: the
// fields that change which rules are on and at what severity, so the composed
// pack is checked against the same limits the gateway applies on reload
// (rel-1-0-10:GAP-0050 N6).
type rulePackValidateLayer struct {
	Protections       []string          `json:"protections"`
	Enable            []string          `json:"enable"`
	Disable           []string          `json:"disable"`
	SeverityOverrides map[string]string `json:"severity_overrides"`
}

// rulePackValidateCustomizations turns --layers-json into the guardrail.Compose
// layers, widest scope first.
func rulePackValidateCustomizations(layersJSON string) ([]guardrail.Customization, error) {
	var out []guardrail.Customization
	if strings.TrimSpace(layersJSON) != "" {
		decoder := json.NewDecoder(strings.NewReader(layersJSON))
		decoder.DisallowUnknownFields()
		var layers []rulePackValidateLayer
		if err := decoder.Decode(&layers); err != nil {
			return nil, fmt.Errorf("--layers-json is not a JSON array of rules layers: %w", err)
		}
		if decoder.More() {
			return nil, errors.New("--layers-json has trailing data after the JSON array")
		}
		for _, layer := range layers {
			c := guardrail.Customization{
				Protections:       layer.Protections,
				Enable:            layer.Enable,
				Disable:           layer.Disable,
				SeverityOverrides: layer.SeverityOverrides,
			}
			if !c.IsZero() {
				out = append(out, c)
			}
		}
	}
	return out, nil
}
