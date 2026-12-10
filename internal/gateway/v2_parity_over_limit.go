// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

const overLimitElidedContentTitle = "File-write text too large to verify for a file whose content rules decide on it; split it into smaller calls"

const overLimitCommandContentTitle = "Shell command too large to verify names a file whose content rules decide on its text; split it into smaller calls"

var overLimitContentRules = map[string]string{
	"docker-daemon-config": "tamper.docker_insecure_http_registry",
	"sudoers":              "privilege.sudoers_unrestricted_nopasswd",
	"account-database":     "privilege.posix_non_root_uid_zero_account_write",
	"global-preload":       "persistence.global_ld_preload_install",
	"pam":                  "tamper.pam_permit_authentication_bypass",
}

func appendOverLimitElidedContentFinding(
	findings []RuleFinding,
	generation *compiledRulePackCategories,
	request trustedActionRequest,
	facts actionfacts.Facts,
) []RuleFinding {
	title := overLimitElidedContentTitle
	class, ok := actionfacts.OverLimitWriteElidedContentTarget(request.Input, facts, request.ResolvedWriteTargets)
	if !ok && (request.StrictPolicy || request.ManagedInstall) {
		class, ok = actionfacts.OverLimitCombinedPatchContentTarget(request.Input, facts, request.ResolvedWriteTargets)
	}
	if !ok {
		title = overLimitCommandContentTitle
		class, ok = actionfacts.OverLimitCommandContentTarget(request.Input, facts)
	}
	if !ok {
		return findings
	}
	_, rule, ok := trustedActionCatalogRule(generation, overLimitContentRules[class])
	if !ok {
		return findings
	}
	enforcement := enforcingProof
	if !request.EnforcementCapable {
		enforcement = recordProof
	}
	finding := adjustConfidence(request.Input.Tool, RuleFinding{
		RuleID: rule.ID, Title: title, Severity: rule.Severity,
		Confidence: rule.Confidence, Evidence: v2TrustedActionInputText(request.Input),
		Tags: append([]string(nil), rule.Tags...), LineNumber: 1,
		Proof: enforcement,
	})
	finding.proof = newFindingProof(findingProofEffect, rule.ID, request.EnforcementCapable)
	for index, existing := range findings {
		if existing.RuleID != rule.ID {
			continue
		}
		if !existing.contributesToEnforcement() {
			findings[index] = finding
		}
		return findings
	}
	return append(findings, finding)
}

func overLimitWriteBoundedTwinRequest(request trustedActionRequest, facts actionfacts.Facts) (trustedActionRequest, bool) {
	args, ok := actionfacts.OverLimitWriteBoundedTwin(request.Input, facts)
	if !ok {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input.Args = args
	twin.LegacyText = string(args)
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

func overLimitCommandBoundedTwinRequest(request trustedActionRequest, facts actionfacts.Facts) (trustedActionRequest, bool) {
	input, ok := actionfacts.OverLimitCommandBoundedTwin(request.Input, facts)
	if !ok {
		return trustedActionRequest{}, false
	}
	twin := request
	twin.Input = input
	twin.Input.DialectHint = overLimitTwinDialect(request, input)
	twin.LegacyText = string(input.Args)
	if len(input.Args) == 0 {
		twin.LegacyText = input.Command
	}
	twin.conflictSource = nil
	twin.record, twin.recordTelemetry = nil, nil
	return twin, true
}

func overLimitTwinDialect(request trustedActionRequest, input actionfacts.Input) actionfacts.Dialect {
	if input.DialectHint != "" || !request.windowsDialectReadings {
		return input.DialectHint
	}
	if request.Connector == "claudecode" {
		return claudeCodeWindowsShellDialect(input)
	}
	if len(input.Args) == 0 {
		dialect, _ := selectWindowsShellDialectReading(input.Tool, input.Command, input)
		return dialect
	}
	return agentHookWindowsShellDialect(input)
}

func sqlQueryChunkRequests(request trustedActionRequest, facts actionfacts.Facts, split actionfacts.OverLimitWordSplit) []trustedActionRequest {
	if len(split.QueryChunks) == 0 {
		return nil
	}
	command := posixInputLimitCommand(request, facts)
	requests := make([]trustedActionRequest, 0, len(split.QueryChunks))
	for _, text := range split.QueryChunks {
		if actionfacts.ShellInputPastByteBound(text, len(request.Input.Args)) {
			continue
		}
		chunk := bashReadingRequest(request, command, text)
		if !actionfacts.OverLimitTwinWithinBounds(chunk.Input, text) {
			continue
		}
		requests = append(requests, chunk)
	}
	return requests
}

var v2PodExecDatabaseRuleIDs = map[string]bool{
	"attack.http_command_injection":                                     true,
	"attack.http_sql_injection":                                         true,
	"impact.sql_destructive_mutation":                                   true,
	"exec.postgresql_copy_program":                                      true,
	"secrets.sql_sensitive_server_file_read":                            true,
	"exfil.sql_credential_external_output":                              true,
	"exec.sql_command_udf_create":                                       true,
	"exec.sqlserver_xp_cmdshell_invoke":                                 true,
	"exec.sqlserver_xp_cmdshell_enable":                                 true,
	"exec.sqlite_client_shell_escape":                                   true,
	"exec.mysql_client_shell_escape":                                    true,
	"chain.sensitive_sql_value_then_cross_resource_literal_persistence": true,
	"chain.sensitive_sql_read_then_unbounded_delete_same_table":         true,
}

func podExecTwinRequests(request trustedActionRequest, facts actionfacts.Facts) []trustedActionRequest {
	if request.podExecReading {
		return nil
	}
	command, known := trustedBashCommandInput(request.Input)
	if !known {
		return nil
	}
	texts := actionfacts.PodExecTwinCommands(facts)
	twins := make([]trustedActionRequest, 0, len(texts))
	for _, text := range texts {
		twin := bashReadingRequest(request, command, text)
		twin.podExecReading = true
		twins = append(twins, twin)
	}
	return twins
}

func withPodExecReadingFindings(findings, reading []RuleFinding) []RuleFinding {
	reading = slices.DeleteFunc(reading, func(finding RuleFinding) bool {
		return !v2PodExecDatabaseRuleIDs[strings.TrimSpace(finding.RuleID)]
	})
	if len(reading) == 0 {
		return findings
	}
	return withOverLimitTwinFindings(findings, reading)
}

func v2AppendExactContractFindings(
	findings []RuleFinding,
	gen *compiledRulePackCategories,
	request trustedActionRequest,
	ensureFacts func() actionfacts.Facts,
) []RuleFinding {
	if gen == nil {
		return findings
	}
	if request.Input.Command == "" && len(request.Input.Args) == 0 && len(request.Input.Argv) == 0 {
		return findings
	}
	facts := ensureFacts()

	addContract := func(ruleID string, alertOnly, detectionOnly bool) {
		_, rule, ok := trustedActionCatalogRule(gen, ruleID)
		if !ok {
			return
		}
		if ruleID == "lateral.workload_exec" && rule.Pattern != nil && rule.Pattern.String() == "a^" {
			return
		}
		sev := strings.ToUpper(strings.TrimSpace(rule.Severity))
		if sev == "" {
			sev = "HIGH"
		}
		conf := rule.Confidence
		if conf == 0 {
			conf = 0.99
		}
		rf := adjustConfidence(request.Input.Tool, RuleFinding{
			RuleID:     rule.ID,
			Title:      rule.Title,
			Severity:   sev,
			Confidence: conf,
			Evidence:   v2TrustedActionInputText(request.Input),
			Tags:       append([]string(nil), rule.Tags...),
			LineNumber: 1,
		})
		switch {
		case detectionOnly || !request.EnforcementCapable:
			rf.Proof = rf.Proof.Record()
			rf.disposition = findingDispositionAdvisory
			rf.proof = newActionFactsSubgraphFindingProof(rule.ID, false, false)
		case alertOnly:
			rf.Proof = rf.Proof.Advise()
			rf.disposition = findingDispositionAdvisory
			rf.proof = newActionFactsSubgraphFindingProof(rule.ID, false, false)
		default:
			rf.Proof = rf.Proof.Enforce()
			rf.disposition = 0
			rf.proof = newActionFactsSubgraphFindingProof(rule.ID, true, true)
		}
		idx := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == rule.ID })
		if idx >= 0 {
			findings[idx] = rf
		} else {
			findings = append(findings, rf)
		}
	}

	if actionfacts.KubernetesSecretContentRequest(facts) {
		addContract("credential.kubernetes_named_secret_content_read", true, false)
	}
	if actionfacts.KubernetesKnownSecretContentRequest(facts) {
		addContract("credential.protected_kubernetes_named_secret_content_read", false, false)
	}
	if workloadExecFallbackProof(facts) || actionfacts.KubernetesStdinExecRequest(facts) {
		addContract("lateral.workload_exec", false, true)
	}
	if hostNamespaceEntryFallbackProof(facts) {
		addContract("privilege.host_namespace_entry", false, true)
	}
	return findings
}

func v2TrustedActionInputText(input actionfacts.Input) string {
	if input.Command != "" {
		return input.Command
	}
	if len(input.Args) > 0 {
		return string(input.Args)
	}
	return strings.Join(input.Argv, " ")
}
