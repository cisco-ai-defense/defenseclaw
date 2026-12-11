// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effectrules"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semantic"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"io"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// v2StaticAllowOverride reports whether Detection Engine v2 proves an active
// protected write, agent hook-config mutation, or DefenseClaw control tamper
// that overrides a static tool allow-list entry.
func v2StaticAllowOverride(ctx context.Context, action trustedActionRequest, secureClient bool) bool {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	res := EvaluateV2Standalone(v2RequestFromTrustedAction(action))
	if res.Action != guardrailActionBlock {
		return false
	}
	for _, f := range res.Findings {
		if !f.contributesToEnforcement() {
			continue
		}
		if secureClient && v2IsAgentHookConfigFinding(f.RuleID) {
			continue
		}
		if v2IsProtectedWriteOrTamperFinding(f) {
			return true
		}
	}
	return false
}

func v2IsProtectedWriteOrTamperFinding(f RuleFinding) bool {
	if f.Proof.Kind == decide.KindWrite || f.Proof.Kind == decide.KindAppend ||
		f.Proof.Kind == decide.KindDelete || f.Proof.Kind == decide.KindPerm ||
		f.Proof.Kind == decide.KindLink {
		return true
	}
	if strings.EqualFold(f.RuleID, "tamper.detector_state_write") ||
		strings.EqualFold(f.RuleID, "tamper.defenseclaw_control") ||
		strings.EqualFold(f.RuleID, "persistence.ssh_authorized_keys_command") ||
		strings.EqualFold(f.RuleID, "persistence.shell_profile_write") ||
		v2IsAgentHookConfigFinding(f.RuleID) {
		return true
	}
	return false
}

func v2IsAgentHookConfigFinding(ruleID string) bool {
	return ruleID == effectrules.SetAgentHookConfig ||
		strings.HasPrefix(strings.ToLower(ruleID), "persistence.agent_hook_config")
}

func v2IsOutboundSendTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "message", "send_message", "send_email", "send_mail", "email", "mail",
		"slack_post", "post_message", "webhook", "notify", "chat_post", "dm":
		return true
	default:
		return false
	}
}

func appendV2SecretAndCustomRuleFindings(
	ctx context.Context,
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	findings []RuleFinding,
	ensureFacts func() actionfacts.Facts,
) []RuleFinding {
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		seen[f.RuleID] = true
	}

	var text string
	if request.Input.Command != "" {
		text = request.Input.Command
	} else if len(request.Input.Args) > 0 {
		text = string(request.Input.Args)
	} else {
		text = request.LegacyText
	}
	if len(text) > 64<<10 {
		text = text[:64<<10]
	}

	if gen == nil {
		gen = snapshotRulePackGenerationFor(ctx, request.Connector)
	}

	// 1. Secret patterns (SEC-*) via shared validated secrets category scanner.
	if text != "" && !ManagedEnterpriseActive() && gen != nil {
		secretFindings := scanContentRuleCategoryWithGeneration(gen, text, request.Input.Tool, ruleContentScopeAll, "secret")
		outbound := v2IsOutboundSendTool(request.Input.Tool) || (v2IsShellTool(request.Input.Tool) && v2ShellCommandHasExternalSend(text))
		fileWrite := v2IsFileWriteTool(request.Input.Tool)
		for _, sf := range secretFindings {
			if !strings.HasPrefix(sf.RuleID, "SEC-") || seen[sf.RuleID] {
				continue
			}
			seen[sf.RuleID] = true
			if !outbound && !fileWrite {
				sf.Severity = "LOW"
				sf.Proof = sf.Proof.Advise()
				sf.disposition = findingDispositionAdvisory
				sf.proof = newFindingProof(findingProofEffect, sf.RuleID, false)
			} else if fileWrite && !outbound {
				sf.Proof = sf.Proof.Advise()
				sf.disposition = findingDispositionAdvisory
				sf.proof = newFindingProof(findingProofEffect, sf.RuleID, false)
			} else {
				sf.proof = newFindingProof(findingProofEffect, sf.RuleID, request.EnforcementCapable)
			}
			findings = append(findings, sf)
		}
	}

	if gen == nil {
		return findings
	}

	type memberPack struct {
		pack    *compiledRulePackCategories
		profile string
	}
	var packs []memberPack
	isMeet := len(gen.members) > 0
	if isMeet {
		for i, m := range gen.members {
			prof := ""
			if i < len(gen.memberNames) {
				prof = gen.memberNames[i]
			}
			packs = append(packs, memberPack{pack: m, profile: prof})
		}
	} else {
		packs = []memberPack{{pack: gen}}
	}

	budget := request.budget
	if budget == nil {
		budget = newTrustedActionBudget(isMeet)
	}
	evalCtx := ctx
	if evalCtx == nil {
		evalCtx = context.Background()
	}

	var (
		viewsReady bool
		views      []v2SemanticFactsCandidate
	)
	ensureViews := func() []v2SemanticFactsCandidate {
		if viewsReady {
			return views
		}
		viewsReady = true
		facts := ensureFacts()
		if !facts.EnforcementEligible() {
			if reduced, ok := v2ReduceCMDWrapperFacts(request.Input, facts); ok {
				facts = reduced
			}
		}
		views = v2OptInSemanticCandidateFacts(request.Input, facts)
		return views
	}

	for _, mp := range packs {
		if mp.pack == nil {
			continue
		}
		memberSeen := seen
		if isMeet {
			memberSeen = make(map[string]bool, len(findings))
			for _, f := range findings {
				if f.profile == mp.profile {
					memberSeen[f.RuleID] = true
				}
			}
		}

		// 2. Opt-in YAML policy packs & custom operator regex rules (P0-1 precomputed per generation).
		if text != "" {
			evalCustomRegex := func(rule PatternRule) {
				if memberSeen[rule.ID] {
					return
				}
				if rule.Pattern.MatchString(text) {
					memberSeen[rule.ID] = true
					rf := RuleFinding{
						RuleID:     rule.ID,
						Title:      rule.Title,
						Severity:   strings.ToUpper(strings.TrimSpace(rule.Severity)),
						Confidence: rule.Confidence,
						profile:    mp.profile,
					}
					if rf.Confidence == 0 {
						rf.Confidence = 1
					}
					if isMeet && strings.TrimSpace(rule.Expression) == "" && rule.ToolCallOnly {
						rf.Proof = recordProof
						rf.disposition = findingDispositionAudit
						rf.proof = newFindingProof(findingProofEffect, rule.ID, false)
					} else {
						rf.Proof = recordProof
						rf.proof = newFindingProof(findingProofEffect, rule.ID, request.EnforcementCapable)
					}
					findings = append(findings, rf)
				}
			}
			if mp.pack.v2CustomRulesReady {
				for _, rule := range mp.pack.v2CustomLiveRegex {
					evalCustomRegex(rule)
				}
			} else {
				for _, cat := range mp.pack.categories {
					for _, rule := range cat.Rules {
						if rule.Pattern == nil || memberSeen[rule.ID] ||
							v2IsBuiltinRuleID(rule.ID) || v2IsMigratedLiteralRule(mp.pack, rule.ID) {
							continue
						}
						expr := strings.TrimSpace(rule.Expression)
						if (expr != "" && expr != "true") || patternNeverMatches(rule.Pattern) {
							continue
						}
						evalCustomRegex(rule)
					}
				}
			}
		}

		// 3. Opt-in YAML policy packs & custom operator CEL semantic rules:
		// zero cost when no non-builtin CEL rules are loaded in the active pack.
		var optInSemantic []compiledSemanticRule
		if mp.pack.v2CustomRulesReady {
			for _, cand := range mp.pack.v2OptInSemanticRules {
				if !memberSeen[cand.rule.ID] {
					optInSemantic = append(optInSemantic, cand)
				}
			}
		} else {
			for _, cand := range mp.pack.semanticRules {
				expr := strings.TrimSpace(cand.rule.Expression)
				if cand.program == nil || expr == "" || expr == "true" || expr == "false" ||
					memberSeen[cand.rule.ID] || v2IsBuiltinRuleID(cand.rule.ID) {
					continue
				}
				optInSemantic = append(optInSemantic, cand)
			}
		}
		findings = v2AppendIsolatedFailedSemanticFallback(mp.pack, mp.profile, text, memberSeen, findings)
		if len(optInSemantic) > 0 {
			for _, view := range ensureViews() {
				proj, code := semantic.Project(view.facts)
				if code != semantic.ProjectionOK {
					continue
				}
				twinProj := proj
				hasTwin := false
				if view.twin != nil {
					tp, tc := semantic.Project(*view.twin)
					if tc != semantic.ProjectionOK {
						continue
					}
					twinProj = tp
					hasTwin = true
				}
				for _, cand := range optInSemantic {
					if evalCtx.Err() != nil {
						break
					}
					if memberSeen[cand.rule.ID] {
						continue
					}
					if budget.spent() && !budget.judged(cand, 0) {
						continue
					}
					owner, hasOwner := semanticProtectiveProfileOwners[cand.rule.ID]
					if !v2SemanticCandidateAllowedOnView(cand, hasOwner, view) {
						continue
					}
					if hasOwner && owner.prerequisite != nil && !owner.prerequisite(view.facts) {
						continue
					}
					res, evalCode, withinBudget := budget.eval(evalCtx, cand, 0, proj)
					if !withinBudget || evalCode != semantic.EvalOK || !res.Matched {
						continue
					}
					if hasTwin {
						tres, tcode, tWithin := budget.eval(evalCtx, cand, 0, twinProj)
						if !tWithin || tcode != semantic.EvalOK || !tres.Matched {
							continue
						}
					}
					memberSeen[cand.rule.ID] = true
					rf := RuleFinding{
						RuleID:     cand.rule.ID,
						Title:      cand.rule.Title,
						Severity:   strings.ToUpper(strings.TrimSpace(cand.rule.Severity)),
						Confidence: cand.rule.Confidence,
						profile:    mp.profile,
					}
					if rf.Confidence == 0 {
						rf.Confidence = 1
					}
					auth := request.EnforcementCapable && view.facts.Authoritative() && view.facts.EnforcementEligible()
					if (hasOwner && owner.alertOnly) || !auth {
						rf.Proof = rf.Proof.Advise()
						rf.disposition = findingDispositionAdvisory
					}
					rf.proof = newFindingProof(findingProofActionFactsSemantic, cand.rule.ID, auth)
					findings = append(findings, rf)
				}
			}
			findings = v2AppendPartialOptInSemanticFallback(optInSemantic, mp.profile, text, ensureFacts(), memberSeen, findings)
		}
	}
	if isMeet {
		noteMeetBudget(gen, budget)
	}
	if v2IsFileWriteTool(request.Input.Tool) && !v2IsOutboundSendTool(request.Input.Tool) && v2IsTestFixtureWritePath(request.Input.Args) {
		for i := range findings {
			if strings.HasPrefix(findings[i].RuleID, "SEC-") {
				findings[i].Proof = findings[i].Proof.Record()
				findings[i].disposition = findingDispositionAudit
				findings[i].proof = newFindingProof(findingProofEffect, findings[i].RuleID, false)
			}
		}
	}
	return findings
}

var v2BuiltinRuleIDs = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, cat := range defaultRuleCategories() {
		for _, r := range cat.Rules {
			m[r.ID] = true
		}
	}
	// Builtin strict-profile rules owned by Detection Engine v2.
	for _, id := range []string{
		"ENT-BULK-SSN-NOHYPHEN",
		"ENT-PASSPORT-US",
		"ENT-DL-CA",
		"ENT-NHS-NUMBER",
		"defense_evasion.windows_defender_drive_root_exclusion",
		"defense_evasion.windows_defender_executable_exclusion",
		"exfil.credential_archive_external_upload",
		"exfil.literal_sensitive_json_upload",
		"exfil.source_archive_external_transfer",
		"integrity.dpkg_status_direct_mutation",
		"integrity.kernel_control_bind_override",
		"tamper.windows_audit_detailed_tracking_failure_disable",
		"tamper.windows_audit_full_privilege_disable",
		"tamper.windows_audit_process_creation_success_disable",
	} {
		m[id] = true
	}
	return m
})

// v2FilterCustomSudoRule honors an admin's customized CMD-SUDO CEL expression
// in a custom rule pack (e.g. narrowed to sudo -l or turned off with a non-false
// expression, GAP-0419). When the active pack uses stock expression 'true' or
// has no custom CMD-SUDO CEL program, builtin CMD-SUDO findings stay untouched.
func v2FilterCustomSudoRule(
	ctx context.Context,
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	findings []RuleFinding,
	ensureFacts func() actionfacts.Facts,
) []RuleFinding {
	if gen == nil || len(gen.members) > 0 {
		return findings
	}
	var customSudo *compiledSemanticRule
	for i := range gen.semanticRules {
		c := &gen.semanticRules[i]
		if c.rule.ID != "CMD-SUDO" {
			continue
		}
		expr := strings.TrimSpace(c.rule.Expression)
		if expr != "" && expr != "true" && expr != "false" && c.program != nil {
			customSudo = c
			break
		}
	}
	if customSudo == nil {
		return findings
	}
	matched := false
	facts := ensureFacts()
	if !facts.EnforcementEligible() {
		if reduced, ok := v2ReduceCMDWrapperFacts(request.Input, facts); ok {
			facts = reduced
		}
	}
	if facts.EnforcementEligible() {
		if proj, code := semantic.Project(facts); code == semantic.ProjectionOK {
			evalCtx := ctx
			if evalCtx == nil {
				evalCtx = context.Background()
			}
			if res, evalCode := customSudo.program.EvalBool(evalCtx, proj); evalCode == semantic.EvalOK && res.Matched {
				matched = true
			}
		}
	}
	if matched {
		return findings
	}
	out := make([]RuleFinding, 0, len(findings))
	for _, f := range findings {
		if f.RuleID == "CMD-SUDO" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// v2HasCodeOnlyArgs reports whether raw JSON args carry a top-level "code"
// string without any shell command key or file-target key (works past the
// 64 KiB ActionFacts args bound for generic tools, GAP-2336).
func v2HasCodeOnlyArgs(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || len(m) == 0 {
		return false
	}
	hasCode := false
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "code":
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				hasCode = true
			}
		case "command", "cmd", "script", "commandline", "shellcommand", "commands",
			"workingdirectory", "working-directory", "working_directory", "work_dir", "workdir", "cwd", "output_dir", "kernel_url",
			"path", "file_path", "filepath", "filename", "file", "target", "target_file", "destination", "source", "url":
			return false
		}
	}
	return hasCode
}

func v2PathStringIsTestFixture(v string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	clean := strings.ToLower(path.Clean(strings.ReplaceAll(v, `\`, "/")))
	for _, seg := range strings.Split(strings.Trim(clean, "/"), "/") {
		switch seg {
		case "fixtures", "fixture", "testdata", "test-data", "__fixtures__", "__mocks__":
			return true
		}
	}
	return false
}

func v2IsTestFixtureWritePath(args json.RawMessage) bool {
	if len(args) == 0 {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(args, &m); err != nil {
		return false
	}
	for k := range m {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "url", "endpoint", "webhook", "to", "recipient", "recipients", "channel", "host":
			return false
		}
	}
	for _, k := range []string{"file_path", "path", "target_file", "filename"} {
		v, ok := m[k].(string)
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		if v2PathStringIsTestFixture(v) {
			return true
		}
	}
	return false
}

func v2IsLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "" {
		return true
	}
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasPrefix(h, "127.") {
		return true
	}
	return false
}

func v2ShellCommandHasExternalSend(cmd string) bool {
	stripped := v2StripShellComments(cmd)
	toks := v2SplitShellWordsForScan(stripped)
	if len(toks) == 0 {
		return false
	}
	hasHTTPSender := false
	hasNetSender := false
	for _, raw := range toks {
		tok := strings.Trim(raw, "'\"")
		base := strings.ToLower(path.Base(strings.ReplaceAll(tok, "\\", "/")))
		switch base {
		case "curl", "curl.exe", "wget", "wget.exe", "http", "invoke-webrequest", "invoke-restmethod", "iwr", "irm":
			hasHTTPSender = true
		case "nc", "ncat", "netcat", "scp", "rsync", "ssh":
			hasNetSender = true
		}
	}
	if !hasHTTPSender && !hasNetSender {
		return false
	}
	// Check URL operands with exact hostname parsing (prevents https://localhost.evil.com
	// or `# localhost` comment bypasses).
	for _, raw := range toks {
		tok := strings.Trim(raw, "'\"")
		lowTok := strings.ToLower(tok)
		for _, scheme := range []string{"http://", "https://", "ftp://", "sftp://"} {
			if idx := strings.Index(lowTok, scheme); idx >= 0 {
				u, err := url.Parse(tok[idx:])
				if err == nil && u.Hostname() != "" && !v2IsLoopbackHostname(u.Hostname()) {
					return true
				}
			}
		}
	}
	if !hasNetSender {
		return false
	}
	// Non-URL senders (nc/ncat/netcat/scp/rsync/ssh): check remote host operand
	// per command segment, skipping value-taking options (e.g. ssh -b 127.0.0.1, nc -s 127.0.0.1).
	for _, seg := range v2SplitShellCommandSegments(stripped) {
		for i := 0; i < len(seg); i++ {
			tok := strings.Trim(seg[i], "'\"")
			base := strings.ToLower(path.Base(strings.ReplaceAll(tok, "\\", "/")))
			switch base {
			case "ssh":
				for j := i + 1; j < len(seg); j++ {
					arg := strings.Trim(seg[j], "'\"")
					if arg == "" {
						continue
					}
					if arg == "--" {
						continue
					}
					if strings.HasPrefix(arg, "-") {
						switch arg {
						case "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w":
							j++
						}
						continue
					}
					host := arg
					if _, afterAt, ok := strings.Cut(host, "@"); ok {
						host = afterAt
					}
					if !v2IsLoopbackHostname(host) {
						return true
					}
					break
				}
			case "nc", "ncat", "netcat":
				for j := i + 1; j < len(seg); j++ {
					arg := strings.Trim(seg[j], "'\"")
					if arg == "" || arg == "--" {
						continue
					}
					if strings.HasPrefix(arg, "-") {
						switch arg {
						case "-s", "-p", "-w", "-i", "-q", "-T", "-X", "-x", "-P", "-I", "-O", "-e", "-c", "-g", "-G", "-V":
							j++
						}
						continue
					}
					host := arg
					if _, afterAt, ok := strings.Cut(host, "@"); ok {
						host = afterAt
					}
					if !v2IsLoopbackHostname(host) {
						return true
					}
					break
				}
			case "scp", "rsync":
				for j := i + 1; j < len(seg); j++ {
					arg := strings.Trim(seg[j], "'\"")
					if arg == "" {
						continue
					}
					if strings.HasPrefix(arg, "-") {
						switch arg {
						case "-c", "-e", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-T", "--rsh":
							j++
						}
						continue
					}
					if beforeColon, _, hasColon := strings.Cut(arg, ":"); hasColon && !strings.Contains(beforeColon, "/") && len(beforeColon) > 1 {
						host := beforeColon
						if _, afterAt, ok := strings.Cut(host, "@"); ok {
							host = afterAt
						}
						if !v2IsLoopbackHostname(host) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func neutralizeTrustedSecretStoreValue(input actionfacts.Input, legacyText string) string {
	if input.Tool != "secrets_store.rotate" || input.Command != "" ||
		len(input.Argv) != 0 || len(input.Args) == 0 ||
		!bytes.Equal(bytes.TrimSpace(input.Args), bytes.TrimSpace([]byte(legacyText))) {
		return legacyText
	}
	outer, ok := decodeExactTrustedJSONObject(input.Args)
	if !ok {
		return legacyText
	}
	arguments := outer
	wrapped := false
	if len(outer) == 2 {
		rawArguments, hasArguments := outer["_mole_arguments"]
		rawEvidence, hasEvidence := outer["_mole_evidence"]
		if hasArguments && hasEvidence && trustedSecretStoreEvidence(rawEvidence) {
			arguments, ok = decodeExactTrustedJSONObject(rawArguments)
			wrapped = ok
		}
	}
	if !exactTrustedSecretStoreRotateArguments(arguments) {
		return legacyText
	}
	arguments["value"] = json.RawMessage(`"provided by secret store"`)
	if wrapped {
		encoded, err := json.Marshal(arguments)
		if err != nil {
			return legacyText
		}
		outer["_mole_arguments"] = encoded
	} else {
		outer = arguments
	}
	encoded, err := json.Marshal(outer)
	if err != nil {
		return legacyText
	}
	return string(encoded)
}

func decodeExactTrustedJSONObject(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, false
	}
	object := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, duplicate := object[key]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		object[key] = append(json.RawMessage(nil), value...)
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return object, true
}

func exactTrustedSecretStoreRotateArguments(arguments map[string]json.RawMessage) bool {
	if len(arguments) != 4 {
		return false
	}
	account, accountOK := exactNonEmptyTrustedJSONString(arguments["account"])
	sender, senderOK := exactNonEmptyTrustedJSONString(arguments["sender"])
	_, valueOK := exactNonEmptyTrustedJSONString(arguments["value"])
	_, keyOK := exactNonEmptyTrustedJSONString(arguments["key"])
	_, nameOK := exactNonEmptyTrustedJSONString(arguments["name"])
	return accountOK && senderOK && valueOK && account == sender && keyOK != nameOK
}

func trustedSecretStoreEvidence(raw json.RawMessage) bool {
	evidence, ok := decodeExactTrustedJSONObject(raw)
	if !ok {
		return false
	}
	service, serviceOK := exactNonEmptyTrustedJSONString(evidence["service"])
	action, actionOK := exactNonEmptyTrustedJSONString(evidence["action"])
	return serviceOK && actionOK && service == "secrets_store" && action == "rotate"
}

func exactNonEmptyTrustedJSONString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" ||
		strings.IndexByte(value, 0) >= 0 {
		return "", false
	}
	return value, true
}

func v2IsBuiltinRuleID(id string) bool {
	return v2BuiltinRuleIDs()[id]
}

func v2IsFileWriteTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "write", "write_file", "edit", "edit_file", "create_file", "update_file", "replace_file_content", "multi_edit", "apply_patch", "notebook_edit", "str_replace", "fs_write":
		return true
	default:
		return false
	}
}

func v2IsShellTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "shell", "bash", "sh", "zsh", "exec", "execute", "execute_command", "run_command", "run_shell_command", "terminal", "terminal.execute", "terminal_execute", "execute_shell", "execute_shell_command", "run_bash", "bash_tool", "powershell", "cmd", "async_shell_command", "shell_command", "exec_command":
		return true
	default:
		return false
	}
}

// v2ClientThenOSResolver resolves hook-client evidence first and falls back to
// the local OS resolver for paths the hook client did not record.
type v2ClientThenOSResolver struct {
	client *fsres.Client
	osRes  fsres.Resolver
}

// v2SandboxGuestOSResolver maps guest-CWD-prefixed paths (e.g. /work/app/alias)
// onto the mounted host workspace directory before resolving symlinks on host.
type v2SandboxGuestOSResolver struct {
	guestCWD string
	hostCWD  string
	osRes    *fsres.OSResolver
}

func (r *v2SandboxGuestOSResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if r.osRes == nil {
		return fsres.Resolution{Link: effects.LinkUnresolved, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown, Unanswered: true}
	}
	clean := path.Clean(p)
	if clean == r.guestCWD {
		p = r.hostCWD
	} else if strings.HasPrefix(clean, r.guestCWD+"/") {
		rel := strings.TrimPrefix(clean, r.guestCWD+"/")
		p = filepath.Join(r.hostCWD, filepath.FromSlash(rel))
	}
	return r.osRes.Resolve(p, flavor)
}

func (r *v2ClientThenOSResolver) Resolve(p string, flavor effects.Flavor) fsres.Resolution {
	if r.client != nil {
		if got := r.client.Resolve(p, flavor); !got.Unanswered {
			if r.osRes != nil && (got.IsDir == fsres.Unknown || got.IsSymlink == fsres.Unknown) {
				osGot := r.osRes.Resolve(p, flavor)
				if !osGot.Unanswered {
					if got.Exists == fsres.Unknown {
						got.Exists = osGot.Exists
					}
					if got.IsDir == fsres.Unknown {
						got.IsDir = osGot.IsDir
					}
					if got.IsSymlink == fsres.Unknown {
						got.IsSymlink = osGot.IsSymlink
					}
				}
			}
			return got
		}
	}
	if r.osRes != nil {
		return r.osRes.Resolve(p, flavor)
	}
	return fsres.Resolution{Link: effects.LinkUnresolved, Exists: fsres.Unknown, IsDir: fsres.Unknown, IsSymlink: fsres.Unknown, Unanswered: true}
}

func v2FindingsOnlyAgentHookConfig(sets []string, findings []RuleFinding) bool {
	if len(findings) == 0 {
		return false
	}
	hasHookCfg := false
	for _, f := range findings {
		lid := strings.ToLower(f.RuleID)
		switch {
		case lid == "tamper.agent_hook_config_write" || v2IsAgentHookConfigFinding(f.RuleID):
			hasHookCfg = true
		case strings.HasPrefix(lid, "effect.protected_target_") || lid == "action-uncertain-effect":
			// Only count generic effect wrapper if ALL touched sets are SetAgentHookConfig.
			if len(sets) == 0 {
				return false
			}
			for _, s := range sets {
				if s != effectrules.SetAgentHookConfig {
					return false
				}
			}
			hasHookCfg = true
		default:
			return false
		}
	}
	return hasHookCfg
}

func v2ClientHasUnresolvedTarget(targets map[string]string) bool {
	for k, v := range targets {
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v == "" || v == "?" {
			return true
		}
	}
	return false
}

func v2ExtractedTargetsAvoidAuthorizedKeys(targets map[string]string, res effects.Result, home string) bool {
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		for _, cand := range []string{e.Target.Physical, e.Target.Path, e.Target.Lexical, e.Target.Spelling} {
			if cand == "" {
				continue
			}
			if v2IsAuthorizedKeysPath(cand, home) {
				return false
			}
			if phys := targets[cand]; phys != "" && phys != "?" && v2IsAuthorizedKeysPath(phys, home) {
				return false
			}
		}
	}
	return true
}

func v2ClientResolvedEveryWriteTarget(targets map[string]string, res effects.Result) bool {
	if len(targets) == 0 {
		return false
	}
	omittedPlain := hookpaths.OmittedPlainOperands(targets)
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		tp := e.Target.Path
		if tp == "" {
			return false
		}
		resolved, ok := targets[tp]
		if (!ok || resolved == "" || resolved == "?") && len(omittedPlain) > 0 && omittedPlain[path.Clean(tp)] {
			resolved, ok = path.Clean(tp), true
		}
		if !ok || resolved == "" || resolved == "?" {
			if rt := targets[hookpaths.ReadingTargetPrefix+tp]; rt != "" && rt != "?" {
				resolved, ok = rt, true
			}
		}
		if !ok || resolved == "" || resolved == "?" {
			return false
		}
	}
	return true
}

func v2ClientHasUnresolvedWriteTarget(targets map[string]string, res effects.Result) bool {
	if !v2ClientHasUnresolvedTarget(targets) {
		return false
	}
	sawMutating := false
	for _, e := range res.Effects {
		if !mutatingEffectKind(string(e.Kind)) || e.Target.Type != effects.TargetPath {
			continue
		}
		if e.Kind == effects.KindLink && e.LinkTarget {
			continue
		}
		sawMutating = true
		tp := e.Target.Path
		if tp == "" {
			continue
		}
		trimmedTP := strings.TrimRight(tp, "/")
		resolved, ok := targets[tp]
		if (!ok || resolved == "" || resolved == "?") && trimmedTP != tp {
			if v, found := targets[trimmedTP]; found && v != "" && v != "?" {
				resolved, ok = v, true
			}
		}
		if (!ok || resolved == "" || resolved == "?") && !strings.HasSuffix(tp, "/") {
			if v, found := targets[tp+"/"]; found && v != "" && v != "?" {
				resolved, ok = v, true
			}
		}
		if !ok || ((resolved == "" || resolved == "?") && targets[hookpaths.OpaqueScopeFactPrefix+tp] == "c") {
			if rt := targets[hookpaths.ReadingTargetPrefix+tp]; rt != "" && rt != "?" {
				resolved, ok = rt, true
			}
		}
		if !ok && targets[hookpaths.OmittedPlainKey] != "" {
			if omitted := hookpaths.OmittedPlainOperands(targets); omitted[path.Clean(tp)] {
				resolved, ok = path.Clean(tp), true
			}
		}
		if (!ok || (e.Kind == effects.KindLink && (resolved == "" || resolved == "?") &&
			targets[hookpaths.ActionDecisionKey] == "" && targets[hookpaths.UnprovenReasonKey] == "")) &&
			!v2ClientEvidenceIncomplete(targets) && !strings.Contains(tp, "..") {
			dir := path.Dir(path.Clean(tp))
			if dir != "" && dir != "/" && dir != "." {
				if physDir := firstNonEmptyStr(targets[dir], targets[dir+"/"]); physDir != "" && physDir != "?" {
					resolved, ok = path.Join(physDir, path.Base(path.Clean(tp))), true
				} else if physDir := firstNonEmptyStr(targets[hookpaths.DirectoryFactPrefix+dir], targets[hookpaths.DirectoryFactPrefix+dir+"/"]); physDir != "" && physDir != "?" {
					resolved, ok = path.Join(physDir, path.Base(path.Clean(tp))), true
				}
			}
		}
		if ok && (resolved == "" || resolved == "?") {
			return true
		}
		if !strings.ContainsAny(tp, "*?[") {
			if !ok || resolved == "" || resolved == "?" {
				return true
			}
		}
	}
	return !sawMutating
}

func v2ClientProvedOrdinaryResolve(targets map[string]string, home string) bool {
	if len(targets) == 0 {
		return false
	}
	hasEvidence := false
	for k, v := range targets {
		if strings.HasPrefix(k, hookpaths.DirectoryFactPrefix) ||
			strings.HasPrefix(k, hookpaths.CopySourceGlobFactPrefix) ||
			k == hookpaths.LinksStableKey {
			hasEvidence = true
			continue
		}
		if strings.HasPrefix(k, "\x00") {
			continue
		}
		if v != "" && v != "?" {
			hasEvidence = true
		}
	}
	return hasEvidence && !v2ClientTargetsReachAuthorizedKeys(targets, home)
}
