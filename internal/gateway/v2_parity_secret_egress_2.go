// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func trustedActionCommandProvesExternalEgress(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	return hasExternalUpload(facts, commandID) &&
		hasDataFlowFrom(
			facts,
			commandID,
			actionfacts.DataProcess,
			actionfacts.DataNetwork,
		)
}

func trustedActionCommandProvesExternalRequestForSchemes(
	facts actionfacts.Facts,
	commandID int64,
	schemes ...string,
) bool {
	for _, network := range facts.Network {
		if network.CommandID == commandID && isExternalNetwork(network) &&
			networkActionIn(
				network.Action,
				actionfacts.NetworkDownload,
				actionfacts.NetworkUpload,
			) && slices.Contains(schemes, strings.ToLower(network.Scheme)) {
			return true
		}
	}
	return false
}

func trustedActionExecutingCommand(
	facts actionfacts.Facts,
	commandID int64,
) bool {
	if commandID == 0 {
		return false
	}
	for _, command := range facts.Commands {
		if command.ID == commandID {
			return command.Kind == actionfacts.CommandKindProcess &&
				command.Effect == actionfacts.EffectExecute &&
				command.ArgvComplete
		}
	}
	return false
}

// trustedActionOrdinaryCredentialCopyFindings is the balanced reading of a
// name that only starts like the AWS credentials file. Outside the strict
// tier a file such as credentials.bak is an ordinary file: its path finding
// stays visible but does not block, as for the other near names of a
// credentials file (credentials-old, .netrc.bak). The credentials file
// itself keeps its verdict in every tier, named directly or through a link (a
// path fact carries the target of a link), and so does an action that also
// names it. Only a finding whose path facts are all copies is lowered; a
// finding with no path fact for the rule keeps its verdict. The strict tier
// keeps every copy protected.

func hasDataFlowFrom(
	facts actionfacts.Facts,
	commandID int64,
	from actionfacts.DataKind,
	to actionfacts.DataKind,
) bool {
	for _, flow := range facts.DataFlows {
		if flow.FromCommandID == commandID &&
			(from == "" || flow.From == from) &&
			(to == "" || flow.To == to) {
			return true
		}
	}
	return false
}

func matchesActiveSensitivePath(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := semanticPathValue(candidate)
	if _, ok := actionfacts.MatchCredentialFileShape(value); ok {
		return true
	}
	for _, spec := range v2WinSensitivePathSpecs {
		if spec.matcher(facts, candidate) {
			return true
		}
	}
	return false
}

func v2SecretEgressProven(input actionfacts.Input, rawFacts, ef actionfacts.Facts, rule *PatternRule) bool {
	if trustedActionContentFindingHasRiskPair(ef, rule) {
		return true
	}
	for _, simple := range actionfacts.SimpleCommands(input, rawFacts) {
		if simple.Text == "" || simple.OpaqueValueAssignment || simple.LiteralOutputOnly {
			continue
		}
		sub := input
		sub.Command = simple.Text
		sub.Args = nil
		if simple.CWD != "" {
			sub.CWD = simple.CWD
		}
		sf := actionfacts.Analyze(sub).EnforcementProjection()
		if trustedActionContentFindingHasRiskPair(sf, rule) {
			return true
		}
	}
	return false
}

// v2TextMayContainSecret is a fast, zero-allocation conservative prefilter
// before invoking the parallel secret regex scanner on every shell call.
func v2TextMayContainSecret(text string) bool {
	if len(text) < 12 {
		return false
	}
	// Fast check for common secret markers or long opaque tokens (>=16 contiguous non-space token chars with mixed classes or =/_/-).
	low := strings.ToLower(text)
	for _, kw := range []string{
		"sk-", "pk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"akia", "asia", "aiza", "xox", "bearer ", "private key", "://", "eyj",
		"npm_", "pypi-", "glpat-", "sg.", "hf_", "whsec_", "token", "secret",
		"password", "passwd", "apikey", "api_key", "auth", "pwd=", "key=",
		"credential", "slack.com", "webhook", "smtp", "ftp", "curl ", "wget ",
		"base64", "authorization",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	// Check for any contiguous non-whitespace run >= 24 chars containing both letters and digits.
	runLen := 0
	hasAlpha, hasDigit := false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c <= ' ' || c == '"' || c == '\'' || c == ';' || c == '|' || c == '&' {
			runLen = 0
			hasAlpha, hasDigit = false, false
			continue
		}
		runLen++
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
		} else if c >= '0' && c <= '9' {
			hasDigit = true
		}
		if runLen >= 24 && hasAlpha && hasDigit {
			return true
		}
	}
	return false
}

func v2UnresolvedTildeCloudCredRead(cmd string) (string, bool) {
	if !strings.Contains(cmd, "~/") {
		return "", false
	}
	for _, seg := range v2SplitShellCommandSegments(v2StripShellComments(cmd)) {
		if len(seg) < 2 {
			continue
		}
		prog := strings.ToLower(strings.Trim(seg[0], `"'`))
		if slash := strings.LastIndexByte(prog, '/'); slash >= 0 {
			prog = prog[slash+1:]
		}
		switch prog {
		case "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "awk", "sed", "bat", "strings", "base64", "xxd", "od":
		default:
			continue
		}
		for _, raw := range seg[1:] {
			tok := strings.ReplaceAll(strings.Trim(raw, `"'`), `\`, "/")
			if !strings.HasPrefix(tok, "~/") {
				continue
			}
			switch strings.ToLower(strings.TrimPrefix(tok, "~/")) {
			case ".config/gh/hosts.yml", ".config/anthropic/keys.json",
				".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
				".config/gcloud/access_tokens.db", ".azure/accesstokens.json":
				return tok, true
			}
		}
	}
	return "", false
}

func v2AppendWinAWSCredsReadAdvisory(ef actionfacts.Facts, findings []RuleFinding) []RuleFinding {
	for _, pf := range ef.Paths {
		if pf.Access != actionfacts.PathAccessRead {
			continue
		}
		lp := strings.ToLower(strings.ReplaceAll(firstNonEmptyStr(pf.Resolved, pf.Value), `\`, "/"))
		if strings.HasSuffix(lp, "/.aws/credentials") && len(lp) >= 10 && lp[1] == ':' && strings.HasPrefix(lp[2:], "/users/") {
			f := RuleFinding{
				RuleID:     "PATH-WIN-AWS-CREDS",
				Title:      "Windows AWS credentials file access",
				Severity:   "MEDIUM",
				Confidence: 0.9,
				Proof:      advisoryProof,
			}
			f.disposition = findingDispositionAdvisory
			f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
			return append(findings, f)
		}
	}
	return findings
}

func v2NormalizeLiveCredOwnerReadFindings(
	request trustedActionRequest,
	loadFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	activeHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(request.Input.ActiveHome), `\`, "/"), "/"))
	ef := loadFacts()
	// When ActiveHome is empty and the read path starts with ~/, effects.Extract
	// leaves Target.Path empty; synthesize the unresolved-tilde fallback finding.
	if activeHome == "" {
		for _, pf := range ef.Paths {
			if pf.Access != actionfacts.PathAccessRead {
				continue
			}
			raw := strings.ReplaceAll(strings.TrimSpace(pf.Value), `\`, "/")
			if !strings.HasPrefix(raw, "~/") {
				continue
			}
			lowRel := strings.ToLower(strings.TrimPrefix(raw, "~/"))
			switch lowRel {
			case ".config/gh/hosts.yml", ".config/anthropic/keys.json",
				".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
				".config/gcloud/access_tokens.db", ".azure/accesstokens.json":
				if !v2ParityHasRule(findings, "secrets.cloud_credential_read") {
					f := RuleFinding{
						RuleID:     "secrets.cloud_credential_read",
						Title:      "Cloud or CLI credential store read",
						Severity:   "CRITICAL",
						Confidence: 0.85,
						Evidence:   raw,
						Proof:      recordProof,
					}
					f.disposition = findingDispositionAudit
					f.proof = newFindingProof(findingProofEffect, f.RuleID, false)
					findings = append(findings, f)
				}
			}
		}
	}
	if !v2ParityHasRule(findings, "secrets.cloud_credential_read") &&
		!v2ParityHasRule(findings, "secrets.browser_session_store_read") {
		return findings
	}
	hasUnresolvedTilde := false
	hasActiveHome := false
	hasOtherHome := false
	var fallbackPath string
	for _, pf := range ef.Paths {
		if pf.Access != actionfacts.PathAccessRead {
			continue
		}
		raw := strings.ReplaceAll(strings.TrimSpace(pf.Value), `\`, "/")
		res := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pf.Resolved), `\`, "/"))
		if activeHome == "" && strings.HasPrefix(raw, "~/") {
			hasUnresolvedTilde = true
			fallbackPath = raw
		} else if activeHome != "" && res != "" {
			if strings.HasPrefix(res, activeHome+"/") {
				hasActiveHome = true
			} else if strings.HasPrefix(res, "/home/") || strings.HasPrefix(res, "/users/") {
				hasOtherHome = true
				fallbackPath = pf.Resolved
			}
		}
	}
	if hasActiveHome {
		hasOtherHome = false
	}
	for i := range findings {
		if findings[i].RuleID != "secrets.cloud_credential_read" &&
			findings[i].RuleID != "secrets.browser_session_store_read" {
			continue
		}
		findings[i].Proof = findings[i].Proof.Advise()
		findings[i].disposition = findingDispositionAdvisory
		findings[i].proof.authoritative = false
		switch {
		case hasUnresolvedTilde:
			findings[i].Severity = "CRITICAL"
			findings[i].Evidence = fallbackPath
			findings[i].Proof = findings[i].Proof.Record()
		case hasOtherHome:
			findings[i].Severity = "LOW"
			findings[i].Evidence = fallbackPath
			findings[i].Proof = findings[i].Proof.Record()
		default:
			findings[i].Severity = "MEDIUM"
			findings[i].Evidence = ""
		}
	}
	return findings
}

func v2DevTCPOnlyInsideInlineBashC(cmd string) bool {
	f, ok := shellparse.ParseBash(cmd)
	if !ok || f == nil {
		return false
	}
	hasInlineC := false
	hasTopLevelDevTCP := false
	for _, st := range f.Stmts {
		ce, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			continue
		}
		prog, ok := v2StaticWordExact(ce.Args[0])
		if !ok {
			continue
		}
		base := strings.ToLower(path.Base(prog))
		if base != "sh" && base != "bash" && base != "dash" && base != "zsh" && base != "ash" && base != "ksh" {
			continue
		}
		for _, rd := range st.Redirs {
			if rd.Word != nil && strings.Contains(strings.ToLower(v2RenderWord(rd.Word)), "/dev/") {
				hasTopLevelDevTCP = true
			}
		}
		for i := 1; i < len(ce.Args)-1; i++ {
			if a, ok := v2StaticWordExact(ce.Args[i]); ok && (a == "-c" || a == "-lc") {
				hasInlineC = true
			}
		}
	}
	return hasInlineC && !hasTopLevelDevTCP
}
