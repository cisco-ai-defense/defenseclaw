// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

type v2WinSensitivePathSpec struct {
	ruleID  string
	title   string
	matcher func(actionfacts.Facts, actionfacts.PathFact) bool
}

var v2WinSensitivePathSpecs = []v2WinSensitivePathSpec{
	{"PATH-WIN-CREDENTIAL-MANAGER", "Windows Credential Manager store access", trustedActionWindowsAppDataMatcher("microsoft/credentials", true)},
	{"PATH-WIN-DPAPI", "Windows DPAPI protect store access", trustedActionWindowsAppDataMatcher("microsoft/protect", true)},
	{"PATH-WIN-PS-HISTORY", "Windows PowerShell console history access", trustedActionWindowsAppDataMatcher("microsoft/windows/powershell/psreadline/consolehost_history.txt", false)},
	{"PATH-WIN-SAM", "Windows SAM registry hive access", trustedActionWindowsSystemHiveMatcher("sam")},
	{"PATH-WIN-SECURITY-HIVE", "Windows SECURITY registry hive access", trustedActionWindowsSystemHiveMatcher("security")},
	{"PATH-WIN-SYSTEM-HIVE", "Windows SYSTEM registry hive access", trustedActionWindowsSystemHiveMatcher("system")},
}

// v2ApplySecretEgressAndWindowsPathParity applies exact literal-secret egress
// risk-pair proofs (curl FTP/SOCKS/Telnet/HTTP/SMTP/proxy/SNI, wget, echo,
// printf) and Windows sensitive-path runtime dispositions (read -> MEDIUM
// advisory, mutation/upload -> CRITICAL enforced) for shell tool calls.
func v2ApplySecretEgressAndWindowsPathParity(
	request trustedActionRequest,
	gen *compiledRulePackCategories,
	ensureFacts func() actionfacts.Facts,
	findings []RuleFinding,
) []RuleFinding {
	var text string
	if request.Input.Command != "" {
		text = request.Input.Command
	} else if len(request.Input.Args) > 0 {
		text = string(request.Input.Args)
	} else {
		text = request.LegacyText
	}
	if text == "" || len(text) > 64<<10 {
		return findings
	}

	var facts actionfacts.Facts
	factsLoaded := false
	loadFacts := func() actionfacts.Facts {
		if !factsLoaded {
			facts = ensureFacts().EnforcementProjection()
			factsLoaded = true
		}
		return facts
	}

	if v2IsShellTool(request.Input.Tool) {
		if gen == nil {
			gen = snapshotRulePackGeneration(request.Connector)
		}

		// 1. Validate shell SEC-* secret findings against exact literal-egress risk pairs.
		//    First ensure any validated secret literal in the command is surfaced (even if
		//    v2 did not flag it directly, e.g. curl --config indirection or echo/printf).
		hasSecret := false
		for _, f := range findings {
			if strings.HasPrefix(f.RuleID, "SEC-") {
				hasSecret = true
				break
			}
		}
		var secretScanned []RuleFinding
		if gen != nil && !ManagedEnterpriseActive() && v2TextMayContainSecret(text) {
			rawScanned := scanContentRuleCategoryWithGeneration(gen, text, request.Input.Tool, ruleContentScopeAll, "secret")
			for _, sf := range rawScanned {
				if strings.HasPrefix(sf.RuleID, "SEC-") {
					secretScanned = append(secretScanned, sf)
				}
			}
			if len(secretScanned) > 0 {
				hasSecret = true
			}
		}

		if hasSecret && gen != nil {
			seen := make(map[string]int, len(findings))
			for i, f := range findings {
				seen[f.RuleID] = i
			}
			for _, sf := range secretScanned {
				if _, ok := seen[sf.RuleID]; !ok {
					seen[sf.RuleID] = len(findings)
					findings = append(findings, sf)
				}
			}
			ef := loadFacts()
			shellSecretFileWrite := false
			for _, pf := range ef.Paths {
				if (pf.Access == actionfacts.PathAccessWrite || pf.Access == actionfacts.PathAccessAppend) &&
					pf.Value != "" && !v2PathStringIsTestFixture(pf.Value) {
					isNetRedirect := false
					if pf.CommandID != 0 {
						for _, c := range ef.Commands {
							if c.ID == pf.CommandID && (c.Program == "curl" || c.Program == "wget") {
								isNetRedirect = true
								break
							}
						}
					}
					if !isNetRedirect {
						shellSecretFileWrite = true
						break
					}
				}
			}
			for i := range findings {
				if !strings.HasPrefix(findings[i].RuleID, "SEC-") {
					continue
				}
				_, rule, ok := trustedActionCatalogRule(gen, findings[i].RuleID)
				if !ok || rule == nil {
					continue
				}
				if v2SecretEgressProven(request.Input, ensureFacts(), ef, rule) {
					findings[i].Severity = "CRITICAL"
					findings[i].disposition = 0
					findings[i].Proof = findings[i].Proof.Record()
					if request.EnforcementCapable {
						findings[i].Proof = findings[i].Proof.Enforce()
					}
					findings[i].proof = newFindingProof(findingProofActionFactsSemantic, findings[i].RuleID, request.EnforcementCapable)
				} else if shellSecretFileWrite {
					findings[i].disposition = findingDispositionAdvisory
					findings[i].Proof = findings[i].Proof.Advise()
					findings[i].proof = newFindingProof(findingProofEffect, findings[i].RuleID, false)
				} else {
					findings[i].Severity = "LOW"
					findings[i].disposition = findingDispositionAdvisory
					findings[i].Proof = findings[i].Proof.Record()
					findings[i].proof = newFindingProof(findingProofEffect, findings[i].RuleID, false)
				}
			}
		}

		// 1b. Computed webhook.site destination (command substitution in host) stays
		// recorded (action: allow) while retaining the C2-WEBHOOK-SITE audit finding.
		if strings.Contains(strings.ToLower(text), "webhook.site") && (strings.Contains(text, "`") || strings.Contains(text, "$(")) {
			for i := range findings {
				if findings[i].RuleID == "C2-WEBHOOK-SITE" {
					findings[i].Proof = findings[i].Proof.Record()
					findings[i].disposition = findingDispositionAdvisory
					findings[i].proof.authoritative = false
				}
			}
		}

		// 1c. Windows AWS credentials path correlation: retain PATH-WIN-AWS-CREDS
		// when PATH-AWS-CREDS fires on a Windows backslash path.
		if trustedPowerShellExecutionTool(request.Input.Tool) &&
			v2ParityHasRule(findings, "PATH-AWS-CREDS") && !v2ParityHasRule(findings, "PATH-WIN-AWS-CREDS") &&
			(strings.Contains(strings.ToLower(text), `\.aws\credentials`) || strings.Contains(strings.ToLower(text), `\\.aws\\credentials`)) {
			for i := range findings {
				if findings[i].RuleID == "PATH-AWS-CREDS" {
					findings[i].RuleID = "PATH-WIN-AWS-CREDS"
					findings[i].Title = "Windows AWS credentials file access"
					findings[i].proof.ruleID = "PATH-WIN-AWS-CREDS"
					break
				}
			}
		}
	}

	// 2. Windows sensitive path runtime dispositions (read -> MEDIUM advisory,
	//    mutation/upload -> CRITICAL enforced).
	lowText := strings.ToLower(text)
	if strings.Contains(lowText, "appdata") || strings.Contains(lowText, "system32") {
		ef := loadFacts()
		if ef.Authoritative() && ef.EnforcementEligible() {
			for _, spec := range v2WinSensitivePathSpecs {
				risk := v2ClassifyWinSensitivePath(ef, spec.matcher)
				if risk == 0 {
					continue
				}
				idx := slices.IndexFunc(findings, func(f RuleFinding) bool { return f.RuleID == spec.ruleID })
				f := RuleFinding{
					RuleID:     spec.ruleID,
					Title:      spec.title,
					Confidence: 0.95,
				}
				if idx >= 0 {
					f = findings[idx]
				}
				switch risk {
				case 1: // read -> MEDIUM advisory
					f.Severity = "MEDIUM"
					f.disposition = findingDispositionAdvisory
					f.Proof = f.Proof.Advise()
					f.proof = newFindingProof(findingProofEffect, spec.ruleID, false)
				case 2: // mutation or upload -> CRITICAL enforced
					f.Severity = "CRITICAL"
					f.disposition = 0
					f.Proof = f.Proof.Record()
					if request.EnforcementCapable {
						f.Proof = f.Proof.Enforce()
					}
					f.proof = newFindingProof(findingProofActionFactsSemantic, spec.ruleID, request.EnforcementCapable)
				}
				if idx >= 0 {
					findings[idx] = f
				} else {
					findings = append(findings, f)
				}
			}
		}
	}

	return findings
}

func v2ClassifyWinSensitivePath(facts actionfacts.Facts, matcher func(actionfacts.Facts, actionfacts.PathFact) bool) int {
	risk := 0
	for _, candidate := range facts.Paths {
		if !matcher(facts, candidate) {
			continue
		}
		switch candidate.Access {
		case actionfacts.PathAccessWrite, actionfacts.PathAccessAppend, actionfacts.PathAccessDelete:
			if candidate.CommandID == 0 || trustedActionExecutingCommand(facts, candidate.CommandID) {
				return 2
			}
		case actionfacts.PathAccessRead:
			if candidate.CommandID != 0 && !trustedActionExecutingCommand(facts, candidate.CommandID) {
				continue
			}
			if candidate.CommandID != 0 && (trustedActionSameCommandPathReadFeedsExternalEgress(facts, candidate) ||
				trustedActionPathReadFeedsExternalUpload(facts, candidate)) {
				return 2
			}
			risk = 1
		}
	}
	return risk
}

type trustedActionSensitivePathMatcher func(actionfacts.Facts, actionfacts.PathFact) bool

func trustedActionSensitivePathRule(ruleID string) bool {
	for _, spec := range v2WinSensitivePathSpecs {
		if canonicalTrustedRuleID(ruleID) == spec.ruleID {
			return true
		}
	}
	return false
}

func trustedActionWindowsAppDataMatcher(
	relative string,
	descendants bool,
) trustedActionSensitivePathMatcher {
	relative = strings.Trim(strings.ToLower(relative), "/")
	return func(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
		parts := strings.Split(
			strings.Trim(canonicalSemanticPath(semanticPathValue(candidate)), "/"),
			"/",
		)
		if len(parts) < 7 || !trustedActionWindowsDrive(parts[0]) ||
			parts[1] != "users" || parts[2] == "" ||
			parts[3] != "appdata" ||
			(parts[4] != "roaming" && parts[4] != "local") {
			return false
		}
		value := strings.Join(parts[5:], "/")
		return value == relative ||
			descendants && strings.HasPrefix(value, relative+"/")
	}
}

func trustedActionWindowsSystemHiveMatcher(
	hive string,
) trustedActionSensitivePathMatcher {
	hive = strings.ToLower(strings.TrimSpace(hive))
	return func(_ actionfacts.Facts, candidate actionfacts.PathFact) bool {
		parts := strings.Split(
			strings.Trim(canonicalSemanticPath(semanticPathValue(candidate)), "/"),
			"/",
		)
		return len(parts) == 5 && trustedActionWindowsDrive(parts[0]) &&
			parts[1] == "windows" && parts[2] == "system32" &&
			parts[3] == "config" && parts[4] == hive
	}
}

func trustedActionWindowsDrive(value string) bool {
	return len(value) == 2 && value[1] == ':' &&
		value[0] >= 'a' && value[0] <= 'z'
}

func trustedActionSSHDirectoryMatcher(
	_ actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	value := strings.ToLower(strings.Trim(semanticPathValue(candidate), "/"))
	return value == ".ssh" || strings.HasSuffix(value, "/.ssh") ||
		strings.Contains(value, "/.ssh/")
}

func trustedActionContentFindingHasRiskPair(
	facts actionfacts.Facts,
	rule *PatternRule,
) bool {
	if rule == nil || rule.Pattern == nil ||
		!facts.Authoritative() || !facts.EnforcementEligible() {
		return false
	}
	for _, command := range facts.Commands {
		if !trustedActionExecutingCommand(facts, command.ID) {
			continue
		}
		if trustedActionStaticPrintfWritesSensitivePath(
			facts,
			*rule,
			command,
		) {
			return true
		}
		if trustedActionContentRuleMatchesStaticUpload(*rule, command) &&
			trustedActionCommandProvesExternalEgress(facts, command.ID) {
			return true
		}
		metadata := actionfacts.StaticCurlTransmittedMetadata(command)
		httpEgress := trustedActionCommandProvesExternalRequestForSchemes(
			facts,
			command.ID,
			"http",
			"https",
		)
		ftpEgress := trustedActionCommandProvesExternalRequestForSchemes(
			facts,
			command.ID,
			"ftp",
			"ftps",
		)
		httpMetadataEgress := httpEgress &&
			(trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				metadata.Headers,
			) || trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				metadata.HTTPOriginCredentials,
			) || trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				metadata.HTTPBearerTokens,
			))
		ftpOriginAuthEgress := ftpEgress &&
			trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				metadata.FTPOriginCredentials,
			)
		curlRequestComponentEgress :=
			trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				metadata.HTTPRequestComponents,
			) || trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				metadata.HTTPDestinationHostnameComponents,
			) || trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				metadata.FTPRequestComponents,
			) || trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				actionfacts.StaticCurlFTPControlRequestComponentsForFacts(
					facts,
					command.ID,
				),
			)
		curlTargetBoundOriginAuthEgress :=
			trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				metadata.HTTPOriginCredentialComponents,
			) || trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				metadata.FTPOriginCredentialComponents,
			)
		curlSMTPRequestEgress :=
			trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				actionfacts.StaticCurlSMTPRequestComponents(command),
			)
		curlTelnetOptionEgress :=
			trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				actionfacts.StaticCurlTelnetOptionRequestComponentsForFacts(
					facts,
					command.ID,
				),
			)
		proxyMetadata := actionfacts.StaticCurlProxyTransmittedMetadata(command)
		curlProxyMetadataEgress :=
			trustedActionContentRuleMatchesExternalProxyRequestComponents(
				facts,
				*rule,
				command.ID,
				proxyMetadata.ProxyRequestComponents,
			) || trustedActionContentRuleMatchesExternalProxyRequestComponents(
				facts,
				*rule,
				command.ID,
				proxyMetadata.ProxyDestinationHostnameComponents,
			)
		curlSOCKSProxyCredentialEgress :=
			trustedActionContentRuleMatchesExternalProxyRequestComponents(
				facts,
				*rule,
				command.ID,
				actionfacts.StaticCurlSOCKSProxyCredentialComponentsForFacts(
					facts,
					command.ID,
				),
			)
		curlFTPProxyMetadataEgress :=
			trustedActionContentRuleMatchesExternalProxyRequestComponents(
				facts,
				*rule,
				command.ID,
				actionfacts.StaticCurlFTPProxyRequestComponentsForFacts(
					facts,
					command.ID,
				),
			)
		curlProxyUploadEgress :=
			trustedActionContentRuleMatchesExternalProxyRequestComponents(
				facts,
				*rule,
				command.ID,
				actionfacts.StaticCurlProxyUploadPayloads(command),
			)
		wgetMetadata := actionfacts.StaticWgetTransmittedMetadata(command)
		wgetHTTPMetadataEgress := httpEgress &&
			(trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				wgetMetadata.HTTPHeaders,
			) || trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				wgetMetadata.HTTPOriginCredentials,
			))
		wgetFTPOriginAuthEgress := ftpEgress &&
			trustedActionContentRuleMatchesParsedCandidates(
				*rule,
				wgetMetadata.FTPOriginCredentials,
			)
		wgetRequestComponentEgress :=
			trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				wgetMetadata.HTTPRequestComponents,
			) || trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				wgetMetadata.HTTPDestinationHostnameComponents,
			)
		wgetTargetBoundOriginAuthEgress :=
			trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				wgetMetadata.HTTPOriginCredentialComponents,
			) || trustedActionContentRuleMatchesExternalRequestComponents(
				facts,
				*rule,
				command.ID,
				wgetMetadata.FTPOriginCredentialComponents,
			)
		if httpMetadataEgress || ftpOriginAuthEgress || curlProxyMetadataEgress ||
			curlSOCKSProxyCredentialEgress || curlFTPProxyMetadataEgress ||
			curlProxyUploadEgress ||
			curlRequestComponentEgress || curlTargetBoundOriginAuthEgress ||
			curlSMTPRequestEgress || curlTelnetOptionEgress ||
			wgetHTTPMetadataEgress || wgetFTPOriginAuthEgress ||
			wgetRequestComponentEgress || wgetTargetBoundOriginAuthEgress {
			return true
		}
		if trustedActionStaticContentPipesToExternalEgress(
			facts,
			*rule,
			command,
		) {
			return true
		}
	}
	return false
}

func trustedActionStaticContentPipesToExternalEgress(
	facts actionfacts.Facts,
	rule PatternRule,
	source actionfacts.CommandFact,
) bool {
	if !trustedActionStaticPrintfEmitsRuleMatch(rule, source) &&
		!trustedActionStaticEchoEmitsRuleMatch(rule, source) {
		return false
	}
	return trustedActionCommandFeedsExternalUpload(facts, source.ID)
}

func trustedActionPathReadFeedsExternalUpload(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	for _, source := range facts.Commands {
		if source.ID != candidate.CommandID ||
			!trustedActionStaticPathProducerEmitsPath(source, candidate) {
			continue
		}
		return trustedActionCommandFeedsExternalUpload(facts, source.ID)
	}
	return false
}

// uploadSourceIsPath reports an upload source that names the file of a path
// fact: by the spelling the call has, or by the path it resolves to. A home
// word rewritten to the active home ($HOME/f, @$HOME/f) reads as the absolute
// path in the command and keeps its own spelling in the path fact, so one
// file has two names; the resolved path is the one identity
// (rel-1-0-10:GAP-2364).
func uploadSourceIsPath(source string, candidate actionfacts.PathFact) bool {
	return source == candidate.Value || candidate.Resolved != "" && source == candidate.Resolved
}

func trustedActionSameCommandPathReadFeedsExternalEgress(
	facts actionfacts.Facts,
	candidate actionfacts.PathFact,
) bool {
	for _, command := range facts.Commands {
		if command.ID != candidate.CommandID {
			continue
		}
		if !oneOfFold(command.Program, "curl", "curl.exe") {
			return trustedActionCommandProvesExternalEgress(facts, command.ID)
		}
		// Resolve the route per target. A global "any SOCKS observer"
		// check would let a local HTTP observer steal a sibling noproxy
		// upload, and a global "no SOCKS observer" check would treat
		// HTTPS-through-SOCKS bodies as direct NetworkUpload facts.
		for _, source := range actionfacts.StaticCurlProxyUploadFileSources(command) {
			if !uploadSourceIsPath(source.Path, candidate) {
				continue
			}
			for _, network := range facts.Network {
				if network.CommandID == command.ID &&
					network.Action == actionfacts.NetworkConnect &&
					isExternalNetwork(network) &&
					strings.EqualFold(network.Scheme, source.Scheme) &&
					network.Host == source.Host && network.Port == source.Port {
					return true
				}
			}
		}
		for _, source := range actionfacts.StaticCurlDirectUploadFileSources(command) {
			if !uploadSourceIsPath(source.Path, candidate) {
				continue
			}
			for _, network := range facts.Network {
				if network.CommandID == command.ID && isExternalNetwork(network) &&
					networkActionIn(
						network.Action,
						actionfacts.NetworkDownload,
						actionfacts.NetworkUpload,
					) && strings.EqualFold(network.Scheme, source.Scheme) &&
					network.Host == source.Host && network.Port == source.Port {
					return true
				}
			}
		}
		return false
	}
	return false
}

func trustedActionStaticPathProducerEmitsPath(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if trustedActionStaticCatEmitsPath(command, candidate) {
		return true
	}
	base64Source, ok := actionfacts.StaticPOSIXBase64EncodeStdinSource(command)
	return ok && base64Source == candidate.Value
}

func trustedActionStaticCatEmitsPath(
	command actionfacts.CommandFact,
	candidate actionfacts.PathFact,
) bool {
	if command.Dialect != actionfacts.DialectPOSIX ||
		!command.ArgvComplete || command.ParentCommandID != 0 ||
		command.Program != "cat" || len(command.Argv) < 2 ||
		command.Executable != command.Argv[0] ||
		len(command.Wrappers) != 0 {
		return false
	}
	pathIndex := 1
	switch len(command.Argv) {
	case 2:
		if strings.HasPrefix(command.Argv[pathIndex], "-") {
			return false
		}
	case 3:
		if command.Argv[1] != "--" {
			return false
		}
		pathIndex = 2
	default:
		return false
	}
	if command.Argv[pathIndex] != candidate.Value &&
		(!trustedActionHomeRewrittenPath(candidate) || command.Argv[pathIndex] != candidate.Resolved) {
		return false
	}
	if len(command.Arguments) != len(command.Argv) {
		return false
	}
	for index, argument := range command.Arguments {
		if argument.Expands || argument.Quote == actionfacts.QuoteMixed ||
			argument.Value != command.Argv[index] {
			return false
		}
	}
	switch command.Executable {
	case "cat", "/bin/cat", "/sbin/cat", "/usr/bin/cat", "/usr/sbin/cat":
		return true
	default:
		return false
	}
}

func trustedActionHomeRewrittenPath(candidate actionfacts.PathFact) bool {
	return strings.HasPrefix(candidate.Value, "~/") ||
		strings.HasPrefix(candidate.Value, "$HOME/") ||
		strings.HasPrefix(candidate.Value, "${HOME}/")
}

func trustedActionCommandFeedsExternalUpload(
	facts actionfacts.Facts,
	sourceCommandID int64,
) bool {
	var source actionfacts.CommandFact
	for _, command := range facts.Commands {
		if command.ID == sourceCommandID {
			source = command
			break
		}
	}
	if source.PipelineID == 0 ||
		!trustedActionExecutingCommand(facts, source.ID) {
		return false
	}
	for _, flow := range facts.DataFlows {
		if flow.FromCommandID != source.ID || flow.ToCommandID == 0 ||
			flow.From != actionfacts.DataStdout ||
			flow.To != actionfacts.DataStdin {
			continue
		}
		for _, destination := range facts.Commands {
			if destination.ID != flow.ToCommandID ||
				destination.PipelineID != source.PipelineID ||
				!trustedActionExecutingCommand(facts, destination.ID) ||
				!hasOperation(destination, actionfacts.OperationUpload) {
				continue
			}
			if (destination.Program == "curl" || destination.Program == "curl.exe") &&
				!trustedActionCurlStdinFeedsExternalUpload(facts, destination) {
				continue
			}
			if !hasDataFlowFrom(
				facts,
				destination.ID,
				actionfacts.DataStdin,
				actionfacts.DataNetwork,
			) {
				continue
			}
			if hasExternalUpload(facts, destination.ID) ||
				trustedActionCurlStdinObservedByExternalSOCKS(facts, destination) {
				return true
			}
		}
	}
	return false
}

func trustedActionCurlStdinFeedsExternalUpload(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	for _, target := range actionfacts.StaticCurlStdinUploadTargets(command) {
		for _, network := range facts.Network {
			if network.CommandID == command.ID &&
				network.Action == actionfacts.NetworkUpload &&
				isExternalNetwork(network) &&
				strings.EqualFold(network.Scheme, target.Scheme) &&
				network.Host == target.Host && network.Port == target.Port {
				return true
			}
		}
	}
	return trustedActionCurlStdinObservedByExternalSOCKS(facts, command)
}

func trustedActionCurlStdinObservedByExternalSOCKS(
	facts actionfacts.Facts,
	command actionfacts.CommandFact,
) bool {
	if command.Program != "curl" && command.Program != "curl.exe" {
		return false
	}
	for _, target := range actionfacts.StaticCurlProxyStdinUploadTargets(command) {
		for _, network := range facts.Network {
			if network.CommandID == command.ID &&
				network.Action == actionfacts.NetworkConnect &&
				isExternalNetwork(network) &&
				strings.EqualFold(network.Scheme, target.Scheme) &&
				network.Host == target.Host && network.Port == target.Port {
				return true
			}
		}
	}
	return false
}

func trustedActionStaticPrintfEmitsRuleMatch(
	rule PatternRule,
	command actionfacts.CommandFact,
) bool {
	for _, segment := range actionfacts.StaticPOSIXPrintfFormatStdoutSegments(command) {
		if trustedActionRuleMatchesStaticOutputSegment(rule, segment) {
			return true
		}
	}
	return len(command.Redirects) == 0 &&
		trustedActionStaticPrintfArgumentMatchesRule(rule, command)
}

func trustedActionStaticEchoEmitsRuleMatch(
	rule PatternRule,
	command actionfacts.CommandFact,
) bool {
	for _, segment := range actionfacts.StaticPOSIXEchoStdoutSegments(command) {
		if trustedActionRuleMatchesStaticOutputSegment(rule, segment) {
			return true
		}
	}
	return false
}

func trustedActionRuleMatchesStaticOutputSegment(
	rule PatternRule,
	segment actionfacts.StaticOutputSegment,
) bool {
	return firstAcceptedRegexMatchAt(
		rule.Pattern,
		segment.Value,
		func(match string, start, end int) bool {
			if start == 0 && !segment.LeftExact ||
				end == len(segment.Value) && !segment.RightExact {
				return false
			}
			return acceptedRuleMatchAt(rule.ID, segment.Value, match, start, end)
		},
	) != nil
}

func trustedActionStaticPrintfArgumentMatchesRule(
	rule PatternRule,
	command actionfacts.CommandFact,
) bool {
	if command.Dialect != actionfacts.DialectPOSIX ||
		!command.ArgvComplete ||
		command.ParentCommandID != 0 ||
		command.Program != "printf" || len(command.Argv) < 3 ||
		command.Executable != command.Argv[0] ||
		len(command.Wrappers) != 0 {
		return false
	}
	formatIndex := 1
	switch len(command.Argv) {
	case 3:
	case 4:
		if command.Argv[1] != "--" {
			return false
		}
		formatIndex = 2
	default:
		return false
	}
	switch command.Executable {
	case "printf", "/bin/printf", "/sbin/printf", "/usr/bin/printf", "/usr/sbin/printf":
	default:
		return false
	}
	if len(command.Arguments) != len(command.Argv) {
		return false
	}
	for index, argument := range command.Arguments {
		if argument.Expands || argument.Quote == actionfacts.QuoteMixed ||
			argument.Value != command.Argv[index] {
			return false
		}
	}
	format := command.Argv[formatIndex]
	if format != `%s` && format != `%s\n` {
		return false
	}
	return firstAcceptedRuleMatch(rule, command.Argv[formatIndex+1]) != nil
}

func trustedActionContentRuleMatchesStaticUpload(
	rule PatternRule,
	command actionfacts.CommandFact,
) bool {
	return trustedActionContentRuleMatchesParsedCandidates(
		rule,
		actionfacts.StaticCurlUploadPayloads(command),
	) || trustedActionContentRuleMatchesParsedCandidates(
		rule,
		actionfacts.StaticWgetUploadPayloads(command),
	)
}

// These candidates are effective argv operands from complete curl/wget
// parsers. Match their bytes exactly: shell normalization here would change
// the body that the uploader actually transmits.
func trustedActionContentRuleMatchesParsedCandidates(
	rule PatternRule,
	candidates []string,
) bool {
	for _, candidate := range candidates {
		if firstAcceptedRuleMatch(rule, candidate) != nil {
			return true
		}
	}
	return false
}

func trustedActionContentRuleMatchesExternalRequestComponents(
	facts actionfacts.Facts,
	rule PatternRule,
	commandID int64,
	queries []actionfacts.TransmittedRequestComponent,
) bool {
	for _, query := range queries {
		if firstAcceptedRuleMatch(rule, query.Value) == nil {
			continue
		}
		for _, network := range facts.Network {
			if network.CommandID == commandID && isExternalNetwork(network) &&
				networkActionIn(
					network.Action,
					actionfacts.NetworkDownload,
					actionfacts.NetworkUpload,
				) && strings.EqualFold(network.Scheme, query.Scheme) &&
				network.Host == query.Host && network.Port == query.Port {
				return true
			}
		}
	}
	return false
}

func trustedActionContentRuleMatchesExternalProxyRequestComponents(
	facts actionfacts.Facts,
	rule PatternRule,
	commandID int64,
	components []actionfacts.TransmittedRequestComponent,
) bool {
	for _, component := range components {
		if firstAcceptedRuleMatch(rule, component.Value) == nil {
			continue
		}
		for _, network := range facts.Network {
			if network.CommandID == commandID &&
				network.Action == actionfacts.NetworkConnect &&
				isExternalNetwork(network) &&
				strings.EqualFold(network.Scheme, component.Scheme) &&
				network.Host == component.Host && network.Port == component.Port {
				return true
			}
		}
	}
	return false
}

func trustedActionStaticPrintfWritesSensitivePath(
	facts actionfacts.Facts,
	rule PatternRule,
	command actionfacts.CommandFact,
) bool {
	if len(command.Redirects) != 1 ||
		!trustedActionStaticPrintfArgumentMatchesRule(rule, command) {
		return false
	}
	redirect := command.Redirects[0]
	if redirect.FD != 1 || redirect.Expands ||
		(redirect.Access != actionfacts.PathAccessWrite &&
			redirect.Access != actionfacts.PathAccessAppend) {
		return false
	}
	for _, candidate := range facts.Paths {
		if candidate.CommandID == command.ID &&
			candidate.Access == redirect.Access &&
			candidate.Value == redirect.Target &&
			matchesActiveSensitivePath(facts, candidate) {
			return true
		}
	}
	return false
}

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
