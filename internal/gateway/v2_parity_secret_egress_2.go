// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"slices"
	"strings"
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
