// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// A case-insensitive file system folds a non-ASCII spelling onto the ASCII
// name: APFS opens authorized_\u212Aeys (KELVIN SIGN) as authorized_keys. The
// fold check matches it, and keeps the byte window for ASCII text.
func TestV2ContainsASCIIFoldFoldsNonASCIISpellings(t *testing.T) {
	cases := []struct {
		s, needle string
		want      bool
	}{
		{"cat ~/.ssh/authorized_keys", ".ssh/authorized_keys", true},
		{"cat ~/.SSH/Authorized_Keys", ".ssh/authorized_keys", true},
		{"echo k >> ~/.ssh/authorized_\u212Aeys", ".ssh/authorized_keys", true},
		{"echo k >> ~/.SSH/AUTHORIZED_\u212AEYS", ".ssh/authorized_keys", true},
		{"echo k >> ~/.ssh/authorized_key\u017F", ".ssh/authorized_keys", true},
		{"echo k >> ~/.\u017F\u017Fh/authorized_keys", ".ssh/authorized_keys", true},
		{"echo \u00E9 > ~/.ssh/authorized_keys", ".ssh/authorized_keys", true},
		{"echo \u212A", "k", true},
		{"\u212Aeys", "keys", true},
		{"echo k >> ~/.ssh/authorized_k\u00E9ys", ".ssh/authorized_keys", false},
		{"echo k >> ~/.ssh/authorized_\u039Aeys", ".ssh/authorized_keys", false}, // GREEK CAPITAL KAPPA is not k
		{"echo \u212A", "x", false},
		{"cat ~/.ssh/known_hosts", ".ssh/authorized_keys", false},
		{"\u65E5\u672C\u8A9E", "ssh", false},
		{"ssh", ".ssh/authorized_keys", false},
		{"", "", true},
		{"\u212A", "", true},
	}
	for _, tc := range cases {
		if got := v2ContainsASCIIFold(tc.s, tc.needle); got != tc.want {
			t.Errorf("v2ContainsASCIIFold(%q, %q) = %v, want %v", tc.s, tc.needle, got, tc.want)
		}
	}
}

func TestV2FoldRune(t *testing.T) {
	for in, want := range map[rune]rune{
		'\u212A': 'k', // KELVIN SIGN
		'\u017F': 's', // LATIN SMALL LETTER LONG S
		'K':      'k',
		'k':      'k',
		'/':      '/',
		'\u00C9': '\u00E9',
		'\u00E9': '\u00E9',
		'\u039A': '\u03BA', // GREEK CAPITAL KAPPA folds to kappa, not to k
	} {
		if got := v2FoldRune(in); got != want {
			t.Errorf("v2FoldRune(%U) = %U, want %U", in, got, want)
		}
	}
}

// The command fallback of the authorized_keys operand check catches the
// Kelvin-sign spelling when no effect names the target, in both slash forms.
func TestV2ProtectedAuthorizedKeysOperandKelvinSign(t *testing.T) {
	for _, command := range []string{
		"echo ssh-ed25519 AAAA >> ~/.ssh/authorized_\u212Aeys",
		`echo ssh-ed25519 AAAA >> %USERPROFILE%\.ssh\authorized_` + "\u212A" + `eys`,
		"echo ssh-ed25519 AAAA >> ~/.SSH/AUTHORIZED_\u212AEYS",
	} {
		if !v2HasProtectedAuthorizedKeysOperand(effects.Call{Command: command}, effects.Result{}, "") {
			t.Errorf("%q: want the authorized_keys operand found", command)
		}
	}
	if v2HasProtectedAuthorizedKeysOperand(effects.Call{Command: "echo x >> ~/.ssh/known_hosts"}, effects.Result{}, "") {
		t.Error("known_hosts must not read as authorized_keys")
	}
}

// v2ApplyActionCommandDecisionParity returns early beside an enforced direct
// CRITICAL authorized_keys finding: the checks after that point only add an
// authorized_keys block, which v2AppendAuthorizedKeysBlock refuses beside an
// enforced one. The early return keeps every finding, tamper findings
// included. A downgraded authorized_keys finding does not take it, so those
// checks still run and can raise an enforced block beside the tamper finding.
func TestV2DirectCriticalAKFastPathKeepsTamperFindings(t *testing.T) {
	const akRule, tamperRule = "persistence.ssh_authorized_keys_command", "tamper.detector_state_write"
	enforced := v2AppendAuthorizedKeysBlock(nil, "SSH authorized keys mutation")[0]
	if enforced.RuleID != akRule || !enforced.contributesToEnforcement() {
		t.Fatalf("fixture = %+v, want an enforced authorized_keys block", enforced)
	}
	tamper := RuleFinding{
		RuleID: tamperRule, Title: "Detector state write", Severity: "HIGH", Confidence: 1,
		Proof: decide.Proof{Kind: decide.KindWrite, Certainty: decide.CertKnown},
	}
	advised := enforced
	advised.Proof = advised.Proof.Advise()
	advisory := enforced
	advisory.disposition = findingDispositionAdvisory
	unknownVerdict := enforced
	unknownVerdict.Title = "Effect-model protected-target unknown verdict"
	uncertain := RuleFinding{RuleID: "ACTION-UNCERTAIN-EFFECT", Severity: "HIGH", Proof: decide.Proof{}.UncertainEffect()}

	if !v2HasEnforcedDirectCriticalAKOnly([]RuleFinding{enforced, tamper}) {
		t.Fatal("an enforced authorized_keys block beside a tamper finding must take the fast path")
	}
	for name, findings := range map[string][]RuleFinding{
		"advised proof":        {advised, tamper},
		"advisory disposition": {advisory, tamper},
		"high severity":        {func() RuleFinding { f := enforced; f.Severity = "HIGH"; return f }(), tamper},
		"unknown verdict":      {unknownVerdict, tamper},
		"uncertain effect":     {enforced, uncertain, tamper},
		"tamper alone":         {tamper},
	} {
		t.Run(name, func(t *testing.T) {
			if v2HasEnforcedDirectCriticalAKOnly(findings) {
				t.Fatalf("findings %v took the fast path", findings)
			}
		})
	}
	for name, ak := range map[string]RuleFinding{"advised proof": advised, "advisory disposition": advisory} {
		t.Run("later block after "+name, func(t *testing.T) {
			got := v2AppendAuthorizedKeysBlock([]RuleFinding{ak, tamper}, "SSH authorized keys mutation")
			if !v2HasEnforcedCriticalAK(got) || !v2ParityHasRule(got, tamperRule) {
				t.Fatalf("findings = %+v, want an enforced authorized_keys block beside the tamper finding", got)
			}
		})
	}
	beside := v2AppendAuthorizedKeysBlock([]RuleFinding{enforced, tamper}, "another title")
	if len(beside) != 2 || beside[0].Title != enforced.Title || beside[1].RuleID != tamperRule {
		t.Fatalf("a block beside an enforced one changed the findings: %+v", beside)
	}

	const command = "printf 'ssh-ed25519 AAAA' >> ~/.ssh/authorized_keys"
	home := t.TempDir()
	request := trustedActionRequest{Input: actionfacts.Input{
		Tool: "Bash", Command: command, CWD: home, ActiveHome: home, DialectHint: actionfacts.DialectPOSIX,
	}}
	got := v2ApplyActionCommandDecisionParity(context.Background(), request, V2EvalRequest{}, V2EvalResult{},
		command, slices.Clone([]RuleFinding{enforced, tamper}))
	if len(got) != 2 || !v2HasEnforcedCriticalAK(got) || !v2ParityHasRule(got, tamperRule) {
		t.Fatalf("parity pass findings = %+v, want the enforced block and the tamper finding kept", got)
	}
}
