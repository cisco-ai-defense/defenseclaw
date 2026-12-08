// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

func TestGuardRebindBehindZshPrecommandModifierStaysUncertain(t *testing.T) {
	for _, source := range []string{
		`noglob trap 'slot() { :; }' DEBUG`,
		`nocorrect command builtin trap 'slot() { :; }' DEBUG`,
		`- source helper.sh`,
	} {
		if !simpleGuardScriptRebindsName(source, "slot") {
			t.Errorf("zsh precommand %q may rebind slot but was treated as inert", source)
		}
	}
	if simpleGuardScriptRebindsName(`true`, "slot") {
		t.Fatal("literal inert command was treated as a guard rebind")
	}
}

func TestGuardReadonlyScanSeesIndirectShellText(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{name: "trap action", source: `trap 'readonly slot' DEBUG`, want: true},
		{name: "builtin trap action", source: `builtin trap 'readonly slot' DEBUG`, want: true},
		{name: "zsh trap modifier", source: `noglob trap 'readonly slot' DEBUG`, want: true},
		{name: "mapfile callback", source: `mapfile -C 'readonly slot' -c 1 rows`, want: true},
		{name: "grouped mapfile callback", source: `mapfile -tC 'readonly slot' -c 1 rows`, want: true},
		{name: "later mapfile callback", source: `mapfile -C : -C 'readonly slot' -c 1 rows`, want: true},
		{name: "command mapfile callback", source: `command mapfile -C 'readonly slot' -c 1 rows`, want: true},
		{name: "alias call", source: `alias freeze='readonly slot'; freeze`, want: true},
		{name: "alias readonly prefix", source: "alias freeze=readonly\nfreeze slot", want: true},
		{name: "alias typeset prefix", source: "alias freeze='typeset -r'\nfreeze slot", want: true},
		{name: "sourced text", source: `source helper.sh`, want: true},
		{name: "command sourced text", source: `command source helper.sh`, want: true},
		{name: "zsh sourced text", source: `- source helper.sh`, want: true},
		{name: "literal unrelated readonly", source: `readonly other`, want: false},
		{name: "literal inert call", source: `true`, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, ok := shellparse.Parse(tc.source)
			if !ok {
				t.Fatalf("could not parse %q", tc.source)
			}
			if got := simpleMayBeReadonlyScript(file, nil, "slot"); got != tc.want {
				t.Errorf("readonly scan of %q = %t, want %t", tc.source, got, tc.want)
			}
		})
	}
}

// GAP-4206: an alias that supplies only the command word leaves -r or the
// readonly text to its call site, so the scan must stay uncertain.
func TestGuardReadonlyScanSeesAliasedDeclarationsWithCallSiteReadonly(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{name: "alias declare", source: "alias d=declare\nd -r slot", want: true},
		{name: "alias typeset", source: "alias d=typeset\nd -r slot", want: true},
		{name: "alias local", source: "f() { alias d=local; d -r slot; }", want: true},
		{name: "alias declare with global", source: "alias d='declare -g'\nd -r slot", want: true},
		{name: "alias eval", source: "alias e=eval\ne 'readonly slot'", want: true},
		{name: "alias eval with text", source: "alias e='eval :'\ne '; readonly slot'", want: true},
		{name: "alias of alias", source: "alias d=declare\nalias dd=d\ndd -r slot", want: true},
		{name: "alias with named operand stays inert", source: "alias d='declare other'\nd", want: false},
		{name: "alias unrelated", source: "alias ll='ls -l'\nll", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, ok := shellparse.Parse(tc.source)
			if !ok {
				t.Fatalf("could not parse %q", tc.source)
			}
			if got := simpleMayBeReadonlyScript(file, nil, "slot"); got != tc.want {
				t.Errorf("readonly scan of %q = %t, want %t", tc.source, got, tc.want)
			}
		})
	}
}
