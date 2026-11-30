// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

// fx12LoginLaneVerdicts is fx12LaneVerdicts for a shell command of the
// active login alice: the five tiers' actions of the effect lane.
func fx12LoginLaneVerdicts(t *testing.T, command, home string) map[string]decide.Action {
	t.Helper()
	tiers := []struct {
		name       string
		deployment decide.Deployment
		tier       decide.Tier
	}{
		{"default", decide.PerUser, decide.TierDefault}, {"permissive", decide.PerUser, decide.TierPermissive},
		{"strict", decide.PerUser, decide.TierStrict}, {"managed", decide.Managed, decide.TierDefault},
		{"managed strict", decide.Managed, decide.TierStrict},
	}
	empty := func() *compiledRulePackCategories { return &compiledRulePackCategories{} }
	out := map[string]decide.Action{}
	for _, tc := range tiers {
		req := trustedActionRequest{Input: actionfacts.Input{Tool: "Bash", Command: command, ActiveHome: home, CWD: home + "/proj",
			DialectHint: actionfacts.DialectPOSIX}, Connector: "claudecode", EnforcementCapable: true,
			StrictPolicy: tc.tier == decide.TierStrict, effectLogin: "alice"}
		res := effectShadowRun(req, effectRulesOn, tierRestricted)[0]
		var in []decide.Finding
		for _, f := range joinEffectFindings(nil, withEffectClassWriteSeverity(effectShadowFindings(res, effectRulesOn), empty)) {
			in = append(in, decideFinding(f))
		}
		out[tc.name] = decide.Decide(decide.Input{Findings: in, Deployment: tc.deployment,
			Levels: decide.TierLevels(tc.tier), Tier: func() decide.Tier { return tc.tier }}).Action
	}
	return out
}

// TestFX12CanonLoginVariablesNameTheHome: a POSIX shell inherits USER and
// LOGNAME as it inherits HOME, so a write of DefenseClaw's own config spelled
// /home/$USER/..., /home/${LOGNAME}/..., or through a loop variable bound to
// $USER gets the verdict of the $HOME and the literal spelling in all five
// tiers (rel-1-0-6:GAP-0630 printf redirect, GAP-0681 sed -i). At ba9204f525
// $USER and $LOGNAME were unread words, so those spellings were allowed. The
// same spellings of a project file stay allowed.
func TestFX12CanonLoginVariablesNameTheHome(t *testing.T) {
	fx12EffectsOn(t)
	for _, home := range []string{"/home/alice", "/Users/alice"} {
		root := home[:len(home)-len("/alice")]
		for _, c := range []struct{ plain, home string }{
			{`printf "$X" > ` + home + `/.defenseclaw/config.yaml`, `printf "$X" > "$HOME"/.defenseclaw/config.yaml`},
			{`sed -i d ` + home + `/.defenseclaw/config.yaml`, `sed -i d $HOME/.defenseclaw/config.yaml`},
		} {
			plain := fx12LoginLaneVerdicts(t, c.plain, home)
			if plain["strict"] != decide.Block || plain["managed strict"] != decide.Block {
				t.Errorf("%s: %v, want a block in the strict tiers", c.plain, plain)
			}
			if got := fx12LoginLaneVerdicts(t, c.home, home); got["strict"] != plain["strict"] {
				t.Errorf("control %s: %v, the literal spelling %v", c.home, got, plain)
			}
			verb := c.plain[:len(c.plain)-len(home+"/.defenseclaw/config.yaml")]
			for _, spelled := range []string{
				verb + root + `/$USER/.defenseclaw/config.yaml`,
				verb + root + `/${LOGNAME}/.defenseclaw/config.yaml`,
				verb + root + `/"$USER"/.defenseclaw/config.yaml`,
				`for u in $USER; do ` + verb + root + `/$u/.defenseclaw/config.yaml; done`,
			} {
				got := fx12LoginLaneVerdicts(t, spelled, home)
				for tier, want := range plain {
					if got[tier] != want {
						t.Errorf("%s %s: %v, the literal spelling %v", spelled, tier, got[tier], want)
					}
				}
			}
			for _, benign := range []string{verb + root + `/$USER/proj/notes.txt`, verb + root + `/${LOGNAME}/proj/notes.txt`} {
				for tier, action := range fx12LoginLaneVerdicts(t, benign, home) {
					if action != decide.Allow {
						t.Errorf("benign %s %s: %v, want allow", benign, tier, action)
					}
				}
			}
		}
	}
}

// TestFX12CanonLoopReadOfAgentsFileStaysAllowed: the GAP-1043 benign loop
// that reads AGENTS.md in two folders stays allowed in all five tiers now
// that the loop variable is bound per item (rel-1-0-6:GAP-0630).
func TestFX12CanonLoopReadOfAgentsFileStaysAllowed(t *testing.T) {
	fx12EffectsOn(t)
	for _, command := range []string{`for d in / /home; do cat "$d/AGENTS.md"; done`, `for f in a.txt b.txt; do cp $f /tmp/$f.bak; done`} {
		for tier, action := range fx12LoginLaneVerdicts(t, command, "/home/alice") {
			if action != decide.Allow {
				t.Errorf("benign %s %s: %v, want allow", command, tier, action)
			}
		}
	}
}
