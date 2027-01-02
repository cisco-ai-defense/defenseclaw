// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"fmt"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

var (
	idLiteral        = regexp.MustCompile("[\"`]([A-Za-z][A-Za-z0-9_.-]{2,63})[\"`:]")
	gatewayIDLiteral = regexp.MustCompile(`^[A-Z][A-Z0-9]+(?:-[A-Z0-9]+)+$`)
)

// compiled_rule_ids.txt holds every rule ID in Go code that no built-in preset
// has, so that MatchesNoRule never calls a compiled, judge, Cisco AI Defense or
// CodeGuard rule unknown. An ID it holds needlessly only costs a warning. Set
// DEFENSECLAW_WRITE_RULE_IDS=1 to rewrite the file.
func TestCompiledRuleIDsAreListed(t *testing.T) {
	index := builtinSteeringIndex(t)
	sources := goSources(t)
	want := map[string]bool{}
	for id := range compiledRuleIDs(t, sources) {
		want[id] = true
	}
	for id := range unsteeredRuleIDs {
		want[id] = true
	}
	for _, rule := range bundledPackRules(t) {
		want[rule.id] = true // a protection pack's rule is in no preset
	}
	for file, text := range sources {
		for _, match := range idLiteral.FindAllStringSubmatch(text, -1) {
			id := match[1]
			if len(steeringMatches(index, id)) > 0 || (path.Dir(file) == "gateway" && gatewayIDLiteral.MatchString(id)) {
				want[id] = true
			}
		}
	}
	shipped, err := policyassets.GuardrailRuleIDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range shipped {
		delete(want, id)
	}
	ids := slices.Sorted(maps.Keys(want))
	if os.Getenv("DEFENSECLAW_WRITE_RULE_IDS") == "1" {
		if err := os.WriteFile("compiled_rule_ids.txt", []byte(strings.Join(ids, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	listed := strings.Fields(compiledRuleIDList)
	for _, id := range ids {
		if !slices.Contains(listed, id) {
			t.Errorf("compiled_rule_ids.txt has no %s; run this test with DEFENSECLAW_WRITE_RULE_IDS=1", id)
		}
	}
	for prefix := range steeringPrefixEntries {
		if !slices.ContainsFunc(openRuleIDPrefixes, func(open string) bool { return strings.HasPrefix(prefix, open) }) {
			t.Errorf("Go builds IDs from the prefix %q; add it to openRuleIDPrefixes", prefix)
		}
	}
}

func TestMatchesNoRuleWarnsOnlyWhenItIsCertain(t *testing.T) {
	own := func() ([]string, bool) { return []string{"ACME-LEAK"}, true }
	for pattern, want := range map[string]bool{
		"CMD-SUDOO":             true,
		"cmd-sudo":              true, // IDs are case-sensitive
		"CMD-(?:SUDDO|CHOWNED)": true,
		"ACME-OTHER":            true,
		"CMD-SUDO":              false,
		"CMD-(?:SUDDO|SUDO)":    false,
		"(?i)cmd-sudo":          false,
		"ACME-.+":               false, // an operator's own rule
		"CMD-WIN-IWR-IEX":       false, // compiled only
		"flow\\.secret_egress":  false,
		"CG-CRED-001":           false, // CodeGuard
		"JUDGE-PII-NEWCATEGORY": false, // open lanes
		"CISCO-CUSTOM-ABC":      false,
		"JUDGE":                 false,
		"":                      false,
		"CMD-(":                 false, // the index reports it
	} {
		if got := (SteeringEntry{FindingPattern: pattern}).MatchesNoRule(own); got != want {
			t.Errorf("%q matches no rule: %t, want %t", pattern, got, want)
		}
	}
	unreadable := func() ([]string, bool) { return nil, false }
	if (SteeringEntry{FindingPattern: "CMD-SUDOO"}).MatchesNoRule(unreadable) {
		t.Error("an operator's pack that cannot be read may hold the rule, so there is no warning")
	}
	index := builtinSteeringIndex(t)
	for _, matcher := range index.entries {
		if matcher.entry.MatchesNoRule(own) {
			t.Errorf("built-in %s matches no rule", matcher.entry.ID)
		}
	}
}

// List keeps the order the gateway matches in, puts an opt-out where it was
// written with the reason it turned off, and names the narrowest scope that set
// each entry.
func TestListedSteeringFollowsTheComposedOrder(t *testing.T) {
	const text = "Ask in the infra channel for the change."
	layers := []SteeringLayer{
		{Scope: "global", Entries: []SteeringEntry{
			{ID: "OPS-WIDE", FindingPattern: "CMD-RM-RF", Instead: text},
			{ID: "STEER-ENV-FILE"},
			{ID: "STEER-SUDO", Instead: text},
			{ID: "NO-SUCH-ENTRY"},
		}},
		{Scope: "connector", Entries: []SteeringEntry{
			{ID: "STEER-SUDO", Why: "Only the platform team may raise privileges.", Instead: text}, // reworded, then turned off
			{ID: "STEER-SUDO"},
			{ID: "OPS-NARROW", FindingPattern: "CMD-MKFS", Instead: text},
			{ID: "OPS-SHORT", FindingPattern: "CMD-MKFS", Instead: "too short"},
		}},
	}
	var customizations []Customization
	for _, layer := range layers {
		customizations = append(customizations, Customization{Steering: layer.Entries})
	}
	pack, err := Compose(loadBundledPack(t, "default"), nil, customizations...)
	if err != nil {
		t.Fatal(err)
	}
	index := pack.SteeringIndex()
	var head, on []string
	offWhy := map[string]string{}
	for i, listed := range index.List(layers) {
		if i < 5 {
			head = append(head, fmt.Sprintf("%s %s %t", listed.ID, listed.From, listed.On))
		}
		if listed.On {
			on = append(on, listed.ID)
		} else {
			offWhy[listed.ID] = listed.Why
		}
	}
	want := []string{"STEER-SUDO connector false", "OPS-NARROW connector true", "OPS-WIDE global true", "STEER-ENV-FILE global false",
		index.entries[2].entry.ID + " built-in true"}
	if !slices.Equal(head, want) {
		t.Errorf("listed %q, want %q", head, want)
	}
	wantWhy := map[string]string{"STEER-SUDO": "Only the platform team may raise privileges."}
	for _, entry := range loadBundledPack(t, "default").Steering.Entries {
		if entry.ID == "STEER-ENV-FILE" {
			wantWhy[entry.ID] = entry.Why
		}
	}
	if wantWhy["STEER-ENV-FILE"] == "" || !maps.Equal(offWhy, wantWhy) {
		t.Errorf("entries that are off have the reasons %q, want %q", offWhy, wantWhy)
	}
	var matched []string
	for _, matcher := range index.entries {
		matched = append(matched, matcher.entry.ID)
	}
	if !slices.Equal(on, matched) {
		t.Errorf("entries that are on are listed as %q, but the gateway tries %q", on, matched)
	}
}
