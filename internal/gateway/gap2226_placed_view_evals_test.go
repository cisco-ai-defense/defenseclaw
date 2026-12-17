// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// gap2226PlacedViewCommands are copy-mode calls whose placed readings the
// semantic rules judge: the rd-hs-45-0 cost shape, a here-string fan, and
// calls whose placed readings block or alert (a key read, a hook-config
// write, an audit database removal, an authorized-keys append after $CMD),
// so kept results must give the same findings, allow and block alike.
func gap2226PlacedViewCommands() []string {
	lines := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	ssh, key, keys := ".s"+"sh", "id_"+"ed25519", "authorized"+"_keys"
	return []string{
		"cd .cache\nbash <<< 'true'\n" + lines(45, "cd /tmp/rk4r%d && ls\n") + "ls",
		"cd .cache\nbash <<< 'true'\n" + lines(60, "touch f%d\n") + "ls",
		"cd .cache\nbash <<< 'true'\n" + lines(8, "cd /tmp/w%d && ls\n") + "cd ../" + ssh + " && cat " + key,
		"cd .cache\nbash <<< 'true'\n" + lines(8, "touch f%d\n") + "echo '{}' > ../.claude/settings.json",
		"cd .cache\nbash <<< 'true'\n" + lines(8, "ls d%d\n") + "rm ../.defenseclaw/audit.db",
		"cd .cache\n$CMD\n" + lines(7, "cd s%d\n") + "cd ../" + ssh + "\necho k >> " + keys,
		"cd project && bash <<< 'true'\ncat ../" + ssh + "/" + key + "\nls",
		// Placed readings with a command whose effect is not proven (a
		// program by a relative path): the enforcement projection drops it,
		// so a rule's result on it can differ from the reading's.
		"cd .cache\nbash <<< 'true'\ncat ../" + ssh + "/" + key + " | ./up\nls",
		"cd .cache\n$CMD\n./prep && cat ../" + ssh + "/" + key + "\nls",
		"cd .cache\nbash <<< 'true'\nrm ../.defenseclaw/audit.db; ./after\nls",
	}
}

// TestGAP2226PlacedViewEvalsKeepEveryFinding verifies that reusing one
// guestReadingMemo across repeated and interleaved dispatches (and across
// shipped, reordered, and meet rule generations) yields the exact same
// findings as a fresh uncached evaluation for every copy-mode guest call.
func TestGAP2226PlacedViewEvalsKeepEveryFinding(t *testing.T) {
	home := "/home/alice"
	shipped := snapshotRulePackGeneration("")
	categories := slices.Clone(shipped.categories)
	slices.Reverse(categories)
	reordered, err := compileRulePackGeneration(categories)
	if err != nil {
		t.Fatal(err)
	}
	if len(reordered.semanticRules) != len(shipped.semanticRules) || reordered.semanticRules[0].rule.ID == shipped.semanticRules[0].rule.ID {
		t.Fatal("the reordered generation does not reorder the semantic rules: the generations are not told apart")
	}
	meet := meetRuleGeneration([]*compiledRulePackCategories{shipped, reordered})
	generations := []*compiledRulePackCategories{shipped, reordered, meet}
	pinned := map[*compiledRulePackCategories]context.Context{}
	for _, generation := range generations {
		pinned[generation] = withPinnedGeneration(t.Context(), &Generation{activeRules: generation,
			connectorRules: map[string]*compiledRulePackCategories{}, registeredRules: map[string]*compiledRulePackCategories{}})
	}
	judge := func(command string, memo *guestReadingMemo, generation *compiledRulePackCategories) string {
		r := trustedActionRequest{Input: actionfacts.Input{Tool: "shell", Command: command, ActiveHome: home},
			LegacyText: command, Connector: "claudecode", EnforcementCapable: true,
			SkipLocalFilesystemResolution: true, SandboxGuestCWD: home,
			generation: generation, budget: newTrustedActionBudget(false), guestMemo: memo}
		findings := dispatchTrustedAction(pinned[generation], r)
		return fmt.Sprintf("%+v", findings)
	}
	commands := gap2226PlacedViewCommands()
	judgedSome := false
	for at, command := range commands {
		want := map[*compiledRulePackCategories]string{}
		for _, generation := range generations {
			findings := judge(command, nil, generation)
			want[generation] = findings
			if strings.Contains(findings, "RuleID:") {
				judgedSome = true
			}
		}
		memo := &guestReadingMemo{}
		other := commands[(at+1)%len(commands)]
		for round, text := range []string{command, command, other, command, command, command + "\nls", command} {
			generation := generations[round%len(generations)]
			got := judge(text, memo, generation)
			if text != command {
				continue
			}
			if w := want[generation]; got != w {
				t.Fatalf("call %d round %d: findings differ with reused guestReadingMemo:\n got %s\nwant %s", at, round, got, w)
			}
		}
	}
	if !judgedSome {
		t.Fatal("the calls gave no finding: the test reads nothing")
	}
}
