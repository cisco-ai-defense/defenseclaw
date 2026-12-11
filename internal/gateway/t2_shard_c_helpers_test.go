// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
)

// unprovenAlerts counts the audit rows of the links-unproven decision.
// Restored from retired Appendix A file gap_regressions_stateless_consolidated_09_test.go.
func (g gap1055Tree) unprovenAlerts(t *testing.T) int {
	t.Helper()
	events, err := g.api.store.ListEvents(10000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, event := range events {
		if event.Target == "skill:skill-links" {
			n++
		}
	}
	return n
}

// judge runs one call and reports whether it was refused, by which source,
// and whether it raised a links-unproven alert.
// Restored from retired Appendix A file gap_regressions_stateless_consolidated_09_test.go.
func (g gap1055Tree) judge(t *testing.T, tool, cwd string, input map[string]interface{}) (blocked bool, source string, alerted bool) {
	t.Helper()
	before := g.unprovenAlerts(t)
	d, matched := g.api.claudeCodeSkillAssetDecision(g.ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: tool, CWD: cwd, ToolInput: input,
	})
	return matched && d.Action == "block", d.Source, g.unprovenAlerts(t) > before
}

// withoutStatementBudget drops the statement-budget finding, for a test of
// another reader on a call that is also over the budget.
func withoutStatementBudget(findings []RuleFinding) []RuleFinding {
	return slices.DeleteFunc(slices.Clone(findings), func(f RuleFinding) bool {
		return f.RuleID == "ACTION-COMPOUND-LIMIT"
	})
}

// useWindowsLongPathModel makes the file system answer as the Windows API
// does: an 8.3 short name is expanded, a path asked without the
// extended-length prefix is normalized (a name loses its trailing dots and
// spaces, so it is answered as the file without them), a path asked with it is
// not, and a path under unreadable cannot be answered at all. It records the
// verbatim flag of each question.
// Restored from retired Appendix A file windows_opened_path_test.go.
func useWindowsLongPathModel(t *testing.T, unreadable string) *[]bool {
	t.Helper()
	useShortNames(t, nil)
	var asked []bool
	expandWindowsShortNames = func(path string, verbatim bool) (string, error) {
		asked = append(asked, verbatim)
		if unreadable != "" && strings.Contains(strings.ToLower(path), unreadable) {
			return path, errors.New("access is denied")
		}
		names := strings.Split(strings.ReplaceAll(path, "NETRC~1", ".netrc"), "/")
		if !verbatim {
			for index, name := range names {
				names[index] = strings.TrimRight(name, ". ")
			}
		}
		return strings.Join(names, "/"), nil
	}
	return &asked
}

// fakeEntry is a directory entry that is a folder or a file.
// Restored from retired Appendix A file windows_opened_path_test.go.
type fakeEntry struct {
	os.FileInfo
	folder bool
}

func (e fakeEntry) IsDir() bool { return e.folder }

// Temporary Shard C copy of GAP-0674 helper types/functions whose canonical
// home is Shard A (gap_regressions_stateless_consolidated_08_test.go);
// deduplicate on Shard A + Shard C merge.
type gap0674FolderForm struct{ name, path string }

// Compile-time anchor for companion build-tag helpers gap0674_winforms_*_test.go
// whose primary caller lives in gap_regressions_stateless_consolidated_08_test.go.
var _ = func(t *testing.T, dir string) (string, string) {
	for _, f := range gap0674WindowsForms(t, dir) {
		return f.name, f.path
	}
	return "", ""
}

type gap0674ChainAnswers struct {
	Caps                     bounded.CapSet
	Has, Content, Unplaced   bool
	Exact, Proof             string
	ExactOK, ProofOK         bool
	Projection, WithReadRule guardrail.ToolChainProjection
	Placed, PlacedFixtureCWD *gap0674ChainAnswers
}

func gap0674Answers(facts actionfacts.Facts, place bool) gap0674ChainAnswers {
	var a gap0674ChainAnswers
	a.Caps = facts.CredentialPathReadCaps(context.Background())
	a.Has = facts.HasCredentialPathReads()
	a.Content = credentialFileContentRead(facts)
	a.Unplaced = hasUnplacedRelativePath(facts)
	a.Exact, a.ExactOK = exactSecretReadChainDigest(facts)
	a.Proof, a.ProofOK = credentialFileReadProofDigest(facts)
	projectTrustedActionChainSteps(&a.Projection, facts, nil)
	projectTrustedActionChainSteps(&a.WithReadRule, facts, []RuleFinding{{RuleID: "PATH-ENV-FILE", Severity: "HIGH"}})
	if place {
		placed := gap0674Answers(placeSecretReadPaths(facts, "/reported/work"), false)
		fixture := gap0674Answers(placeSecretReadPaths(facts, "/reported/test/fixtures"), false)
		a.Placed, a.PlacedFixtureCWD = &placed, &fixture
	}
	return a
}
