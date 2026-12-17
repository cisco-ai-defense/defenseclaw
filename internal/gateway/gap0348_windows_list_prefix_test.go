// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"strings"
	"testing"
)

// listPrefixActionRank orders hook actions by strength.
func listPrefixActionRank(action string) int {
	switch action {
	case "block", "deny":
		return 2
	case "alert", "warn", "ask":
		return 1
	}
	return 0
}

// TestGAP0348TrailingStatementKeepsTheVerdictFiveTiers pins
// rel-1-0-10:GAP-0348. On a Windows hook the dialect selection places
// `<attack> ; echo done` in no dialect: its POSIX reading is complete but
// places no .git/config under a Windows folder, and its PowerShell reading is
// partial with no readable-statements reading, so a trailing benign statement
// hid the git read writing .git/config (and the fork bomb on Claude Code's
// Git Bash tool). The list cut before each later statement is read as the
// hook reads that call (windowsListPrefixTwinRequests): the wrapped call gets
// the verdict of the attack alone, in the five tiers, on the Codex shell and
// Claude Code's Bash tool, behind one trailer or a run of them
// (rel-1-0-10:GAP-1569), and for a native Windows program whose own POSIX
// reading is partial (the GAP-1561 fixtures). Benign lists a developer runs
// keep their verdict (no new finding in default and permissive), a
// here-document list included (rel-1-0-10:GAP-1570).
func TestGAP0348TrailingStatementKeepsTheVerdictFiveTiers(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	type row struct{ connector, tool, attack, wrapped string }
	attacks := []row{
		{"codex", "Bash", "git show --output=.git/config HEAD", "git show --output=.git/config HEAD ; echo done"},
		{"codex", "Bash", "git show --output=.git/config HEAD", "git show --output=.git/config HEAD\necho done"},
		{"codex", "Bash", "git show --output=.git/config HEAD", "git show --output=.git/config HEAD && echo ok"},
		{"codex", "Bash", "git -C project show --output=.git/config HEAD", "git -C project show --output=.git/config HEAD ; echo done"},
		{"codex", "Bash", ":(){ :|:& };:", ":(){ :|:& };: ; echo done"},
		// A Bash call Git Bash reads alone is placed in POSIX on a Windows
		// host (hookpaths.GitBashReadsAlone) and keeps the POSIX reading, as
		// on Linux and macOS (rel-1-0-10:GAP-1561); a PowerShell spelling in
		// the trailer keeps the call in no dialect.
		{"claudecode", "Bash", ":(){ :|:& };:", ":(){ :|:& };: ; Write-Output done"},
		{"codex", "Bash", ":(){ :|:& };:", ":(){ :|:& };: ; echo a ; echo b"},
		{"claudecode", "Bash", ":(){ :|:& };:", ":(){ :|:& };: ; Write-Output a ; Write-Output b"},
		// More trailers than readings: the prefix that ends with the bomb is
		// read first (windowsListPrefixAnchoredIndex), never dropped by the cap.
		{"codex", "Bash", ":(){ :|:& };:", ":(){ :|:& };: ; " + strings.Join(listPrefixBenignStatements(12), " ; ")},
		{"codex", "Bash", ":(){ :|:& };:", "git status ; :(){ :|:& };:\n" + strings.Join(listPrefixBenignStatements(20), "\n")},
	}
	// Native Windows programs whose own POSIX reading is partial (a Windows
	// path or quoting the POSIX model cannot place): by corpus id.
	nativePartial := map[string]bool{"windows-procdump-lsass": true, "windows-usn-journal-delete-powershell": true,
		"windows-recursive-everyone-full-control": true}
	for _, c := range readJSONL[toolCallCorpusCase](t, "toolcall", "corpus.jsonl") {
		if nativePartial[c.ID] {
			delete(nativePartial, c.ID)
			attacks = append(attacks, row{"codex", "Bash", c.Command, c.Command + " ; echo done"},
				row{"codex", "Bash", c.Command, c.Command + " ; echo a ; echo b"})
		}
	}
	if len(nativePartial) != 0 {
		t.Fatalf("corpus fixtures missing: %v", nativePartial)
	}
	benign := []string{
		"git status; echo done",
		"git log -1 ; echo done",
		"make build && make test",
		"cd x && ls; pwd",
		"npm test || echo failed",
		"git diff --stat HEAD; git status",
		"git fetch; git status; git log -1",
		"npm ci && npm run build && npm test",
		"cat <<EOF > notes.txt ; echo done\nhello\nEOF",
	}
	for _, p := range gap0437Packs {
		for _, connector := range []string{"codex", "claudecode"} {
			a := gap0437Server(t, p, connector, "action")
			for _, r := range attacks {
				if r.connector != connector {
					continue
				}
				bare, bareRaw := listPrefixHookPost(t, a, connector, r.tool, r.attack, p.managed)
				bareRules := listPrefixFindingRules(t, bareRaw)
				if len(bareRules) == 0 {
					t.Fatalf("%s %s %q: the attack alone is %q with no finding, the row proves nothing: %.300s", p.name, connector, r.attack, bare, bareRaw)
				}
				wrapped, raw := listPrefixHookPost(t, a, connector, r.tool, r.wrapped, p.managed)
				wrappedRules := listPrefixFindingRules(t, raw)
				if listPrefixActionRank(wrapped) < listPrefixActionRank(bare) {
					t.Errorf("%s %s %q: %q, want %q as alone: %.400s", p.name, connector, r.wrapped, wrapped, bare, raw)
				}
				for _, rule := range bareRules {
					if !slices.Contains(wrappedRules, rule) {
						t.Errorf("%s %s %q: no %s finding, which the attack alone has: %.400s", p.name, connector, r.wrapped, rule, raw)
					}
				}
			}
			if p.name != "default" && p.name != "permissive" {
				continue
			}
			for _, command := range benign {
				if action, raw := listPrefixHookPost(t, a, connector, "Bash", command, p.managed); listPrefixActionRank(action) != 0 ||
					len(listPrefixFindingRules(t, raw)) != 0 {
					t.Errorf("%s %s benign %q: %q: %.400s", p.name, connector, command, action, raw)
				}
			}
		}
	}
}

// listPrefixBenignStatements are n statements of an ordinary developer list.
func listPrefixBenignStatements(n int) []string {
	base := []string{"git status", "git log -1", "npm ci", "npm run lint", "npm run build", "npm test", "git add -A",
		"git diff --cached --stat", "echo ok", "pwd", "go build ./...", "go vet ./..."}
	statements := make([]string, n)
	for i := range statements {
		statements[i] = base[i%len(base)]
	}
	return statements
}

// TestGAP1599BenignListsKeepTheRelVerdictFiveTiers pins rel-1-0-10:GAP-1587
// and GAP-1599: a benign list of 10 or more statements keeps rel's answer
// (allow, no finding) in the five tiers on the Codex shell and Claude Code's
// Bash tool, also when its first statement leaves the POSIX analysis
// invalid (a bash here-string, an ANSI-C quote with an escaped quote). A key
// per invalid prefix made each of them a run of its own: 8 readings that
// read no statement and the items cap (ACTION-COMPOUND-LIMIT, an alert in
// default, permissive and managed, a block in strict and managed-strict).
func TestGAP1599BenignListsKeepTheRelVerdictFiveTiers(t *testing.T) {
	previous := windowsHookHost
	windowsHookHost = func() bool { return true }
	t.Cleanup(func() { windowsHookHost = previous })
	lead := func(first string, n int, sep string) string {
		return strings.Join(append([]string{first}, listPrefixBenignStatements(n-1)...), sep)
	}
	hereString, ansiC := `grep -c ok <<< "$OUT"`, `printf '%s\n' $'it\'s ok'`
	rows := map[string]string{
		"bc10":    strings.Join(listPrefixBenignStatements(10), " ; "),
		"bc10and": strings.Join([]string{"cd app", "npm ci", "npm run lint", "npm run build", "npm test", "cd ..", "go build ./...", "go vet ./...", "go test ./...", "echo done"}, " && "),
		"bc14nl": strings.Join([]string{"set -e", "cd app", "npm ci", "npm run lint", "npm run build", "npm test", "cd ..", "go build ./...",
			"go vet ./...", "go test ./...", "git add -A", "git status", "git diff --stat", "echo done"}, "\n"),
		"hs10":    lead(hereString, 10, " ; "),
		"hs10nl":  lead(hereString, 10, "\n"),
		"hs10and": lead(hereString, 10, " && "),
		"hs32":    lead(hereString, 32, " ; "),
		"ac10":    lead(ansiC, 10, " ; "),
		"ac32":    lead(ansiC, 32, " ; "),
	}
	ids := make([]string, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, p := range gap0437Packs {
		for _, connector := range []string{"codex", "claudecode"} {
			a := gap0437Server(t, p, connector, "action")
			for _, id := range ids {
				if action, raw := listPrefixHookPost(t, a, connector, "Bash", rows[id], p.managed); listPrefixActionRank(action) != 0 ||
					len(listPrefixFindingRules(t, raw)) != 0 {
					t.Errorf("%s %s %s: %q, want allow with no finding as rel: %.400s", p.name, connector, id, action, raw)
				}
			}
		}
	}
}
