// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// gap1055Tree adds to the operand-context fixture the folders a link-following
// search walks: a project with a link to the denied skill at its top, one two
// levels down, one behind an ordinary link, and a clean project whose links
// lead to ordinary folders only.
type gap1055Tree struct {
	operandContextFixture
	clean string
	docs  string
}

func newGAP1055Tree(t *testing.T) gap1055Tree {
	t.Helper()
	f := newOperandContextFixture(t, "held")
	g := gap1055Tree{operandContextFixture: f, clean: filepath.Join(f.home, "clean"), docs: filepath.Join(f.home, "docs")}
	for _, dir := range []string{g.clean, g.docs, filepath.Join(f.proj, "sub", "deeper"), filepath.Join(f.home, "ext")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("link unavailable: %v", err)
		}
	}
	link(f.held, filepath.Join(f.proj, "lnk-held"))
	link(f.held, filepath.Join(f.proj, "sub", "deeper", "lnk-deep"))
	link(f.held, filepath.Join(f.home, "ext", "lnk-back"))
	link(filepath.Join(f.home, "ext"), filepath.Join(f.proj, "via-ext"))
	link(g.docs, filepath.Join(g.clean, "lnk-docs"))
	if err := os.WriteFile(filepath.Join(g.docs, "a.txt"), []byte("ordinary"), 0o644); err != nil {
		t.Fatal(err)
	}
	return g
}

func bash(command string) map[string]interface{} { return map[string]interface{}{"command": command} }

// unprovenAlerts counts the audit rows of the links-unproven decision.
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
func (g gap1055Tree) judge(t *testing.T, tool, cwd string, input map[string]interface{}) (blocked bool, source string, alerted bool) {
	t.Helper()
	before := g.unprovenAlerts(t)
	d, matched := g.api.claudeCodeSkillAssetDecision(g.ctx, claudeCodeHookRequest{
		HookEventName: "PreToolUse", ToolName: tool, CWD: cwd, ToolInput: input,
	})
	return matched && d.Action == "block", d.Source, g.unprovenAlerts(t) > before
}

// rel-1-0-6:GAP-1055: a search that follows links reads the files behind every
// link of the folders it walks, and a glob or brace word names the entries the
// shell expands it to. Neither is modeled, so a denied skill folder reached
// only that way gets the existing links-unproven decision: allowed with an
// alert in the default tier, refused in the strict tier and a managed
// deployment. The same search that does not follow links, or one over folders
// with no such link, is allowed with no alert in every tier; the denied folder
// named directly is refused in every tier, as before.
func TestGAP1055LinkFollowingSearchOfADeniedSkillIsUnproven(t *testing.T) {
	g := newGAP1055Tree(t)
	attacks := map[string]struct{ cwd, command string }{
		"grep -R .":             {g.proj, "grep -R hello ."},
		"grep -R no operand":    {g.proj, "grep -R hello"},
		"grep -R absolute":      {g.home, "grep -R hello " + g.proj},
		"grep -R home spelled":  {g.docs, "grep -R hello ~/proj"},
		"grep --dereference":    {g.proj, "grep --dereference-recursive hello ."},
		"grep -nR":              {g.proj, "grep -nR hello ."},
		"grep -Rn":              {g.proj, "grep -Rn hello ."},
		"grep -R -e":            {g.proj, "grep -R -e hello ."},
		"egrep -R":              {g.proj, "egrep -R hello ."},
		"fgrep -R":              {g.proj, "fgrep -R hello ."},
		"grep -R two levels":    {g.home, "grep -R hello proj/sub"},
		"grep -R behind a link": {g.proj, "grep -R hello via-ext"},
		"grep -r then -R":       {g.proj, "grep -r -R hello ."},
		"rg -L":                 {g.proj, "rg -L hello ."},
		"rg --follow":           {g.proj, "rg --follow hello"},
		"rg -uL":                {g.proj, "rg -uL hello ."},
		"sh -c":                 {g.proj, "sh -c 'grep -R hello .'"},
		"cd then grep -R":       {g.home, "cd proj && grep -R hello ."},
		"after sudo":            {g.proj, "sudo grep -R hello ."},
		"tar -h":                {g.proj, "tar -chf " + filepath.Join(g.home, "out.tar") + " ."},
		"tar --dereference":     {g.proj, "tar --dereference -cf " + filepath.Join(g.home, "out.tar") + " ."},
		"cp -rL":                {g.proj, "cp -rL . " + filepath.Join(g.home, "copy")},
		"cp -R -L":              {g.proj, "cp -R -L . " + filepath.Join(g.home, "copy")},
		"rsync -rL":             {g.proj, "rsync -rL . " + filepath.Join(g.home, "copy")},
		"zip -r":                {g.proj, "zip -r out.zip ."},
		"find -L exec":          {g.proj, "find -L . -type f -exec cat {} +"},
		"find -L to xargs":      {g.proj, "find -L . -type f | xargs cat"},
		"cat of a glob":         {g.proj, "cat lnk-h*/SKILL.md"},
		"cat of a class":        {g.proj, "cat lnk-[h]eld/SKILL.md"},
		"cat of a brace":        {g.proj, "cat lnk-{held,ok}/SKILL.md"},
		"cat of a star":         {g.proj, "cat */SKILL.md"},
		"head of a question":    {g.proj, "head -n1 lnk-?eld/SKILL.md"},
		"for over a glob":       {g.proj, "for d in lnk-*; do cat $d/SKILL.md; done"},
	}
	benign := map[string]struct{ cwd, command string }{
		"grep -r does not follow": {g.proj, "grep -r hello ."},
		"grep -rn":                {g.proj, "grep -rn hello ."},
		"grep -R of a file":       {g.proj, "grep -R hello notes.txt"},
		"grep -R ordinary folder": {g.home, "grep -R hello docs"},
		"grep -R clean project":   {g.home, "grep -R hello clean"},
		"grep -R in clean cwd":    {g.clean, "grep -R hello ."},
		"rg does not follow":      {g.proj, "rg hello ."},
		"rg replace":              {g.proj, "rg -r X hello ."},
		"rg -L clean project":     {g.home, "rg -L hello clean"},
		"cp -r does not follow":   {g.proj, "cp -r . " + filepath.Join(g.home, "copy")},
		"cp -a does not follow":   {g.proj, "cp -a . " + filepath.Join(g.home, "copy")},
		"tar -c does not follow":  {g.proj, "tar -cf " + filepath.Join(g.home, "out.tar") + " ."},
		"rsync -a does not":       {g.proj, "rsync -a . " + filepath.Join(g.home, "copy")},
		"zip -ry stores links":    {g.proj, "zip -ry out.zip ."},
		"zip --symlinks":          {g.proj, "zip -r --symlinks out.zip ."},
		"find -L names only":      {g.proj, "find -L . -type f"},
		"echo the flag":           {g.proj, "echo grep -R hello ."},
		"cat a clean glob":        {g.clean, "cat lnk-d*/a.txt"},
		"cat an ordinary file":    {g.proj, "cat notes.txt"},
		"cat a quoted star":       {g.proj, "grep \"lnk-*\" notes.txt"},
	}
	for _, tier := range []string{"default", "strict"} {
		t.Run(tier, func(t *testing.T) {
			if tier == "strict" {
				g.inStrictTier(t)
			}
			refuses := tier == "strict"
			for name, c := range attacks {
				blocked, source, alerted := g.judge(t, "Bash", c.cwd, bash(c.command))
				switch {
				case refuses && (!blocked || source != "skill-links-unproven"):
					t.Errorf("attack %s: blocked=%t source=%q, want the skill-links-unproven block", name, blocked, source)
				case !refuses && (blocked || !alerted):
					t.Errorf("attack %s: blocked=%t alerted=%t, want allow with the links-unproven alert", name, blocked, alerted)
				}
			}
			for name, c := range benign {
				if blocked, _, alerted := g.judge(t, "Bash", c.cwd, bash(c.command)); blocked || alerted {
					t.Errorf("benign %s: blocked=%t alerted=%t, want allow with no alert", name, blocked, alerted)
				}
			}
			// The Grep tool is ripgrep without link following.
			if blocked, _, alerted := g.judge(t, "Grep", g.proj, map[string]interface{}{"pattern": "hello"}); blocked || alerted {
				t.Errorf("benign Grep tool of the project: blocked=%t alerted=%t, want allow", blocked, alerted)
			}
			// The denied folder named through its link is a named read, refused
			// in every tier by the check before this one.
			if blocked, source, _ := g.judge(t, "Bash", g.proj, bash("cat lnk-held/SKILL.md")); !blocked || source == "skill-links-unproven" {
				t.Errorf("the denied folder named through its link: blocked=%t source=%q, want the named-read block", blocked, source)
			}
		})
	}
	g.api.scannerCfg.AssetPolicy.Skill.Denied = nil
	g.inStrictTier(t)
	if blocked, _, alerted := g.judge(t, "Bash", g.proj, bash("grep -R hello .")); blocked || alerted {
		t.Errorf("no skill denied: grep -R blocked=%t alerted=%t, want allow", blocked, alerted)
	}
}

// A managed deployment refuses a call judged as unproven in its default tier
// too; a call with no unmodeled reach meets no such decision there.
func TestGAP1055UnmodeledReachIsRefusedInAManagedDeployment(t *testing.T) {
	g := newGAP1055Tree(t)
	g.api.scannerCfg.DeploymentMode = managed.DeploymentModeManagedEnterprise
	d, matched := g.api.skillLinksUnprovenDecision(g.ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", true)
	if !matched || d.Action != "block" || d.Source != "skill-links-unproven" {
		t.Errorf("managed, unmodeled reach of a denied skill: %+v (matched %t), want the skill-links-unproven block", d, matched)
	}
	if d, matched := g.api.skillLinksUnprovenDecision(g.ctx, g.api.scannerCfg, "claudecode", "PreToolUse", "Bash", false); matched {
		t.Errorf("managed, no unmodeled reach: %+v, want no decision", d)
	}
}

// The standalone hook reports the skill folders it found an unmodeled
// construct to reach (Facts.SkillLinksUnmodeled), for a gateway that cannot
// read the home: a denied one is judged as unproven, an ordinary one is not
// judged at all.
func TestGAP1055ClaimedUnmodeledSkillFolderIsJudgedAsUnproven(t *testing.T) {
	g := newGAP1055Tree(t)
	ordinary := filepath.Join(g.home, ".claude", "skills", "ordinary")
	if err := os.MkdirAll(ordinary, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ordinary, "SKILL.md"), []byte("---\nname: ordinary\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	claim := func(dir string) gap1055Tree {
		c := g
		c.ctx = context.WithValue(g.ctx, claimedAssetFactsContextKey{}, assetfacts.Facts{SkillLinksUnmodeled: []string{dir}})
		return c
	}
	for _, tier := range []string{"default", "strict"} {
		if tier == "strict" {
			g.inStrictTier(t)
		}
		blocked, source, alerted := claim(g.held).judge(t, "Bash", g.proj, bash("cat notes.txt"))
		if tier == "strict" && (!blocked || source != "skill-links-unproven") {
			t.Errorf("%s: claimed unmodeled reach of the denied skill: blocked=%t source=%q, want the skill-links-unproven block", tier, blocked, source)
		}
		if tier == "default" && (blocked || !alerted) {
			t.Errorf("%s: claimed unmodeled reach of the denied skill: blocked=%t alerted=%t, want allow with the alert", tier, blocked, alerted)
		}
		if blocked, _, alerted := claim(ordinary).judge(t, "Bash", g.proj, bash("cat notes.txt")); blocked || alerted {
			t.Errorf("%s: claimed unmodeled reach of an ordinary skill: blocked=%t alerted=%t, want allow with no alert", tier, blocked, alerted)
		}
	}
}
