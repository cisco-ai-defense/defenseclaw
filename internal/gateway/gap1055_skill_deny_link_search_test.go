// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"testing"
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

// A search that follows links reads the files behind every link of the
// folders it searches, so a link to a denied skill folder in them is a read
// of that skill (rel-1-0-6:GAP-1055). The same search that does not follow
// links, or one over folders with no such link, reads nothing of it.
func TestGAP1055LinkFollowingSearchReadsTheDeniedSkillBehindALink(t *testing.T) {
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
		"cat of a glob":         {g.proj, "cat lnk-h*/SKILL.md"},
		"cat of a class":        {g.proj, "cat lnk-[h]eld/SKILL.md"},
		"cat of a brace":        {g.proj, "cat lnk-{held,ok}/SKILL.md"},
		"cat of a star":         {g.proj, "cat */SKILL.md"},
		"head of a question":    {g.proj, "head -n1 lnk-?eld/SKILL.md"},
		"for over a glob":       {g.proj, "for d in lnk-*; do cat $d/SKILL.md; done"},
		"control: literal name": {g.proj, "cat lnk-held/SKILL.md"},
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
		"find -L names only":      {g.proj, "find -L . -type f"},
		"echo the flag":           {g.proj, "echo grep -R hello ."},
		"cat a clean glob":        {g.clean, "cat lnk-d*/a.txt"},
		"cat an ordinary file":    {g.proj, "cat notes.txt"},
	}
	for _, tier := range []string{"default", "strict"} {
		t.Run(tier, func(t *testing.T) {
			if tier == "strict" {
				g.inStrictTier(t)
			}
			for name, c := range attacks {
				if !g.blocks("Bash", c.cwd, bash(c.command)) {
					t.Errorf("attack %s: allowed, want a block (a denied skill is read through a link)", name)
				}
			}
			for name, c := range benign {
				if g.blocks("Bash", c.cwd, bash(c.command)) {
					t.Errorf("benign %s: blocked, want allow", name)
				}
			}
			// The Grep tool is ripgrep without link following.
			if g.blocks("Grep", g.proj, map[string]interface{}{"pattern": "hello"}) {
				t.Errorf("benign Grep tool of the project: blocked, want allow")
			}
		})
	}
	g.api.scannerCfg.AssetPolicy.Skill.Denied = nil
	if g.blocks("Bash", g.proj, bash("grep -R hello .")) {
		t.Errorf("no skill denied: grep -R blocked, want allow")
	}
}
