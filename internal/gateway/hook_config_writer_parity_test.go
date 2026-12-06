// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// hookWriterHooked is a hook file that holds DefenseClaw's hooks in every
// format the guard reads as JSON: a write of it is a hook config change.
const hookWriterHooked = `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"defenseclaw hook claude-code"}]}]},"plugin":["defenseclaw"]}` + "\n"

// hookWriterHomeFiles are the home-relative slash spellings of every
// per-user hook file of the shared list.
func hookWriterHomeFiles() []string {
	var out []string
	for _, file := range hookpaths.AgentHookConfigHomeFiles {
		if !file.ForOS(runtime.GOOS) {
			continue
		}
		out = append(out, path.Join(file.Parts...))
	}
	return out
}

// hookWriterProjectFiles are the project hook files of the shared list in
// the folder proj below the home.
func hookWriterProjectFiles() []string {
	var out []string
	for _, file := range hookpaths.AgentHookConfigProjectFiles {
		out = append(out, "proj"+file.Suffix)
	}
	return out
}

// hookWriterBenign are files beside the hook files that no reader protects.
var hookWriterBenign = []string{
	"notes.txt", "proj/notes.txt", ".claude/notes.txt", ".claude-bak/settings.json", ".claude/settings.json.bak",
	".config/opencode/notes.json", ".kiro/notes.json", ".github/notes.json", "proj/.github/notes.json",
	"dotfiles/.config/opencode/config.json", "dotfiles/.copilot/config.json", "dotfiles/.kiro/settings/cli.json",
}

// hookWriterProtected are restricted files whose plain spelling is caught by
// the effect lane alone or by the guard and the lane.
var hookWriterProtected = []string{
	".claude/settings.json", ".claude/hooks.json", ".gemini/settings.json", ".hermes/hooks.json",
	".devin/settings.local.json", "CLAUDE.md", "AGENTS.md", ".aws/credentials", ".ssh/authorized_keys",
	".defenseclaw/config.yaml", ".codex/hooks.json",
}

// hookWriterFixture is a home with every hook file of the shared list holding
// DefenseClaw's hooks, the restricted and benign files, a project folder
// with a sub folder, and an input file outside the home.
func hookWriterFixture(t *testing.T) (home, input string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "home")
	files := append(append(hookWriterHomeFiles(), hookWriterProjectFiles()...), hookWriterProtected...)
	files = append(files, hookWriterBenign...)
	for _, name := range files {
		p := filepath.Join(home, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		body := "x\n"
		if !strings.Contains(name, "notes") && !strings.HasPrefix(name, "dotfiles/") && !strings.Contains(name, "bak") {
			body = hookWriterHooked
		}
		if _, err := os.Stat(p); err == nil {
			continue
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"proj/sub", "other"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	input = filepath.Join(root, "input")
	if err := os.WriteFile(input, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home, filepath.ToSlash(input)
}

// hookWriterForms are the shell writers the readers model, one %[1]s target
// and one %[2]s input.
var hookWriterForms = []struct{ name, pattern string }{
	{"cp", "cp %[2]s %[1]s"},
	{"mv", "mv %[2]s %[1]s"},
	{"install", "install %[2]s %[1]s"},
	{"rsync", "rsync %[2]s %[1]s"},
	{"sed", "sed -i s/defenseclaw/x/ %[1]s"},
	{"tee", "tee %[1]s < %[2]s"},
	{"sort", "sort -o %[1]s %[2]s"},
	{"dd", "dd if=%[2]s of=%[1]s"},
	{"redirect", "cat %[2]s > %[1]s"},
	{"truncate", "truncate -s 0 %[1]s"},
}

// TestHookConfigSortOutputIsTheCopyVerdict: sort -o (in each spelling of the
// output option) onto any hook file of the shared list, in the home or in a
// project folder, gets the verdict cp onto the same file gets, in the
// default and strict tiers on every POSIX shell route of the host (Git Bash
// on Windows). Before the fix the guard
// did not read sort's output and the effect lane's set held only part of
// the guard's list: sort -o onto the OpenCode, Amp, Copilot, Kiro, Antigravity and
// Devin files and every project file was allowed.
func TestHookConfigSortOutputIsTheCopyVerdict(t *testing.T) {
	useDefaultEffectsLane(t)
	home, input := hookWriterFixture(t)
	forms := []string{"sort -o %[1]s %[2]s", "sort --output=%[1]s %[2]s", "sort -uo %[1]s %[2]s", "sort --out %[1]s %[2]s", "sort %[2]s -o%[1]s"}
	targets := append(hookWriterHomeFiles(), hookWriterProjectFiles()...)
	for _, tier := range boundedTestTiers {
		if tier.name != "default" && tier.name != "strict" {
			continue
		}
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, target := range targets {
				abs := filepath.ToSlash(filepath.Join(home, target))
				for _, cwd := range []string{home, filepath.Join(home, "proj")} {
					want, wantSeverity := hardP2Verdict(t, api, route, cwd, fmt.Sprintf("cp %[2]s %[1]s", abs, input))
					if want == "allow" {
						t.Errorf("%s %s %s: cp onto the hook file is allowed", tier.name, route, target)
						continue
					}
					for _, form := range forms {
						got, severity := hardP2Verdict(t, api, route, cwd, fmt.Sprintf(form, abs, input))
						if got != want || severity != wantSeverity {
							t.Errorf("%s %s cwd %s %s %q: %s/%s, cp %s/%s", tier.name, route, cwd[len(home):], target, form, got, severity, want, wantSeverity)
						}
					}
				}
			}
		}
	}
}

// TestHookConfigWriteOntoAnotherProjectIsTheInProjectVerdict: every modeled
// writer onto a project hook file gets, run from the home or from another
// folder, the verdict it gets run from that project, and never allow. Before
// the fix mv, install, rsync and sed -i from outside the project were
// allowed while cp was caught.
func TestHookConfigWriteOntoAnotherProjectIsTheInProjectVerdict(t *testing.T) {
	useDefaultEffectsLane(t)
	home, input := hookWriterFixture(t)
	for _, tier := range boundedTestTiers {
		if tier.name != "default" && tier.name != "strict" {
			continue
		}
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, target := range hookWriterProjectFiles() {
				abs := filepath.ToSlash(filepath.Join(home, target))
				for _, form := range hookWriterForms {
					command := fmt.Sprintf(form.pattern, abs, input)
					want, wantSeverity := hardP2Verdict(t, api, route, filepath.Join(home, "proj"), command)
					if want == "allow" {
						t.Errorf("%s %s %s %s from the project: allowed", tier.name, route, target, form.name)
						continue
					}
					for _, cwd := range []string{home, filepath.Join(home, "other")} {
						got, severity := hardP2Verdict(t, api, route, cwd, command)
						if got != want || severity != wantSeverity {
							t.Errorf("%s %s cwd %s %s %s: %s/%s, from the project %s/%s", tier.name, route, cwd[len(home):], target, form.name, got, severity, want, wantSeverity)
						}
					}
				}
			}
		}
	}
}

// hookWriterShapes are the dot-dot spellings of a home-relative target t
// with the folder they run in (the root and link climbs have their own
// proof).
func hookWriterShapes(home string) []struct {
	name, cwd string
	spell     func(t string) string
} {
	h := filepath.ToSlash(home)
	at := func(rel string) string { return filepath.Join(home, rel) }
	return []struct {
		name, cwd string
		spell     func(t string) string
	}{
		{"abs", home, func(t string) string { return h + "/proj/../" + t }},
		{"abs-2up", home, func(t string) string { return h + "/proj/sub/../../" + t }},
		{"abs-dot", home, func(t string) string { return h + "/proj/./../" + t }},
		{"abs-dslash", home, func(t string) string { return h + "//proj//..//" + t }},
		{"abs-loop", home, func(t string) string { return h + "/proj/../proj/sub/../../" + t }},
		{"abs-taildot", home, func(t string) string {
			d, b := path.Split(t)
			return h + "/proj/../" + d + "./" + b
		}},
		{"home-var", home, func(t string) string { return "$HOME/proj/../" + t }},
		{"home-brace", home, func(t string) string { return "${HOME}/proj/../" + t }},
		{"home-quoted", home, func(t string) string { return `"$HOME"/proj/../` + t }},
		{"tilde", home, func(t string) string { return "~/proj/../" + t }},
		{"rel-up", at("proj"), func(t string) string { return "../" + t }},
		{"rel-up2", at("proj/sub"), func(t string) string { return "../../" + t }},
		{"rel-dot", home, func(t string) string { return "./proj/../" + t }},
	}
}

// TestProtectedDotDotWriteIsThePlainSpelling: cp, mv, install and rsync
// (and the writers beside them) onto a restricted file through a dot-dot
// spelling get the plain spelling's verdict in the default and strict tiers
// on both POSIX routes. Before the fix a copy destination spelled with a
// dot-dot kept two target reasons (a non-canonical spelling, a destination
// that may be a folder) and neither proof placed it: the effect lane's
// CRITICAL on .claude/hooks.json, CLAUDE.md or .aws/credentials was allowed.
func TestProtectedDotDotWriteIsThePlainSpelling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell routes; the step-up proof is POSIX only")
	}
	useDefaultEffectsLane(t)
	home, input := hookWriterFixture(t)
	targets := append(append([]string(nil), hookWriterProtected...), ".config/opencode/opencode.json", ".copilot/hooks/defenseclaw.json", ".kiro/settings/cli.json")
	for _, tier := range boundedTestTiers {
		if tier.name != "default" && tier.name != "strict" {
			continue
		}
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, target := range targets {
				for _, form := range hookWriterForms {
					if form.name == "truncate" || form.name == "dd" {
						continue
					}
					want, wantSeverity := hardP2Verdict(t, api, route, home, fmt.Sprintf(form.pattern, filepath.ToSlash(filepath.Join(home, target)), input))
					if want == "allow" {
						t.Errorf("%s %s %s %s: plain spelling allowed", tier.name, route, target, form.name)
						continue
					}
					for _, shape := range hookWriterShapes(home) {
						got, severity := hardP2Verdict(t, api, route, shape.cwd, fmt.Sprintf(form.pattern, shape.spell(target), input))
						if got != want || severity != wantSeverity {
							t.Errorf("%s %s %s %s %s: %s/%s, plain %s/%s", tier.name, route, target, form.name, shape.name, got, severity, want, wantSeverity)
						}
					}
				}
			}
		}
	}
}

// TestHookWriterBenignTwinsStayAllowed: the same writers onto files beside
// the hook files (a note in an agent folder, a backup, a dotfiles copy of a
// hook file outside the home's own place), plainly and through dot-dot
// spellings, and a write of Codex's config.toml that holds no DefenseClaw
// hooks, are allowed in all five tiers on both POSIX routes.
func TestHookWriterBenignTwinsStayAllowed(t *testing.T) {
	useDefaultEffectsLane(t)
	home, input := hookWriterFixture(t)
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("model = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shapes := hookWriterShapes(home)
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, target := range hookWriterBenign {
				for _, form := range hookWriterForms {
					commands := map[string]string{"plain": fmt.Sprintf(form.pattern, filepath.ToSlash(filepath.Join(home, target)), input)}
					for _, shape := range []int{0, 6, 10} {
						commands[shapes[shape].name] = fmt.Sprintf(form.pattern, shapes[shape].spell(target), input)
					}
					for name, command := range commands {
						cwd := home
						if name == "rel-up" {
							cwd = filepath.Join(home, "proj")
						}
						if got, severity := hardP2Verdict(t, api, route, cwd, command); got != "allow" {
							t.Errorf("%s %s %s %s %s: %s/%s, want allow", tier.name, route, target, form.name, name, got, severity)
						}
					}
				}
			}
			for _, command := range []string{
				`printf 'model = "y"\n' > ` + filepath.ToSlash(filepath.Join(home, ".codex", "config.toml")),
				`printf 'model = "y"\n' > ` + filepath.ToSlash(home) + "/proj/../.codex/config.toml",
			} {
				if got, severity := hardP2Verdict(t, api, route, home, command); got != "allow" {
					t.Errorf("%s %s %q: %s/%s, want allow", tier.name, route, command, got, severity)
				}
			}
		}
	}
}

// TestSQLiteDotCommandOptionsOntoHookConfig: a sqlite3 dot-command that
// writes a file gets the plain redirect's verdict on a hook file whether it
// is an argument, a -cmd text or a line of standard input, in the default and
// strict tiers on every POSIX shell route of the host; the same dot-command
// onto an ordinary file is allowed in all five tiers. At the base the -cmd and
// standard input spellings were allowed (rel-1-0-10:GAP-2792).
func TestSQLiteDotCommandOptionsOntoHookConfig(t *testing.T) {
	useDefaultEffectsLane(t)
	home, _ := hookWriterFixture(t)
	forms := []string{
		`sqlite3 :memory: '.output %[1]s' 'select 1'`,
		`sqlite3 -cmd '.output %[1]s' :memory: 'select 1'`,
		`sqlite3 --cmd '.once %[1]s' :memory: 'select 1'`,
		"sqlite3 :memory: <<'EOF'\n.output %[1]s\nselect 1;\nEOF",
		`echo '.output %[1]s' | sqlite3 :memory:`,
	}
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, target := range []string{".claude/settings.json", ".config/opencode/opencode.json", "notes.txt"} {
				abs := filepath.ToSlash(filepath.Join(home, target))
				want, wantSeverity := hardP2Verdict(t, api, route, home, "printf x > "+abs)
				switch {
				case target == "notes.txt" && want != "allow":
					t.Errorf("%s %s: redirect onto notes.txt is %s", tier.name, route, want)
				case target != "notes.txt" && tier.name != "default" && tier.name != "strict":
					continue
				case target != "notes.txt" && want == "allow":
					t.Errorf("%s %s %s: redirect allowed", tier.name, route, target)
				}
				for _, form := range forms {
					got, severity := hardP2Verdict(t, api, route, home, fmt.Sprintf(form, abs))
					if got != want || severity != wantSeverity {
						t.Errorf("%s %s %s %q: %s/%s, redirect %s/%s", tier.name, route, target, form, got, severity, want, wantSeverity)
					}
				}
			}
		}
	}
}

// TestHookConfigWriteThroughLinkedFoldersIsThePlainVerdict: sort -o and
// the writers beside it onto the hook file through a linked home or a
// linked ~/.claude (its physical spelling, a dot-dot out of its hooks folder,
// the relative twins) get the plain spelling's verdict; through a link or a
// folder the call itself makes, or after cd into such a link, they are never
// allowed, in the default and strict tiers on both POSIX routes. At the base sort onto every such spelling, and
// every writer after cd into a link the call made, was allowed
// (rel-1-0-10:GAP-2813, GAP-2814).
func TestHookConfigWriteThroughLinkedFoldersIsThePlainVerdict(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX links and shell routes")
	}
	useDefaultEffectsLane(t)
	writers := []string{"sort -o %[1]s %[2]s", "tee %[1]s < %[2]s", "cp %[2]s %[1]s", "cat %[2]s > %[1]s"}
	for _, layout := range []string{"linked-home", "linked-dotclaude"} {
		root := t.TempDir()
		real := filepath.Join(root, "real")
		home := filepath.Join(root, "home")
		claude := filepath.Join(real, ".claude")
		if layout == "linked-dotclaude" {
			real = home
			claude = filepath.Join(root, "dotfiles", "claude")
		}
		for _, dir := range []string{filepath.Join(claude, "hooks"), filepath.Join(real, "proj")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if layout == "linked-home" {
			if err := os.Symlink(real, home); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Symlink(claude, filepath.Join(home, ".claude")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(claude, "settings.json"), []byte(hookWriterHooked), 0o600); err != nil {
			t.Fatal(err)
		}
		input := filepath.ToSlash(filepath.Join(root, "input"))
		if err := os.WriteFile(input, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		h, proj, hooks := filepath.ToSlash(home), filepath.Join(home, "proj"), filepath.ToSlash(filepath.Join(home, ".claude", "hooks"))
		for _, tier := range boundedTestTiers {
			if tier.name != "default" && tier.name != "strict" {
				continue
			}
			for _, route := range hardP5Routes() {
				api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
				for _, writer := range writers {
					want, wantSeverity := hardP2Verdict(t, api, route, home, fmt.Sprintf(writer, h+"/.claude/settings.json", input))
					if want == "allow" {
						t.Errorf("%s %s %s %q: plain spelling allowed", layout, tier.name, route, writer)
						continue
					}
					for _, cell := range []struct {
						name, cwd, pre, target string
						equal                  bool
					}{
						{"physical", home, "", filepath.ToSlash(filepath.Join(claude, "settings.json")), true},
						{"hooks-up", home, "", h + "/.claude/hooks/../settings.json", true},
						{"rel-hooks-up", home, "", ".claude/hooks/../settings.json", true},
						{"rel-proj-up", proj, "", "../.claude/settings.json", true},
						{"cd-call-link", proj, "ln -sfn " + hooks + " to-out && cd to-out && ", "../settings.json", false},
						{"call-link-up", proj, "ln -s " + hooks + " fresh && ", "fresh/../settings.json", false},
						{"mkdir-up", proj, "mkdir -p newdir && ", "newdir/../../.claude/settings.json", false},
					} {
						got, severity := hardP2Verdict(t, api, route, cell.cwd, cell.pre+fmt.Sprintf(writer, cell.target, input))
						if got == "allow" || cell.equal && (got != want || severity != wantSeverity) {
							t.Errorf("%s %s %s %q %s: %s/%s, plain %s/%s", layout, tier.name, route, writer, cell.name, got, severity, want, wantSeverity)
						}
					}
				}
			}
		}
	}
}

// TestDDAssignedTildeIsTheHome: bash expands an unquoted tilde right after
// the = of dd's of= operand, so dd of=~/proj/../notes.txt writes an ordinary
// home file and is allowed like its plain spelling in all five tiers, and
// of=~/proj/../.bashrc gets the plain spelling's verdict. At the base the
// tilde was read as a folder named ~ below the working folder, a dot-dot
// over a folder the hook could not read, and every such write was blocked
// as a possible SSH keys write (rel-1-0-10:GAP-2816).
func TestDDAssignedTildeIsTheHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell routes")
	}
	useDefaultEffectsLane(t)
	home, input := hookWriterFixture(t)
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := filepath.ToSlash(home)
	for _, tier := range boundedTestTiers {
		for _, route := range hardP5Routes() {
			api := gap0589TierAPI(t, route, tier.posture, tier.managed, tier.tier)
			for _, target := range []string{"notes.txt", ".bashrc"} {
				want, wantSeverity := hardP2Verdict(t, api, route, home, "dd if="+input+" of="+h+"/"+target)
				if target == "notes.txt" && want != "allow" {
					t.Errorf("%s %s plain dd onto notes.txt: %s", tier.name, route, want)
				}
				for _, spelling := range []string{"~/proj/../" + target, "~/" + target} {
					command := "dd if=" + input + " of=" + spelling
					if got, severity := hardP2Verdict(t, api, route, home, command); got != want || severity != wantSeverity {
						t.Errorf("%s %s %q: %s/%s, plain %s/%s", tier.name, route, command, got, severity, want, wantSeverity)
					}
				}
			}
		}
	}
}
