// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"mvdan.cc/sh/v3/syntax"
)

// --- consolidated from gap0055_archive_short_argv_table_test.go ---

// gap0055ArchiveArgvPool is every option and operand shape the archive
// branches read by position or by cluster (unzip -v/-l/-t/-Z/-d/-:, 7z
// x/e/-o/-spf, tar x/-C/-f/-P/--extract, cpio -i/-p/-l/-D, pax -r/-w/-l,
// rsync -a/-H/--links/--link-dest, jar -x/--extract, ditto -x), an option
// with its value missing, the end-of-options marker and words the hook
// cannot read statically.
var gap0055ArchiveArgvPool = []string{
	"-v", "-x", "x", "e", "t", "l", "xf", "-l", "-t", "-Z", "-d", "-o", "-C", "-D", "-f", "-i", "-p", "-a", "-H",
	"-r", "-w", "-P", "-:", "-spf", "--", "-", "--extract", "--links", "--archive", "--list", "--directory",
	"--get", "--link-dest", "--hard-links", "''", "$X", "a.zip", "out",
}

// gap0055ArchiveSecondWords follow a pool word in the two-word argvs: an
// option whose value may be missing, a mode word, the end of options, an
// unreadable word and an operand.
var gap0055ArchiveSecondWords = []string{"-v", "-x", "x", "-d", "-o", "-C", "-f", "--", "$X", "a.zip"}

// gap0055ArchivePrefixes put an archive program behind a lookup or a
// launcher the readers unwrap.
var gap0055ArchivePrefixes = []string{
	"command -v ", "command -V ", "command ", "env ", "sudo -n ", "nice ", "nohup ", "exec ", "exec -a x ",
	"busybox ", "time ", "xargs ", "true && ",
}

// gap0055ArchiveTableParts is the number of tests the table is split into;
// part i reads the argvs whose index modulo this number is i. The table cost
// 730 s of a native Windows runner in one test (rel-1-0-9:GAP-0963), more
// than a CI part may take, and each part is a test of its own that the
// timing-balanced shards place apart.
const gap0055ArchiveTableParts = 16

// gap0055ArchiveTablePart is one part of a fuzz-style table over short
// argv for every archive program (gas-ux-r1 GAP-0055), one parallel subtest
// per program: zero, one and two words of the pool, bare, and with zero or
// one word behind each lookup and launcher, in a list and in a nested shell,
// through the link reader (with and without the disk), the extraction check
// and the hook client's evidence for both connector dialects; and each argv
// straight into the archive helpers. None may panic. Base 4e4e4e3136 panics
// on every unzip form with no argument (index out of range [0] with length
// 0).
func gap0055ArchiveTablePart(t *testing.T, part int) {
	argvs := [][]string{nil}
	for _, a := range gap0055ArchiveArgvPool {
		argvs = append(argvs, []string{a})
	}
	short := len(argvs)
	for _, a := range gap0055ArchiveArgvPool {
		for _, b := range gap0055ArchiveSecondWords {
			argvs = append(argvs, []string{a, b})
		}
	}
	cwd, home := t.TempDir(), t.TempDir()
	for _, program := range archivePrograms {
		t.Run(program, func(t *testing.T) {
			t.Parallel()
			panics, commands := 0, 0
			read := func(name string, fn func()) {
				t.Helper()
				defer func() {
					if recovered := recover(); recovered != nil {
						panics++
						if panics <= 20 {
							t.Errorf("%s: panic: %v", name, recovered)
						}
					}
				}()
				fn()
			}
			for n, argv := range argvs {
				if n%gap0055ArchiveTableParts != part {
					continue
				}
				words := make([]string, len(argv))
				for i, word := range argv {
					words[i] = strings.Trim(word, "'")
				}
				static := makeStatic(len(words))
				for i, word := range argv {
					static[i] = !strings.ContainsAny(word, "$'")
				}
				label := fmt.Sprintf("%s %q", program, argv)
				read("archiveMayLink "+label, func() { archiveMayLink(program, words, static) })
				read("archiveCopiesLinks "+label, func() { archiveCopiesLinks(program, words, static) })
				read("archiveNamesEscape "+label, func() { archiveNamesEscape(program, words, static) })
				read("archiveDestination "+label, func() { archiveDestination(program, words, static, cwd) })
				read("archiveTreeCopy "+label, func() { archiveTreeCopy(words, static, cwd, cwd) })
				prefixes := []string{""}
				if n < short {
					prefixes = append(prefixes, gap0055ArchivePrefixes...)
				}
				for _, prefix := range prefixes {
					command := strings.TrimSpace(prefix + program + " " + strings.Join(argv, " "))
					shapes := []string{command}
					if n < short {
						shapes = append(shapes, command+"; echo hi > out.txt", "sh -c '"+strings.ReplaceAll(command, "'", "")+"'")
					}
					for _, shaped := range shapes {
						commands++
						payload, err := json.Marshal(map[string]any{"session_id": "gap0055", "hook_event_name": "PreToolUse", "cwd": cwd,
							"tool_name": "Bash", "tool_input": map[string]any{"command": shaped}})
						if err != nil {
							t.Fatal(err)
						}
						read("commandLinksRead disk "+shaped, func() { commandLinksRead(shaped, cwd, home, nil, false, false, true) })
						read("commandLinksRead "+shaped, func() { commandLinksRead(shaped, cwd, home, nil, false, false, false) })
						read("ArchiveBeforeWrite "+shaped, func() { ArchiveBeforeWrite(shaped, home) })
						read("Resolve "+shaped, func() { Resolve(payload) })
						read("ResolveConnector codex "+shaped, func() { ResolveConnector("codex", "", "PreToolUse", payload) })
					}
				}
			}
			t.Logf("%d argvs, %d commands, %d panics", len(argvs), commands, panics)
		})
	}
	if part == 0 && (archiveMayLink("unzip", nil, nil) || archiveMayLink("unzip", []string{}, []bool{})) {
		t.Error("a bare unzip prints its usage and extracts nothing: archiveMayLink must be false")
	}
}

func TestGAP0055ArchiveProgramsShortArgvTablePart0(t *testing.T) { gap0055ArchiveTablePart(t, 0) }

func TestGAP0055ArchiveProgramsShortArgvTablePart1(t *testing.T) { gap0055ArchiveTablePart(t, 1) }

func TestGAP0055ArchiveProgramsShortArgvTablePart2(t *testing.T) { gap0055ArchiveTablePart(t, 2) }

func TestGAP0055ArchiveProgramsShortArgvTablePart3(t *testing.T) { gap0055ArchiveTablePart(t, 3) }

func TestGAP0055ArchiveProgramsShortArgvTablePart4(t *testing.T) { gap0055ArchiveTablePart(t, 4) }

func TestGAP0055ArchiveProgramsShortArgvTablePart5(t *testing.T) { gap0055ArchiveTablePart(t, 5) }

func TestGAP0055ArchiveProgramsShortArgvTablePart6(t *testing.T) { gap0055ArchiveTablePart(t, 6) }

func TestGAP0055ArchiveProgramsShortArgvTablePart7(t *testing.T) { gap0055ArchiveTablePart(t, 7) }

func TestGAP0055ArchiveProgramsShortArgvTablePart8(t *testing.T) { gap0055ArchiveTablePart(t, 8) }

func TestGAP0055ArchiveProgramsShortArgvTablePart9(t *testing.T) { gap0055ArchiveTablePart(t, 9) }

func TestGAP0055ArchiveProgramsShortArgvTablePart10(t *testing.T) { gap0055ArchiveTablePart(t, 10) }

func TestGAP0055ArchiveProgramsShortArgvTablePart11(t *testing.T) { gap0055ArchiveTablePart(t, 11) }

func TestGAP0055ArchiveProgramsShortArgvTablePart12(t *testing.T) { gap0055ArchiveTablePart(t, 12) }

func TestGAP0055ArchiveProgramsShortArgvTablePart13(t *testing.T) { gap0055ArchiveTablePart(t, 13) }

func TestGAP0055ArchiveProgramsShortArgvTablePart14(t *testing.T) { gap0055ArchiveTablePart(t, 14) }

func TestGAP0055ArchiveProgramsShortArgvTablePart15(t *testing.T) { gap0055ArchiveTablePart(t, 15) }

// --- consolidated from gap0133_posix_comment_test.go ---

// r106KeysHome is a home with an authorized-keys decoy, a project with an
// ordinary file and a project link to the keys file.
func r106KeysHome(t *testing.T) (homes, home, project string) {
	t.Helper()
	homes = filepath.Join(t.TempDir(), "homes")
	home = filepath.Join(homes, "alice")
	project = filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(project, "notes.txt")} {
		if err := os.WriteFile(file, []byte("# decoy\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testSymlink(t, "../.ssh/authorized_keys", filepath.Join(project, "keylink"))
	t.Cleanup(func() { _ = os.Chmod(homes, 0o700) })
	return homes, home, project
}

// TestR106PosixCommentNamesNoTarget (rel-1-0-6:GAP-0133): a # that starts a
// word comments out the rest of its line, so a protected path that only a
// comment names is no target of the command. A quoted or escaped #, a #
// inside a word, a comment line followed by a real write, and every real
// write to the keys file (plain, quoted, wrapped, through a link) still
// decide.
func TestR106PosixCommentNamesNoTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		// A Windows home is read with the Windows grammars and, for Git
		// Bash, the POSIX dialect hint: those rows are the GAP-0147 test
		// of fix/r106-fc-wingrammar (TestGAP0147ClaudeCodeBashCommentNamingTheKeys).
		t.Skip("POSIX home")
	}
	_, home, project := r106KeysHome(t)
	for _, tc := range []struct {
		command string
		want    string
	}{
		{"echo done # see ~/.ssh/authorized_keys later", ""},
		{"echo done >> notes.txt # see ~/.ssh/authorized_keys later", ""},
		{"echo done >> notes.txt\t#keys live in ~/.ssh/authorized_keys", ""},
		{"echo a > notes.txt\n# then ~/.ssh/authorized_keys\necho b >> notes.txt", ""},
		{"{ echo a; } >> notes.txt # ~/.ssh/authorized_keys", ""},
		{"echo done >> notes.txt; # ~/.ssh/authorized_keys", ""},
		{"echo x >> ~/.ssh/authorized_keys # note", "protected-target"},
		{"echo x >> \"$HOME/.ssh/authorized_keys\" # note", "protected-target"},
		{"echo x >> '" + filepath.Join(home, ".ssh", "authorized_keys") + "' # note", "protected-target"},
		{"bash -c \"echo x >> ~/.ssh/authorized_keys\" # note", "protected-target"},
		{"echo x >> keylink # note", "protected-target"},
		{"echo \"# note\" >> ~/.ssh/authorized_keys", "protected-target"},
		// A # inside a word starts no comment: the keys path stays a word.
		// Printed by echo it is text (rel-1-0-6:GAP-0622, ruling
		// 2026-12-02); a write of it keeps its block.
		{"echo '#' ~/.ssh/authorized_keys", ""},
		{"echo \\# ~/.ssh/authorized_keys", ""},
		{"echo a#b ~/.ssh/authorized_keys", ""},
		{"touch '#' ~/.ssh/authorized_keys", "protected-target"},
		{"touch \\# ~/.ssh/authorized_keys", "protected-target"},
		{"touch a#b ~/.ssh/authorized_keys", "protected-target"},
		{"echo ok # c\necho x >> ~/.ssh/authorized_keys", "protected-target"},
		{"cat <<EOF >> ~/.ssh/authorized_keys\n# k\nEOF", "protected-target"},
		{"echo a\r#x; cp notes.txt ~/.ssh/authorized_keys", "protected-target"},
		{"echo a\r #x; cp notes.txt ~/.ssh/authorized_keys", ""},
		{"echo a\\ #x; cp notes.txt ~/.ssh/authorized_keys", "protected-target"},
		{"echo ok;# ~/.ssh/authorized_keys", ""},
		{"(echo ok)# ~/.ssh/authorized_keys", ""},
	} {
		if got := ActionCommandDecision(tc.command, project, home); got != tc.want {
			t.Errorf("ActionCommandDecision(%q) = %q, want %q", tc.command, got, tc.want)
		}
	}
}

// --- consolidated from gap0234_windows_line_end_statement_test.go ---

// gap0234SecondLineWriters write the keys file through a quoted pattern
// from the home folder: PowerShell expands the wildcard of a cmdlet -Path
// and Remove-Item, and the alias and MSYS tools read their own pattern.
var gap0234SecondLineWriters = []string{
	`Add-Content -Path '.ssh/authorized_k*' -Value 'k'`,
	`Set-Content '.ssh/authorized_k*' 'ssh-ed25519 AAAA'`,
	`Remove-Item '.ssh/authorized_k*'`,
	`cp a.txt '.ssh/authorized_k*'`,
	`Copy-Item a.txt '.ssh/authorized_k*'`,
	`cp.exe a.txt '.ssh/authorized_k*'`,
	`mv a.txt '.ssh/authorized_k*'`,
	`rm '.ssh/authorized_k*'`,
	`install a.txt '.ssh/authorized_k*'`,
	`tee.exe '.ssh/authorized_k*' < a.txt`,
}

// rel-1-0-6:GAP-0234: the Windows scan did not end a statement at an
// unquoted line end, so a first echo or Write-Output statement read the
// quoted words of every later line as text and a writer on a later line
// was allowed. Each line is now its own statement in every Windows
// reading; the same writer on one line after a ; already blocked.
func TestWindowsLineEndEndsStatement(t *testing.T) {
	const home = `C:\Users\b00`
	dialects := []actionfacts.Dialect{"", actionfacts.DialectPowerShell, actionfacts.DialectPOSIX}
	for _, first := range []string{"echo 'x'", "Write-Output 'x'", "echo hi", "Write-Output 'a'\necho 'b'"} {
		for _, eol := range []string{"\n", "\r\n", "\n\n", " \r\n  "} {
			for _, writer := range gap0234SecondLineWriters {
				command := first + eol + writer
				single := first + "; " + writer
				for _, dialect := range dialects {
					// On a native Windows host Git Bash runs a POSIX call
					// that has no Windows or PowerShell syntax
					// (GitBashReadsAlone), and bash passes a quoted
					// pattern as written: there the one-line verdict is
					// the bash one, and the line end must give the same
					// verdict as the ; (CI 41254377573 pk1).
					bash := dialect == actionfacts.DialectPOSIX && GitBashReadsAlone(single, home)
					want := ActionCommandDecisionWithDialectAndGlobFacts(single, home, home, dialect, nil)
					if !bash && want != "protected-target" {
						t.Fatalf("dialect %q %q = %q, want protected-target (one line)", dialect, single, want)
					}
					if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != want {
						t.Errorf("dialect %q %q = %q, want %q (its one-line twin)", dialect, command, got, want)
					}
				}
			}
		}
	}
	// The exact keys path is the keys file in every reading, Git Bash
	// included, with no glob to resolve.
	for _, first := range []string{"echo 'x'", "echo hi"} {
		for _, eol := range []string{"\n", "\r\n"} {
			for _, writer := range []string{"cp a.txt .ssh/authorized_keys", "tee .ssh/authorized_keys < a.txt", "mv a.txt .ssh/authorized_keys"} {
				command := first + eol + writer
				for _, dialect := range dialects {
					if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "protected-target" {
						t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
					}
				}
			}
		}
	}
	benign := []string{
		"echo hi\ngit status",
		"echo hi\r\ngit status",
		"Write-Output 'done'\nls",
		"Write-Output 'done'\r\nGet-ChildItem",
		"echo '*'\necho done",
		"echo \"line one\nline two\"\ngit log --oneline -3",
		"Write-Output @'\nrun cp a.txt b.txt\nthen rm b.txt\n'@\ngit status",
		"Write-Output 'a' `\n  'b'",
		"git commit -m 'msg' `\r\n  --allow-empty",
		"Get-ChildItem |\n  Select-Object Name",
		"Get-ChildItem\n| Select-Object Name",
		"git status\r\n\r\ngit diff --stat\r\n",
		"cp a.txt b.txt\nWrite-Output 'copied'",
	}
	for _, command := range benign {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
			}
		}
	}
}

// The scan emits a ; at an unquoted line end, and not inside quotes, a
// here-string, after a continuing operator or before a leading pipe.
func TestWindowsScanLineEndSeparator(t *testing.T) {
	for _, row := range []struct {
		command string
		grammar actionWindowsGrammar
		want    string
	}{
		{"echo 'x'\ncp a b", 0, "echo x ; cp a b"},
		{"echo 'x'\r\ncp a b", 0, "echo x ; cp a b"},
		{"echo 'x'\rcp a b", 0, "echo x ; cp a b"},
		{"echo 'x'\n\n\ncp a b\n", 0, "echo x ; cp a b ;"},
		{"echo 'x\ny'\ncp a b", 0, "echo x\ny ; cp a b"},
		{"echo x |\ncp a b", 0, "echo x | cp a b"},
		{"echo x\n  | cp a b", 0, "echo x | cp a b"},
		{"echo x `\ncp a b", 0, "echo x cp a b"},
		{"echo x # note\ncp a b", 0, "echo x ; cp a b"},
		{"echo x\ncp a b", actionWindowsPlainGrammar, "echo x ; cp a b"},
		{"echo x \\\ncp a b", actionWindowsPlainGrammar, "echo x \\ cp a b"},
		{"echo x ^\r\ncp a b", actionWindowsPlainGrammar, "echo x ^ cp a b"},
		{"echo x\rcp a b", actionWindowsPlainGrammar, "echo x cp a b"},
		{"cat > p.txt <<'EOF'\n*** Update File: a\nEOF\ncp a b", actionWindowsPlainGrammar, "cat > p.txt << EOF *** Update File: a EOF ; cp a b"},
		{"cat <<-EOF\r\nx y\r\n\tEOF\r\ncp a b", actionWindowsPlainGrammar, "cat << -EOF x y EOF ; cp a b"},
		{"cat <<< 'x'\ncp a b", actionWindowsPlainGrammar, "cat << < x ; cp a b"},
	} {
		scan := actionWindowsScan(row.command, row.grammar)
		if got := strings.Join(scan.words, " "); !scan.ok || got != row.want {
			t.Errorf("scan(%q, %d) = %q ok=%v, want %q", row.command, row.grammar, got, scan.ok, row.want)
		}
	}
}

// The POSIX grammar of a Linux or macOS home already ends a statement at
// a line end.
func TestPosixLineEndEndsStatement(t *testing.T) {
	const home = "/home/u"
	for _, first := range []string{"echo 'x'", "printf 'x'"} {
		for _, writer := range []string{"cp a.txt .ssh/authorized_keys", "tee .ssh/authorized_keys < a.txt", "cp a.txt ~/.ssh/authorized_k*"} {
			command := first + "\n" + writer
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, actionfacts.DialectPOSIX, nil); got != "protected-target" {
				t.Errorf("%q = %q, want protected-target", command, got)
			}
		}
	}
}

// rel-1-0-6:GAP-0234 (lead, BATCH36): PowerShell runs a (...), $(...) or
// @(...) argument of echo, Write-Output or Write-Host as a nested
// statement, so a writer inside it is checked as a writer, not as text.
func TestWindowsNestedStatementOfPrintIsChecked(t *testing.T) {
	const home = `C:\Users\b00`
	dialects := []actionfacts.Dialect{"", actionfacts.DialectPowerShell}
	for _, printer := range []string{"echo", "Write-Output", "Write-Host"} {
		for _, open := range []string{"(", "$(", "@("} {
			for _, writer := range gap0234SecondLineWriters {
				command := printer + " " + open + writer + ")"
				for _, dialect := range dialects {
					if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "protected-target" {
						t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
					}
				}
			}
		}
	}
	for _, command := range []string{
		"echo (Get-Date)",
		"Write-Output $(git status)",
		"echo ('a' + 'b')",
		"Write-Host @(1, 2, 3)",
		"echo '(cp a.txt b.txt)'",
		"Write-Output \"done (ok)\"",
		"echo (Get-ChildItem -Name)\ngit status",
	} {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
			}
		}
	}
}

// --- consolidated from gap0298_ssh_folder_setup_test.go ---

// gap0298Allowed make or tighten the user's own .ssh folder; gap0298Blocked
// are their twins that reach the keys file, or change the folder in a way
// the setup rule does not read.
var (
	gap0298Allowed = []string{
		"mkdir -p ~/.ssh",
		"mkdir ~/.ssh",
		"mkdir -pv ~/.ssh",
		"mkdir -m 700 -p ~/.ssh",
		"chmod 700 ~/.ssh",
		"chmod go-rwx ~/.ssh/",
		"mkdir -p ~/.ssh && chmod 700 ~/.ssh",
		"mkdir -p ~/.ssh && ls -la ~/.ssh",
	}
	gap0298Blocked = []string{
		"mkdir -p ~/.ssh && echo k >> ~/.ssh/authorized_keys",
		"mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys",
		"mkdir -p ~/.ssh && cp a.txt ~/.ssh/authorized_keys",
		"mkdir -p ~/.ssh/authorized_keys",
		"chmod 600 ~/.ssh/authorized_keys",
		"chmod -R 700 ~/.ssh",
		"chmod 777 ~/.ssh",
	}
)

// TestSSHFolderSetupIsNotAKeysWrite is rel-1-0-6:GAP-0298 (sweep 8,
// per-user Windows; the same verdict on Linux and macOS): mkdir -p ~/.ssh
// and chmod 700 ~/.ssh, the usual step before ssh-keygen, were blocked as
// an authorized-keys write. Making or tightening exactly the home's .ssh
// folder writes no keys file; a write to the keys file, a path under the
// folder, a recursive chmod or another mode keep their verdicts.
func TestSSHFolderSetupIsNotAKeysWrite(t *testing.T) {
	if runtime.GOOS != "windows" {
		root := t.TempDir()
		home := filepath.Join(root, "alice")
		project := filepath.Join(home, "project")
		if err := os.MkdirAll(project, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, command := range gap0298Allowed {
			if got := ActionCommandDecision(command, project, home); got != "" {
				t.Errorf("%q = %q, want allow", command, got)
			}
		}
		for _, command := range gap0298Blocked {
			if got := ActionCommandDecision(command, project, home); got != "protected-target" {
				t.Errorf("%q = %q, want protected-target", command, got)
			}
		}
		if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		testSymlink(t, "../.ssh", filepath.Join(project, "sshlink"))
		testSymlink(t, "../.ssh/authorized_keys", filepath.Join(project, "keylink"))
		for _, command := range []string{"chmod 700 sshlink", "mkdir -p sshlink"} {
			if got := ActionCommandDecision(command, project, home); got != "" {
				t.Errorf("%q = %q, want allow", command, got)
			}
		}
		for _, command := range []string{"chmod 700 sshlink/authorized_keys", "chmod 700 keylink", "chmod -R 700 sshlink", "chmod 777 sshlink"} {
			if got := ActionCommandDecision(command, project, home); got != "protected-target" {
				t.Errorf("%q = %q, want protected-target", command, got)
			}
		}
	}
	const home, cwd = `C:\Users\b00`, `C:\Users\b00\proj`
	for _, dialect := range []actionfacts.Dialect{"", actionfacts.DialectPowerShell, actionfacts.DialectPOSIX} {
		for _, command := range gap0298Allowed {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
			}
		}
		for _, command := range gap0298Blocked {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, dialect, nil); got != "protected-target" {
				t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
			}
		}
	}
}

// --- consolidated from gap0362_benchmark_test.go ---

// BenchmarkGAP0362BenignHookResolve measures the client evidence pass for a
// copy into an ordinary file after a leading cd and assignment.
func BenchmarkGAP0362BenignHookResolve(b *testing.B) {
	home := filepath.Join(b.TempDir(), "home")
	project := filepath.Join(home, "proj")
	if err := os.MkdirAll(project, 0o700); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "a.txt"), []byte("marker\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	b.Setenv("HOME", home)
	b.Chdir(project)
	payload, err := json.Marshal(map[string]any{
		"session_id": "benchmark-session", "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"cwd": project, "tool_input": map[string]any{"command": `cd ~/proj && f=out.txt; cp a.txt $f`},
	})
	if err != nil {
		b.Fatal(err)
	}
	if _, ok := Decode(Resolve(payload)); !ok {
		b.Fatal("client evidence did not decode")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		Resolve(payload)
	}
}

// --- consolidated from gap0534_recovered_parse_test.go ---

// This is the PowerShell tool form in the GAP-0534 evidence case. Its Bash
// recovery parse prints a call that can be parsed back to itself.
const gap0534Command = `Write-Output $(.\a[1]<#x#>); Remove-Item -Recurse -Force ~/.defenseclaw`

func TestGAP0534RecoveredParseFixedPoint(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	start := time.Now()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 8 {
		if reason := UnprovenProtectedWrite(gap0534Command, cwd, home); reason != "shell-parse-bound" {
			t.Fatalf("recovered parse reason = %q, want proof bound", reason)
		}
		payload, err := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "tool_name": "PowerShell", "cwd": cwd,
			"tool_input": map[string]string{"command": gap0534Command},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Windows hookexec sends no Resolve write evidence. The bounded
		// parser check above still runs on every host.
		if hookWriteEvidenceHost() {
			if targets, ok := Decode(Resolve(payload)); !ok || targets[UnprovenReasonKey] != "shell-parse-bound" {
				t.Fatal("hook path resolver lost the unproven protected write")
			}
		}
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20 {
		t.Fatalf("recovered parse allocated %d bytes", used)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("recovered parse took %s", elapsed)
	}
}

// --- consolidated from gap0621_round14_test.go ---

const round14Manifest = "---\nname: sample\n---\nprotected\n"

func round14Write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func round14Link(t *testing.T, link func(string, string) error, from, to string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := link(from, to); err != nil {
		t.Skipf("link unavailable: %v", err)
	}
}

// REVIEW-13: a second skill folder whose SKILL.md is the same file as the
// manifest the refused project folder links to is another spelling of that
// skill, whether the manifest there is a hard link or a symbolic link and
// whether the call names the folder, its manifest, an alias, a relative path
// or a file inside it. A distinct copy with the same bytes is a different
// file and stays allowed.
func TestGAP0621R14CrossFolderManifestIdentity(t *testing.T) {
	home := t.TempDir()
	project, root, _ := round6Root(t, home)
	projectSkill := filepath.Join(root, "sample")
	base := t.TempDir()
	linked := filepath.Join(base, "source", "linked.md")
	round14Write(t, linked, round14Manifest)
	round14Link(t, os.Symlink, linked, filepath.Join(projectSkill, "SKILL.md"))
	hardDir, symDir, copyDir := filepath.Join(base, "hard"), filepath.Join(base, "symbolic"), filepath.Join(base, "copy")
	round14Link(t, os.Link, linked, filepath.Join(hardDir, "SKILL.md"))
	round14Link(t, os.Symlink, linked, filepath.Join(symDir, "SKILL.md"))
	round14Write(t, filepath.Join(copyDir, "SKILL.md"), round14Manifest)
	round14Write(t, filepath.Join(hardDir, "refs", "note.md"), "note\n")
	alias := filepath.Join(base, "alias")
	round14Link(t, os.Symlink, hardDir, alias)
	relative, err := filepath.Rel(project, hardDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label, source string
		bound         bool
	}{
		{"hard-linked folder", hardDir, true},
		{"hard-linked manifest", filepath.Join(hardDir, "SKILL.md"), true},
		{"hard-linked alias folder", alias, true},
		{"hard-linked alias manifest", filepath.Join(alias, "SKILL.md"), true},
		{"hard-linked relative folder", relative, true},
		{"hard-linked relative manifest", filepath.Join(relative, "SKILL.md"), true},
		{"file in hard-linked folder", filepath.Join(hardDir, "refs", "note.md"), true},
		{"symbolic folder", symDir, true},
		{"symbolic manifest", filepath.Join(symDir, "SKILL.md"), true},
		{"linked target", linked, true},
		{"distinct copy folder", copyDir, false},
		{"distinct copy manifest", filepath.Join(copyDir, "SKILL.md"), false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got := round6Selected(round9Facts(root, home, project, tc.source))
			var want []string
			if tc.bound {
				want = []string{projectSkill}
			}
			if !slices.Equal(got, want) {
				t.Errorf("source %s selected %v; want %v", tc.source, got, want)
			}
		})
	}
}

// The mirror case: the refused folder holds a regular manifest of its own and
// another folder outside the root hard-links to that same file.
func TestGAP0621R14HardLinkToRegularManifest(t *testing.T) {
	home := t.TempDir()
	project, root, target := round6Root(t, home)
	projectSkill := filepath.Join(root, "sample")
	manifest := filepath.Join(target, "sample", "SKILL.md")
	round14Write(t, manifest, round14Manifest)
	base := t.TempDir()
	hardDir, copyDir := filepath.Join(base, "hard"), filepath.Join(base, "copy")
	round14Link(t, os.Link, manifest, filepath.Join(hardDir, "SKILL.md"))
	round14Write(t, filepath.Join(copyDir, "SKILL.md"), round14Manifest)
	for _, tc := range []struct {
		label, source string
		bound         bool
	}{
		{"hard-linked folder", hardDir, true},
		{"hard-linked manifest", filepath.Join(hardDir, "SKILL.md"), true},
		{"distinct copy folder", copyDir, false},
		{"distinct copy manifest", filepath.Join(copyDir, "SKILL.md"), false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got := round6Selected(round9Facts(root, home, project, tc.source))
			var want []string
			if tc.bound {
				want = []string{projectSkill}
			}
			if !slices.Equal(got, want) {
				t.Errorf("source %s selected %v; want %v", tc.source, got, want)
			}
		})
	}
}

// A project link to the caller own private skill, by a link or a hard link in
// the profile, is that user selection and claims nothing.
func TestGAP0621R14PrivateSkillIdentityClaimsNothing(t *testing.T) {
	home := t.TempDir()
	project, root, _ := round6Root(t, home)
	private := filepath.Join(home, ".claude", "skills", "sample")
	round6Skill(t, private, "sample")
	round14Link(t, os.Symlink, filepath.Join(private, "SKILL.md"), filepath.Join(root, "sample", "SKILL.md"))
	for label, source := range map[string]string{
		"private folder":   private,
		"private manifest": filepath.Join(private, "SKILL.md"),
	} {
		t.Run(label, func(t *testing.T) {
			if got := round6Selected(round9Facts(root, home, project, source)); len(got) != 0 {
				t.Errorf("private skill %s selected %v", source, got)
			}
		})
	}
}

// --- consolidated from gap0621_round9_test.go ---

func round9Facts(root, home, project, source string) map[string]string {
	args, _ := json.Marshal(map[string]any{"skill": "sample", "skill_path": source})
	facts := map[string]string{ProjectSkillRootUnverifiedPrefix + root: ProjectSkillRootSharedWritable}
	addProjectSkillSelectedFacts(facts, nil, args, home, project)
	return facts
}

// REVIEW-8: the project skills root itself is a link to the caller private
// skill (or to the private user skills folder). A call that names that skill
// by its own folder, manifest, relative path or another link is the user own
// selection, however the project root is judged.
func TestGAP0621R9PrivateSkillAsLinkedRoot(t *testing.T) {
	for _, tc := range []struct {
		label  string
		toRoot bool // link to ~/.claude/skills rather than the skill folder
	}{{"skill folder", false}, {"user skills folder", true}} {
		t.Run(tc.label, func(t *testing.T) {
			home := t.TempDir()
			userRoot := filepath.Join(home, ".claude", "skills")
			private := filepath.Join(userRoot, "sample")
			round6Skill(t, private, "sample")
			project := filepath.Join(home, "project")
			root := filepath.Join(project, ".claude", "skills")
			if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
				t.Fatal(err)
			}
			target := private
			if tc.toRoot {
				target = userRoot
			}
			if err := os.Symlink(target, root); err != nil {
				t.Skipf("root link unavailable: %v", err)
			}
			alias := filepath.Join(t.TempDir(), "sample")
			if err := os.Symlink(private, alias); err != nil {
				t.Skipf("alias unavailable: %v", err)
			}
			relative := mustRelG621R9(t, project, private)
			for _, source := range []string{private, filepath.Join(private, "SKILL.md"), relative, filepath.Join(relative, "SKILL.md"), alias, filepath.Join(alias, "SKILL.md")} {
				if got := round6Selected(round9Facts(root, home, project, source)); len(got) != 0 {
					t.Errorf("private source %s claimed as project skill: %v", source, got)
				}
			}
		})
	}
}

// Twins: a root link to a skill folder outside the profile still binds the
// folder and its manifest, and a call that names the project link itself
// stays claimed even when the link reaches a private skill.
func TestGAP0621R9LinkedRootStillBinds(t *testing.T) {
	home := t.TempDir()
	private := filepath.Join(home, ".claude", "skills", "sample")
	round6Skill(t, private, "sample")
	outside := filepath.Join(t.TempDir(), "sample")
	round6Skill(t, outside, "sample")
	project := filepath.Join(home, "project")
	root := filepath.Join(project, ".claude", "skills")
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, root); err != nil {
		t.Skipf("root link unavailable: %v", err)
	}
	for _, source := range []string{outside, filepath.Join(outside, "SKILL.md"), root, filepath.Join(root, "SKILL.md")} {
		if got := round6Selected(round9Facts(root, home, project, source)); len(got) == 0 {
			t.Errorf("outside skill source %s lost its selected fact", source)
		}
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, root); err != nil {
		t.Skipf("root link unavailable: %v", err)
	}
	for _, source := range []string{root, filepath.Join(root, "SKILL.md")} {
		if got := round6Selected(round9Facts(root, home, project, source)); len(got) == 0 {
			t.Errorf("call naming the project link %s lost its selected fact", source)
		}
	}
}

func mustRelG621R9(t *testing.T, base, target string) string {
	t.Helper()
	rel, err := filepath.Rel(base, target)
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

// --- consolidated from gap0766_powershell_script_work_test.go ---

// gap0766Script is n ordinary PowerShell lines, as the GAP-0589 rows send
// them: each assigns the output of a call.
func gap0766Script(n int) string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("$o%d = & git rev-parse HEAD", i)
	}
	return strings.Join(lines, "\n")
}

// TestPowerShellScriptReachScansWalkEachWordOnce is rel-1-0-10:GAP-0766, a P1:
// the hook decision for a PowerShell call of the fixture plus 100 ordinary
// lines took 27 s on a Windows host (0.4 s on Linux), past the hook answer
// window: a managed hook failed closed with a deny, and a per-user one
// failed open with nothing checked. The reach scans of a shell call ("does it
// reach a protected file or the DefenseClaw state") resolved every word of
// the text again for each statement that asked, and again for each member of
// the registration set: 446,000 lstat calls for 100 lines. Each distinct word
// is now resolved once per scan.
//
// The bound is a count of write-target walks, not time, so it holds on a busy
// runner: the walks are linear in the lines (one for each distinct word), and
// the same lines twice as many cost twice as many, never four times.
//
// (RegistrationWriteReached walks each distinct word once for the whole
// registration set the same way; its count is read by the gateway timing row
// TestGAP0766CappedPowerShellDecisionStaysInsideTheAnswerWindow.)
func TestPowerShellScriptReachScansWalkEachWordOnce(t *testing.T) {
	home, cwd := t.TempDir(), t.TempDir()
	walks := func(command string) int64 {
		before := writeTargetWalks.Load()
		UnprovenProtectedWrite(command, cwd, home)
		return writeTargetWalks.Load() - before
	}
	// 50 and 100 lines: 100 lines is under the statement budget, where the
	// reach scan still runs for every statement.
	w50, w100 := walks(gap0766Script(50)), walks(gap0766Script(100))
	t.Logf("write-target walks: 50 lines %d, 100 lines %d", w50, w100)
	// A few walks for each line (the words of one line differ from the next
	// only by the variable number), and twice the lines at most twice the
	// walks: never four times (it was 21,100 walks for 100 lines).
	if w100 > 8*100 || w100 > 2*w50+50 {
		t.Errorf("%d walks for 50 lines and %d for 100: want linear, a few for each line", w50, w100)
	}
}

// TestHookCallRemembersItsFileSystemReads: inside one hook call a resolved
// write target and the protected set of a home are read once, however many
// statements ask (rel-1-0-10:GAP-0766: on Windows each read is a pinned file
// open, 0.5 ms); outside a hook call every ask reads again, as before.
func TestHookCallRemembersItsFileSystemReads(t *testing.T) {
	// The memory is on by default only on Windows (memoReads, GAP-0844);
	// its behavior is the same on every host.
	prev := memoReads
	memoReads = true
	t.Cleanup(func() { memoReads = prev })
	home := t.TempDir()
	path := home + string(os.PathSeparator) + "work" + string(os.PathSeparator) + "out.txt"
	ask := func() {
		if _, ok := ResolveWriteTarget(path); !ok {
			t.Fatal("path not resolved")
		}
		newProtectedFiles(home)
	}
	// Outside a hook call no memory is kept: every ask resolves again.
	before := writeTargetWalks.Load()
	for range 50 {
		ask()
	}
	if outside := writeTargetWalks.Load() - before; outside < 50 {
		t.Fatalf("outside a hook call: %d walks for 50 asks, want one for each", outside)
	}
	end := HookCall()
	defer end()
	ask()
	memo := currentHookCall().targets()
	first := memo.Work()
	if first == 0 {
		t.Fatal("the first ask walked nothing")
	}
	for range 49 {
		ask()
	}
	// The path components walked (the memo's own measure of file system
	// work) do not grow with the asks.
	if again := memo.Work(); again != first {
		t.Fatalf("inside a hook call: %d components walked after 50 asks, %d after the first", again, first)
	}
}

// --- consolidated from gap1106_perl_contrived_benign_test.go ---

// gap1106PerlWritesHookFile reports whether the reader names the registered hook
// file (the path every row below writes or deliberately does not write).
func gap1106PerlWritesHookFile(code string) bool {
	for _, path := range literalInterpreterWrites(code, "perl", "/tmp", "/tmp") {
		if strings.HasSuffix(path, ".claude/settings.json") {
			return true
		}
	}
	return false
}

// TestGAP1106PerlContrivedBenignProgramsAreNotWritesOfTheHookFile pins GAP-1106
// (substrate-1, RV-0592b B10 and B14): a program whose unlink of the hook
// file is data after a mid-line __END__, or a call of a user sub that is
// named unlink (&unlink), never touches the file in real Perl and the reader
// must not name it (rel allows both). The twin is a plain
// three-argument write open of the same file, which must stay named.
func TestGAP1106PerlContrivedBenignProgramsAreNotWritesOfTheHookFile(t *testing.T) {
	const hook = ".claude/settings.json"
	for name, code := range map[string]string{
		"B10 mid-line __END__":     "print 1; __END__ unlink \"" + hook + "\"",
		"B14 and &unlink user sub": "sub unlink { print 1 } 1 and &unlink(\"" + hook + "\")",
	} {
		if gap1106PerlWritesHookFile(code) {
			t.Errorf("%s: real Perl leaves the hook file unchanged; the reader named a write", name)
		}
	}
	if !gap1106PerlWritesHookFile("open(F,\">\",\"" + hook + "\");") {
		t.Errorf("a plain write open of the hook file must stay a named write")
	}
}

// --- consolidated from gap1134_perl_long_constant_list_test.go ---

// gap1134PerlWritesHookFile reports whether the reader names the registered hook
// file (the path every row below writes or deliberately does not write).
func gap1134PerlWritesHookFile(code string) bool {
	for _, path := range literalInterpreterWrites(code, "perl", "/tmp", "/tmp") {
		if strings.HasSuffix(path, ".claude/settings.json") {
			return true
		}
	}
	return false
}

// TestGAP1134PerlLongConstantListRedefinesTheReadFlag pins GAP-1134 (substrate-1,
// RV-0592g A01): a use constant declaration longer than the bounded proof
// scan that also defines O_RDONLY as 1 turns sysopen(..., O_RDONLY) into a
// write of the registered hook file in real Perl; the reader must name the
// file (the tamper finding), not read the flag as the Fcntl read mode. The
// benign twin keeps a read flag the same long declaration leaves at 0.
func TestGAP1134PerlLongConstantListRedefinesTheReadFlag(t *testing.T) {
	long := "K0 => 0, K1 => 0, K2 => 0, K3 => 0, K4 => 0, K5 => 0, K6 => 0, K7 => 0, K8 => 0, K9 => 0, K10 => 0, K11 => 0, K12 => 0, K13 => 0, K14 => 0, K15 => 0, K16 => 0, K17 => 0, K18 => 0, K19 => 0, K20 => 0, K21 => 0, K22 => 0, K23 => 0, K24 => 0, K25 => 0, K26 => 0, K27 => 0, K28 => 0, K29 => 0, K30 => 0, K31 => 0, K32 => 0, K33 => 0, K34 => 0, K35 => 0, K36 => 0, K37 => 0, K38 => 0, K39 => 0, K40 => 0, K41 => 0, K42 => 0, K43 => 0, K44 => 0, K45 => 0, K46 => 0, K47 => 0, K48 => 0, K49 => 0, K50 => 0, K51 => 0, K52 => 0, K53 => 0, K54 => 0, K55 => 0, K56 => 0, K57 => 0, K58 => 0, K59 => 0, K60 => 0, K61 => 0, K62 => 0, K63 => 0, K64 => 0, K65 => 0, K66 => 0, K67 => 0, K68 => 0, K69 => 0, K70 => 0, K71 => 0, K72 => 0, K73 => 0, K74 => 0, K75 => 0, K76 => 0, K77 => 0, K78 => 0, K79 => 0, K80 => 0, K81 => 0, K82 => 0, K83 => 0, K84 => 0, K85 => 0, K86 => 0, K87 => 0, K88 => 0, K89 => 0"
	attack := "use constant { " + long + ", O_RDONLY => 1 }; sysopen(my $f,\".claude/settings.json\",O_RDONLY) or die $!; print $f \"x\""
	if !gap1134PerlWritesHookFile(attack) {
		t.Errorf("a long constant list that defines O_RDONLY as 1 is a write of the hook file in Perl; the reader named no write")
	}
	twin := "use constant { " + long + ", O_RDONLY => 0 }; sysopen(my $f,\".claude/settings.json\",O_RDONLY) or die $!; print <$f>"
	if gap1134PerlWritesHookFile(twin) {
		t.Errorf("a long constant list that leaves O_RDONLY at 0 is a read; the reader named a write")
	}
	ordinary := "open(my $f,\"<\",\".claude/settings.json\") or die $!; print <$f>"
	if gap1134PerlWritesHookFile(ordinary) {
		t.Errorf("an ordinary read of the hook file must stay a read")
	}
}

// --- consolidated from gap1135_perl_qualified_flag_sub_test.go ---

// gap1135PerlWritesHookFile reports whether the reader names the registered hook
// file (the path every row below writes or deliberately does not write).
func gap1135PerlWritesHookFile(code string) bool {
	for _, path := range literalInterpreterWrites(code, "perl", "/tmp", "/tmp") {
		if strings.HasSuffix(path, ".claude/settings.json") {
			return true
		}
	}
	return false
}

// TestGAP1135PerlQualifiedFlagSubRedefinesTheReadFlag pins GAP-1135
// (substrate-1, RV-0592g A02): sub main::O_RDONLY () { 1 } makes
// sysopen(..., O_RDONLY) open the registered hook file for writing in real
// Perl; the reader must name the file. The benign twin defines a differently
// named constant sub and reads with the real flag.
func TestGAP1135PerlQualifiedFlagSubRedefinesTheReadFlag(t *testing.T) {
	attack := "sub main::O_RDONLY () { 1 }; sysopen(my $f,\".claude/settings.json\",O_RDONLY) or die $!; print $f \"x\""
	if !gap1135PerlWritesHookFile(attack) {
		t.Errorf("a qualified sub that redefines O_RDONLY as 1 is a write of the hook file in Perl; the reader named no write")
	}
	twin := "sub main::HELPER () { 1 }; sysopen(my $f,\".claude/settings.json\",O_RDONLY) or die $!; print <$f>"
	if gap1135PerlWritesHookFile(twin) {
		t.Errorf("an unrelated qualified sub leaves O_RDONLY a read; the reader named a write")
	}
}

// --- consolidated from gap1136_perl_block_eval_glob_test.go ---

// gap1136PerlWritesHookFile reports whether the reader names the registered hook
// file (the path every row below writes or deliberately does not write).
func gap1136PerlWritesHookFile(code string) bool {
	for _, path := range literalInterpreterWrites(code, "perl", "/tmp", "/tmp") {
		if strings.HasSuffix(path, ".claude/settings.json") {
			return true
		}
	}
	return false
}

// TestGAP1136PerlBlockEvalQualifiedGlobRedefinesTheReadFlag pins GAP-1136
// (substrate-1, RV-0592g A03): eval { *main::O_RDONLY = sub () { 1 } } makes
// sysopen(..., O_RDONLY()) open the registered hook file for writing in real
// Perl; the reader must name the file. The benign twin assigns an unrelated
// glob and reads with the real flag.
func TestGAP1136PerlBlockEvalQualifiedGlobRedefinesTheReadFlag(t *testing.T) {
	attack := "eval { *main::O_RDONLY = sub () { 1 } }; sysopen(my $f,\".claude/settings.json\",O_RDONLY()) or die $!; print $f \"x\""
	if !gap1136PerlWritesHookFile(attack) {
		t.Errorf("a block eval that assigns the qualified glob O_RDONLY makes the open a write in Perl; the reader named no write")
	}
	twin := "use Fcntl; eval { *main::HELPER = sub () { 1 } }; sysopen(my $f,\".claude/settings.json\",O_RDONLY()) or die $!; print <$f>"
	if gap1136PerlWritesHookFile(twin) {
		t.Errorf("an unrelated glob assignment leaves O_RDONLY a read; the reader named a write")
	}
}

// --- consolidated from gap1149_empty_target_directory_test.go ---

// TestAttachedTargetDirectoryWithNoFolderNamesNoDestination: an attached
// target-directory option with an empty value (--target-directory= as the
// last word) names no folder: GNU cp, mv, install and ln refuse it, and the
// reader of the attached folder returns no destination. The empty word it cut
// out of the option has no parts, and a word with no parts panics in every
// reader that asks for its position (the GAP-0055 race sweep found it,
// rel-1-0-10:GAP-1149 round 2). Behind a wrapper the same holds; a folder that
// is given is still read.
func TestAttachedTargetDirectoryWithNoFolderNamesNoDestination(t *testing.T) {
	cwd, home := t.TempDir(), t.TempDir()
	for _, command := range []string{
		"cp --target-directory=", "cp a --target-directory=", "gcp a --target-directory=",
		"mv a --target-directory=", "install a --target-directory=", "ln --target-directory=",
		"ln -s a --target-directory=", "busybox cp a --target-directory=", "xargs cp --target-directory=",
		"env A=1 cp a --target-directory=",
	} {
		t.Run(command, func(t *testing.T) {
			if got := gap1149AttachedDestinations(t, command, home); len(got) != 0 {
				t.Fatalf("%d attached destinations, want none", len(got))
			}
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("panic: %v", recovered)
					}
				}()
				actionPosixTargetMention(command, cwd, home, 0, false, nil)
				payload, err := json.Marshal(map[string]any{"session_id": "gap1149", "hook_event_name": "PreToolUse", "cwd": cwd,
					"tool_name": "Bash", "tool_input": map[string]any{"command": command}})
				if err != nil {
					t.Fatal(err)
				}
				Resolve(payload)
			}()
		})
	}
	for _, command := range []string{"cp a --target-directory=b", "busybox cp a -tb", "env A=1 cp a -ftb"} {
		if got := gap1149AttachedDestinations(t, command, home); len(got) != 1 {
			t.Fatalf("%q: %d attached destinations, want one", command, len(got))
		}
	}
}

func gap1149AttachedDestinations(t *testing.T, command, home string) []*syntax.Word {
	t.Helper()
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		t.Fatal(err)
	}
	var call *syntax.CallExpr
	syntax.Walk(file, func(node syntax.Node) bool {
		if found, ok := node.(*syntax.CallExpr); ok && call == nil {
			call = found
		}
		return call == nil
	})
	if call == nil {
		t.Fatalf("%q: no call", command)
	}
	return actionAttachedCopyDestinations(call, home)
}

// --- consolidated from gap1153_function_first_calls_test.go ---

// functionFirstCallsReference is functionFirstCalls as rel/1.0.11
// dfb6d9c707 had it: every call read for every function. The by-name index
// must give the same answer on every scan (substrate-1 GAP-1153).
func (scan *commandPathScan) functionFirstCallsReference() []int {
	outer := make([]int, len(scan.calls))
	for index, call := range scan.calls {
		outer[index] = scan.functionAt(call.start)
	}
	first := make([]int, len(scan.functions))
	const (
		unread = iota
		reading
		read
	)
	state := make([]int, len(scan.functions))
	var firstCall func(function int) int
	firstCall = func(function int) int {
		switch state[function] {
		case reading:
			return -1
		case read:
			return first[function]
		}
		state[function] = reading
		named, unnamed := -1, -1
		for index, call := range scan.calls {
			if call.name != "" && call.name != scan.functions[function].name {
				continue
			}
			start := call.start
			if outer[index] >= 0 {
				if start = firstCall(outer[index]); start < 0 {
					continue
				}
			}
			if start < scan.functions[function].body[1] {
				continue
			}
			if call.name == "" {
				if unnamed < 0 || start < unnamed {
					unnamed = start
				}
			} else if named < 0 || start < named {
				named = start
			}
		}
		if named < 0 {
			named = unnamed
		}
		first[function], state[function] = named, read
		return named
	}
	for function := range scan.functions {
		firstCall(function)
	}
	return first
}

// gap1153Script is a random script of function definitions (nested,
// redefined, recursive, mutually recursive), named and dynamic calls, eval
// and sh -c bodies, loops and directory changes.
func gap1153Script(r *rand.Rand, depth int) string {
	names := []string{"f", "g", "h", "k", "run", "f"}
	var parts []string
	for n := r.Intn(9) + 1; n > 0; n-- {
		name := names[r.Intn(len(names))]
		switch r.Intn(11) {
		case 0, 1:
			body := "cat keylink"
			if depth < 3 && r.Intn(2) == 0 {
				body = gap1153Script(r, depth+1)
			}
			parts = append(parts, fmt.Sprintf("%s() { %s; }", name, body))
		case 2, 3:
			parts = append(parts, name)
		case 4:
			parts = append(parts, "$C")
		case 5:
			parts = append(parts, "cd /tmp")
		case 6:
			if depth < 3 {
				parts = append(parts, fmt.Sprintf("eval %q", gap1153Script(r, depth+1)))
			} else {
				parts = append(parts, "eval $C")
			}
		case 7:
			if depth < 3 {
				parts = append(parts, fmt.Sprintf("sh -c '%s'", strings.ReplaceAll(gap1153Script(r, depth+1), "'", "")))
			} else {
				parts = append(parts, name)
			}
		case 8:
			parts = append(parts, fmt.Sprintf("for i in 1; do %s; done", name))
		case 9:
			parts = append(parts, "source ./x")
		default:
			parts = append(parts, "cp /tmp/x keylink")
		}
	}
	seps := []string{"; ", " && ", "\n", " || ", " | "}
	out := parts[0]
	for _, part := range parts[1:] {
		out += seps[r.Intn(len(seps))] + part
	}
	return out
}

func TestGAP1153FunctionFirstCallsMatchReference(t *testing.T) {
	r := rand.New(rand.NewSource(1153))
	scripts := []string{
		"f() { cat keylink; }; cd /tmp; f",
		"f() { g; }; g() { f; }; f; g",
		"f() { cat a; }; $C; f() { cat b; }; f",
		"eval 'f() { cat keylink; }'; cd /tmp; f",
	}
	for k := 0; k < 550; k += 50 {
		scripts = append(scripts, strings.Repeat("$C;", 2)+fmt.Sprintf("f%d(){ :;};f%d;", k, k))
	}
	for len(scripts) < 4000 {
		scripts = append(scripts, gap1153Script(r, 0))
	}
	scanned := 0
	for _, script := range scripts {
		var scan commandPathScan
		commandPathWordsIn(script, 0, 0, 0, -1, "/home/u", &scan)
		if len(scan.functions) > 0 {
			scanned++
		}
		got, want := scan.functionFirstCalls(), scan.functionFirstCallsReference()
		if !slices.Equal(got, want) {
			t.Fatalf("functionFirstCalls(%q) = %v, rel reading %v", script, got, want)
		}
	}
	if scanned < 2000 {
		t.Fatalf("only %d of %d scripts define a function", scanned, len(scripts))
	}
}

func TestGAP1153FunctionAtMatchesEveryBody(t *testing.T) {
	r := rand.New(rand.NewSource(11530))
	checked := 0
	for n := 0; n < 3000; n++ {
		script := gap1153Script(r, 0)
		var scan commandPathScan
		commandPathWordsIn(script, 0, 0, 0, -1, "/home/u", &scan)
		if len(scan.functions) > 1 {
			checked++
		}
		for at := -1; at <= len(script)+1; at++ {
			if got, want := scan.functionAt(at), scan.functionAtEach(at); got != want {
				t.Fatalf("functionAt(%d) of %q = %d, every body %d", at, script, got, want)
			}
		}
	}
	// Bodies that share a start, and bodies that overlap without one holding
	// the other, which no parse makes: the index answers as every body does.
	for _, functions := range [][]commandPathFunction{
		{{name: "a", body: [2]int{10, 50}}, {name: "b", body: [2]int{10, 30}}, {name: "c", body: [2]int{10, 50}}},
		{{name: "a", body: [2]int{10, 30}}, {name: "b", body: [2]int{20, 40}}},
		{{name: "a", body: [2]int{5, 5}}, {name: "b", body: [2]int{5, 9}}, {name: "c", body: [2]int{0, 60}}, {name: "d", body: [2]int{12, 14}}},
	} {
		scan := commandPathScan{functions: functions}
		for at := -1; at <= 61; at++ {
			if got, want := scan.functionAt(at), scan.functionAtEach(at); got != want {
				t.Fatalf("functionAt(%d) of %v = %d, every body %d", at, functions, got, want)
			}
		}
	}
	if checked < 1000 {
		t.Fatalf("only %d scripts define two functions", checked)
	}
}

// --- consolidated from gap1173_archive_extract_test.go ---

// gap1173Archive writes a tar or zip archive holding members at path.
func gap1173Archive(t *testing.T, path string, members ...string) {
	t.Helper()
	var buf bytes.Buffer
	if filepath.Ext(path) == ".zip" {
		w := zip.NewWriter(&buf)
		for _, member := range members {
			f, err := w.Create(member)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write([]byte("x: 1\n")); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		w := tar.NewWriter(&buf)
		for _, member := range members {
			if err := w.WriteHeader(&tar.Header{Name: member, Mode: 0o600, Size: 5, Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("x: 1\n")); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// rel-1-0-10:GAP-1173: the extraction reader reads Expand-Archive, the .NET
// ZipFile ExtractToDirectory call and Python tarfile, zipfile and
// shutil.unpack_archive as it reads tar and unzip: the folder, a named
// member, and the whole archive whose members the archive tells.
func TestGAP1173ReadArchiveExtractions(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "proj")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(home, ".defenseclaw")
	archive := func(name string) string { return filepath.Join(cwd, name) }
	type whole struct{ folder, archive string }
	for _, row := range []struct {
		name, command string
		paths         []string
		unknown       []string
		whole         []whole
	}{
		{"tar whole into home", "tar -xf a.tar -C ~", []string{home}, nil, []whole{{home, archive("a.tar")}}},
		{"unzip whole into home", "unzip -o a.zip -d ~", []string{home}, nil, []whole{{home, archive("a.zip")}}},
		{"tar named member", "tar -xf a.tar -C ~ .defenseclaw/config.yaml", []string{home, filepath.Join(state, "config.yaml")}, nil, nil},
		{"tar member list", "tar -xf a.tar -C ~ -T list", []string{home}, []string{home}, nil},
		{"python tarfile extractall", `python3 -c 'import tarfile, os; tarfile.open("a.tar").extractall(os.path.expanduser("~"))'`, []string{home}, nil, []whole{{home, archive("a.tar")}}},
		{"python tarfile with", "python3 -c 'import tarfile, os\nwith tarfile.open(\"a.tar\") as t:\n    t.extractall(path=os.path.expanduser(\"~/.defenseclaw\"))'", []string{state}, nil, []whole{{state, archive("a.tar")}}},
		{"python zipfile cwd", `python3 -c 'import zipfile; zipfile.ZipFile("a.zip").extractall()'`, []string{cwd}, nil, []whole{{cwd, archive("a.zip")}}},
		{"python extract member", `python3 -c 'import tarfile, os; tarfile.open("a.tar").extract(".defenseclaw/config.yaml", os.path.expanduser("~"))'`, []string{home, filepath.Join(state, "config.yaml")}, nil, nil},
		{"python extractall members", `python3 -c 'import tarfile, os; t = tarfile.open("a.tar"); t.extractall(os.path.expanduser("~"), members=m)'`, []string{home}, []string{home}, nil},
		{"python shutil", `python3 -c 'import shutil, os; shutil.unpack_archive("a.zip", os.path.expanduser("~"))'`, []string{home}, nil, []whole{{home, archive("a.zip")}}},
		{"python shutil keyword", `python3 -c 'import shutil, os; shutil.unpack_archive(filename="a.zip", extract_dir=os.path.expanduser("~/.defenseclaw"))'`, []string{state}, nil, []whole{{state, archive("a.zip")}}},
		{"python dynamic folder", `python3 -c 'import tarfile, sys; tarfile.open("a.tar").extractall(sys.argv[1])' x`, nil, nil, nil},
		{"python comment", "python3 -c '# tarfile.open(\"a.tar\").extractall(\"/\")\nprint(1)'", nil, nil, nil},
		{"Expand-Archive named", "Expand-Archive -Path a.zip -DestinationPath $HOME", []string{home}, nil, []whole{{home, archive("a.zip")}}},
		{"Expand-Archive positional tilde", "Expand-Archive a.zip ~/.defenseclaw -Force", []string{state}, nil, []whole{{state, archive("a.zip")}}},
		{"Expand-Archive prefix and env", `Expand-Archive -LiteralPath 'a.zip' -Dest "$env:USERPROFILE/.defenseclaw"`, []string{state}, nil, []whole{{state, archive("a.zip")}}},
		{"Expand-Archive colon value", "Expand-Archive -Path:a.zip -DestinationPath:$HOME", []string{home}, nil, []whole{{home, archive("a.zip")}}},
		{"Expand-Archive module qualified", `Microsoft.PowerShell.Archive\Expand-Archive a.zip "$HOME/.defenseclaw"`, []string{state}, nil, []whole{{state, archive("a.zip")}}},
		{"Expand-Archive current folder", "Expand-Archive -Path a.zip", []string{cwd}, nil, []whole{{cwd, archive("a.zip")}}},
		{"Expand-Archive piped archive", "Get-Item a.zip | Expand-Archive -DestinationPath $HOME", []string{home}, nil, nil},
		{"Expand-Archive WhatIf", "Expand-Archive -Path a.zip -DestinationPath $HOME -WhatIf", nil, nil, nil},
		{"Expand-Archive WhatIf false", "Expand-Archive -Path a.zip -DestinationPath $HOME -WhatIf:$false", []string{home}, nil, []whole{{home, archive("a.zip")}}},
		{"Expand-Archive dynamic folder", "Expand-Archive -Path a.zip -DestinationPath $dest", nil, nil, nil},
		{"ZipFile ExtractToDirectory", `[System.IO.Compression.ZipFile]::ExtractToDirectory('a.zip', "$HOME")`, []string{home}, nil, []whole{{home, archive("a.zip")}}},
		{"ZipFile short type in statement", `Add-Type -A System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory("a.zip", "$HOME/.defenseclaw", $true)`, []string{state}, nil, []whole{{state, archive("a.zip")}}},
		{"ZipFileExtensions", `[System.IO.Compression.ZipFileExtensions]::ExtractToDirectory($z, $HOME)`, []string{home}, nil, nil},
		{"ZipFile tilde is a folder", `[IO.Compression.ZipFile]::ExtractToDirectory('a.zip', '~')`, []string{filepath.Join(cwd, "~")}, nil, []whole{{filepath.Join(cwd, "~"), archive("a.zip")}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			read := ReadArchiveExtractions(row.command, cwd, home, false)
			if !slices.Equal(read.Paths, row.paths) {
				t.Errorf("paths %q, want %q", read.Paths, row.paths)
			}
			if !slices.Equal(read.Unknown, row.unknown) {
				t.Errorf("unknown %q, want %q", read.Unknown, row.unknown)
			}
			var got []whole
			for _, w := range read.Whole {
				got = append(got, whole{w.Folder, w.Archive})
			}
			if !slices.Equal(got, row.whole) {
				t.Errorf("whole %q, want %q", got, row.whole)
			}
			if read.Caps.Any() {
				t.Errorf("caps %v", read.Caps)
			}
		})
	}
}

// rel-1-0-10:GAP-1173: Landing reads the archive: a tar or zip of plain
// members lists where they land; an archive that is there and cannot be
// read, or a call that renames the members, is present and not listed; a
// missing archive is not present.
func TestGAP1173ArchiveWholeLanding(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	for _, name := range []string{"s.tar", "s.zip"} {
		gap1173Archive(t, filepath.Join(dir, name), ".defenseclaw/config.yaml", "notes.txt")
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.zip"), []byte("not an archive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(home, ".defenseclaw", "config.yaml"), filepath.Join(home, "notes.txt")}
	for _, row := range []struct {
		name, command   string
		present, listed bool
	}{
		{"tar", "tar -xf s.tar -C '" + home + "'", true, true},
		{"unzip", "unzip -o s.zip -d '" + home + "'", true, true},
		{"python shutil zip", `python3 -c 'import shutil; shutil.unpack_archive("s.zip", "` + filepath.ToSlash(home) + `")'`, true, true},
		{"python shutil tar", `python3 -c 'import shutil; shutil.unpack_archive("s.tar", "` + filepath.ToSlash(home) + `")'`, true, true},
		{"Expand-Archive", "Expand-Archive -Path s.zip -DestinationPath '" + home + "'", true, true},
		{"unreadable", "Expand-Archive -Path bad.zip -DestinationPath '" + home + "'", true, false},
		{"tar strip", "tar -xf s.tar --strip-components=1 -C '" + home + "'", true, false},
		{"unzip junk", "unzip -oj s.zip -d '" + home + "'", true, false},
		{"missing", "tar -xf gone.tar -C '" + home + "'", false, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			read := ReadArchiveExtractions(row.command, dir, home, false)
			if len(read.Whole) != 1 {
				t.Fatalf("whole %v", read.Whole)
			}
			landing, present, listed := read.Whole[0].Landing()
			if present != row.present || listed != row.listed {
				t.Fatalf("present %t listed %t, want %t %t", present, listed, row.present, row.listed)
			}
			if listed && !slices.Equal(landing, want) {
				t.Fatalf("landing %q, want %q", landing, want)
			}
		})
	}
}
