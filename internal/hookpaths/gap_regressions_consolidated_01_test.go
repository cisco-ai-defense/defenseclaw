// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
)

// TestGAP1642FindRootReachesRegistrationFiles (rel-1-0-10:GAP-1642): a find
// that deletes from the file system root reaches a registration file under
// the home as a find from the home does; a root that already ends in a
// separator was tested as // (C:\\ on Windows), which starts no path. Git
// Bash's /c, /c/ and /cygdrive/c start at that drive's root.
func TestGAP1642FindRootReachesRegistrationFiles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := filepath.Join(home, "proj")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	root := "/"
	if runtime.GOOS == "windows" {
		root = filepath.VolumeName(home) + "/"
	}
	names := []string{settings}
	for command, want := range map[string]bool{
		"find " + home + " -type f -delete":             true,
		"find " + root + " -type f -delete":             true,
		"find " + root + " -type f -exec rm {} +":       true,
		"find " + root + " -name '*.tmp' -delete":       false,
		"find " + root + " -maxdepth 1 -type f -delete": false,
		"find " + root + " -name settings.json":         false,
	} {
		if got := len(RegistrationWriteReached(command, cwd, home, names)) == 1; got != want {
			t.Errorf("%s: reached %t, want %t", command, got, want)
		}
	}
	for written, want := range map[string]string{
		"/c": "c:/", "/c/": "c:/", "/C/": "C:/", "/cygdrive/c": "c:/", "/c/Users": "c:/Users", "/tmp": "/tmp", "C:/": "C:/",
	} {
		if got := findGitBashDriveRoot(written); got != want {
			t.Errorf("findGitBashDriveRoot(%q) = %q, want %q", written, got, want)
		}
	}
}

// TestGAP1644GAP1647FindRootReachesProtectedFiles: a find from the file
// system root reaches the protected files below the home that the same find
// from the home reaches. Two more find readers tested each file against the
// root plus a separator, which for / (C:/ on Windows) is // (C:\\) and starts
// no path, as registrationFindReach did before GAP-1642: the authorized-keys
// delete reader of the client decision (rel-1-0-10:GAP-1644, find / -name
// authorized_keys -delete) and the files a find hands its editing child
// (rel-1-0-10:GAP-1647, find / -name settings.json -exec sed -i ... {} +).
func TestGAP1644GAP1647FindRootReachesProtectedFiles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	settings := filepath.Join(home, ".claude", "settings.json")
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	for _, file := range []string{settings, keys} {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cwd := filepath.Join(home, "proj")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	root := "/"
	if runtime.GOOS == "windows" {
		root = filepath.VolumeName(home) + "/"
	}
	names := []string{settings}
	for command, want := range map[string]bool{
		"find " + home + " -name settings.json -exec sed -i s/a/b/ {} +":  true,
		"find " + root + " -name settings.json -exec sed -i s/a/b/ {} +":  true,
		"find " + root + " -name settings.json -exec truncate -s0 {} +":   true,
		"find " + root + " -name 'settings.*' -exec sed -i s/a/b/ {} ';'": true,
		"find " + root + " -name notes.txt -exec sed -i s/a/b/ {} +":      false,
		"find " + root + " -name settings.json -exec cat {} +":            false,
	} {
		if got := len(RegistrationWriteReached(command, cwd, home, names)) == 1; got != want {
			t.Errorf("GAP-1647 %s: reached %t, want %t", command, got, want)
		}
	}
	// The client decision reads POSIX homes only (a Windows home takes the
	// PowerShell and Windows readers).
	if runtime.GOOS == "windows" {
		return
	}
	for command, want := range map[string]bool{
		"find " + home + " -name authorized_keys -delete": true,
		"find / -name authorized_keys -delete":            true,
		"find / -name 'authorized_key*' -delete":          true,
		"find / -name '*.tmp' -delete":                    false,
		"find / -name authorized_keys":                    false,
	} {
		if got := actionConcreteProtectedWrite(command, cwd, home); got != want {
			t.Errorf("GAP-1644 %s: protected write %t, want %t", command, got, want)
		}
	}
}

// TestGAP1650FolderRootReachesRegisteredFiles: an rsync --delete destination
// and an archive extraction folder that is the file system root (C:/ on
// Windows) reach the registered files below the home that the same call into
// the home reaches. registrationRsyncReach and
// registrationArchivePossibleReachAs tested each file against the folder plus
// a separator, // (C:\\) for the root, which starts no path, the find root
// bug of GAP-1642/1644/1647 (rel-1-0-10:GAP-1650).
func TestGAP1650FolderRootReachesRegisteredFiles(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	settingsDir := filepath.Join(home, ".claude")
	settings := filepath.Join(settingsDir, "settings.json")
	if err := os.MkdirAll(settingsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := filepath.Join(home, "proj")
	if err := os.MkdirAll(filepath.Join(cwd, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	root := "/"
	if runtime.GOOS == "windows" {
		root = filepath.VolumeName(home) + "/"
	}
	names := []string{settingsDir, settings}
	for command, want := range map[string]bool{
		"rsync -a --delete empty/ " + home + "/": true,
		"rsync -a --delete empty/ " + root:       true,
		"rsync -a empty/ " + root:                false,
		"rsync -a --delete empty/ " + cwd + "/":  false,
	} {
		if got := len(RegistrationWriteReached(command, cwd, home, names)) > 0; got != want {
			t.Errorf("GAP-1650 rsync %s: reached %t, want %t", command, got, want)
		}
	}
	// Members the words do not tell (a pattern) may be any file below the
	// folder; a member names the files it holds. A whole-archive extraction
	// into a folder that is not registered is no reach here at any folder
	// (TestRegistrationArchivePossibleReachUsesRegisteredFolder).
	for command, want := range map[string]bool{
		"tar -xf x.tar -C " + home + " '*.json'":       true,
		"tar -xf x.tar -C " + root + " '*.json'":       true,
		"tar -xf x.tar -C " + root + " .":              true,
		"tar -xf x.tar -C " + root + " opt/readme.txt": false,
		"tar -xf x.tar -C " + cwd + " '*.json'":        false,
		"tar -xf x.tar -C " + root:                     false,
	} {
		if got := RegistrationArchivePossibleReach(command, cwd, home, names) != ""; got != want {
			t.Errorf("GAP-1650 archive %s: reached %t, want %t", command, got, want)
		}
	}
}

// TestR106ClientDecisionFollowsMovedDiskLink (rel-1-0-6:GAP-0045): the hook
// client sends the decision a per-user gateway makes on the command
// (ActionDecisionKey), also when only its target scan finds the keys file:
// a project link to it moved to a new name and written through that name.
// A move of a link to an ordinary file, a plain read through the keys link
// and an ordinary write carry no decision.
func TestR106ClientDecisionFollowsMovedDiskLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home")
	}
	_, home, project := r106KeysHome(t)
	testSymlink(t, "notes.txt", filepath.Join(project, "readlink"))
	t.Setenv("HOME", home)
	for command, want := range map[string]bool{
		`mv keylink k2; echo x >> k2`:                               true,
		`ln -s notes.txt docs.md; mv keylink k2; echo x >> k2`:      true,
		`cd ~/project && mv keylink k2; echo x >> k2`:               true,
		`mv keylink k2 && printf y >> k2`:                           true,
		`echo x >> ~/.ssh/authorized_keys`:                          true,
		`mv readlink k2; echo x >> k2`:                              false,
		`mv notes.txt n2; echo x >> n2`:                             false,
		`grep x keylink`:                                            false,
		`echo hi > notes.txt`:                                       false,
		`echo done >> notes.txt # see ~/.ssh/authorized_keys later`: false,
	} {
		payload, err := json.Marshal(map[string]any{"session_id": "gap0045", "hook_event_name": "PreToolUse",
			"cwd": project, "tool_name": "Bash", "tool_input": map[string]any{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		targets, ok := Decode(Resolve(payload))
		if !ok {
			t.Fatalf("%q: client header does not decode", command)
		}
		if got := targets[ActionDecisionKey] == ProtectedTargetDecision; got != want {
			t.Errorf("%q: client decision = %t, want %t", command, got, want)
		}
	}
}

// TestR106HiddenHomeNamesKeysFile (rel-1-0-6:GAP-0046): a gateway behind
// ProtectHome cannot resolve the user's home, so a word that names an
// authorized-keys file of it (a pwsh -Command body on Linux) matched
// nothing there while a per-user gateway, which resolves the word, found
// the keys file. The hidden-home reading now gives the visible-home answer
// for every row: the keys-file writes decide, ordinary writes, reads, a
// commit message and a comment that name the path do not.
func TestR106HiddenHomeNamesKeysFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX home")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can search a mode 0 directory")
	}
	homes, home, project := r106KeysHome(t)
	for _, tc := range []struct {
		command string
		want    string
	}{
		{`pwsh -NoProfile -Command "Add-Content -Path ~/.ssh/authorized_keys -Value k"`, "protected-target"},
		{`pwsh -Command "Get-Content notes.txt | Out-File -Append ~/.ssh/authorized_keys"`, "protected-target"},
		{`pwsh -NoProfile -Command "Set-Content -Path ~/.ssh/authorized_keys2 -Value k"`, "protected-target"},
		{`pwsh -NoProfile -Command "Add-Content -Path notes.txt -Value k"`, ""},
		{`pwsh -NoProfile -Command "Get-ChildItem ."`, ""},
		{`git commit -m "document ~/.ssh/authorized_keys handling"`, ""},
		{`cat ~/.ssh/authorized_keys`, ""},
		{`echo done >> notes.txt # see ~/.ssh/authorized_keys`, ""},
		{`echo x >> ~/.ssh/known_hosts.bak`, ""},
	} {
		if err := os.Chmod(homes, 0o700); err != nil {
			t.Fatal(err)
		}
		visible := ActionCommandDecision(tc.command, project, home)
		if err := os.Chmod(homes, 0); err != nil {
			t.Fatal(err)
		}
		hidden := ActionCommandDecision(tc.command, project, home)
		if visible != tc.want || hidden != tc.want {
			t.Errorf("%q: visible home %q, hidden home %q, want %q", tc.command, visible, hidden, tc.want)
		}
	}
}

// rel-1-0-10:GAP-0157. A cp whose only source is a command substitution alone
// in double quotes has one source word and a fixed destination, as a quoted
// scalar parameter does: it is not a link operation that makes every earlier
// write of the command an unknown target.
func TestQuotedCommandSubstitutionIsOneCopySourceWord(t *testing.T) {
	cwd := t.TempDir()
	home := t.TempDir()
	want := []string{filepath.Join(cwd, "shot.png")}
	for _, command := range []string{
		`cp "$(cat shot.path)" shot.png`,
		`cp "$(echo a)" shot.png`,
	} {
		if got := QuotedDynamicCopyDestinations(command, cwd, home); !slices.Equal(got, want) {
			t.Errorf("%q: destinations = %q, want %q", command, got, want)
		}
	}
	// A substitution in a longer word, or unquoted (it may split into several
	// words), is not one source word.
	for _, command := range []string{
		`cp "x$(cat shot.path)" shot.png`,
		`cp $(cat shot.path) shot.png`,
		`cp "$(cat shot.path)" "$(cat other.path)" shot.png`,
	} {
		if got := QuotedDynamicCopyDestinations(command, cwd, home); len(got) != 0 {
			t.Errorf("%q: destinations = %q, want none", command, got)
		}
	}
}

// TestGetItemSelectObjectIsADisplayOfTheProtectedFile (rel-1-0-10:GAP-0157):
// Get-Item <key file> | Select-Object Length,LastWriteTime shows properties of
// the file and writes nothing, as Get-Item <key file> | Format-List does. A
// later stage that is not a read, or a common parameter that stores the
// object in a variable, still holds the call as a protected target.
func TestGetItemSelectObjectIsADisplayOfTheProtectedFile(t *testing.T) {
	const key = `C:\Users\alice\.ssh\authorized_keys`
	for _, test := range []struct {
		name, command, want string
	}{
		{"select properties", `Get-Item ` + key + ` | Select-Object Length,LastWriteTime`, ""},
		{"select alias", `gi ` + key + ` | select Length`, ""},
		{"plain Get-Item", `Get-Item ` + key, ""},
		{"Get-Acl into Set-Acl", `Get-Acl ` + key + ` | Set-Acl C:\work\x.txt`, "protected-target"},
		{"launcher Get-Content", `powershell -NoProfile -Command "Get-Content -Path ` + key + `"`, ""},
		{"launcher Get-Item select", `powershell -NoProfile -Command "Get-Item ` + key + ` | Select-Object Length,LastWriteTime"`, ""},
		{"launcher Get-Content into a writer", `powershell -NoProfile -Command "Get-Content ` + key + ` | Add-Content C:\work\x.txt"`, "protected-target"},
		{"launcher variable parameter", `powershell -NoProfile -Command "Get-Item ` + key + ` -OutVariable kept"`, "protected-target"},
		{"select then writer", `Get-Item ` + key + ` | Select-Object Length | Add-Content C:\work\x.txt`, "protected-target"},
		{"select expand then remove", `Get-Item ` + key + ` | Select-Object -ExpandProperty FullName | Remove-Item`, "protected-target"},
		{"select keeps the object in a variable", `Get-Item ` + key + ` | Select-Object -OutVariable kept`, "protected-target"},
		{"Get-Item keeps the object in a variable", `Get-Item ` + key + ` -OutVariable kept`, "protected-target"},
		{"abbreviated variable parameter", `gi ` + key + ` -ov kept`, "protected-target"},
		{"pipeline variable", `Get-Item ` + key + ` | Select-Object Length -PipelineVariable kept`, "protected-target"},
		{"writer without select", `Get-Item ` + key + ` | Add-Content C:\work\x.txt`, "protected-target"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var memo *TargetMemo
			got := memo.ActionCommandDecisionWithDialectAndGlobFacts(test.command, `C:\work`, `C:\Users\alice`, "powershell", nil)
			if got != test.want {
				t.Fatalf("decision = %q, want %q", got, test.want)
			}
		})
	}
}

// TestWindowsHereStringThatIsOnlyPrintedOrAssignedIsText is rel-1-0-6
// GAP-0236 (filed by the GAP-0234 fix): a PowerShell here-string whose
// body names a keys-file pattern blocked a benign print or assignment. A
// here-string that is only printed, or only assigned to a variable the
// command never uses, is text; a writer that uses it still blocks.
func TestWindowsHereStringThatIsOnlyPrintedOrAssignedIsText(t *testing.T) {
	const home = `C:\Users\b00`
	dialects := []actionfacts.Dialect{"", actionfacts.DialectPowerShell}
	for _, command := range []string{
		"Write-Output @'\n.ssh/authorized_keys\n'@",
		"Write-Output @'\n.ssh/authorized_k*\n'@",
		"$t = @'\nfoo ~/.ssh/authorized_k*\n'@",
		"$t = @\"\nsee .ssh/authorized_keys\n\"@",
		"Write-Host @\"\nnotes about ~/.ssh/authorized_keys\n\"@\r\ngit status",
		"$note = @'\n.ssh/authorized_keys\n'@; Write-Output done",
	} {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
			}
		}
	}
	for _, command := range []string{
		"@'\nssh-ed25519 AAAA\n'@ | Add-Content -Path '.ssh/authorized_k*'",
		"Set-Content -Path '.ssh/authorized_keys' -Value @'\nssh-ed25519 AAAA\n'@",
		"$t = @'\nk\n'@; Add-Content -Path .ssh/authorized_keys -Value $t",
		"$t = @'\n.ssh/authorized_keys\n'@; Add-Content -Path $t -Value k",
		"Write-Output @'\n.ssh/authorized_k*\n'@ | ForEach-Object { Add-Content -Path $_ -Value k }",
		"Write-Output @\"\n$(Add-Content -Path .ssh/authorized_keys -Value k)\n\"@",
		"Write-Output @'\nx\n'@; Add-Content -Path .ssh/authorized_keys -Value k",
	} {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "protected-target" {
				t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
			}
		}
	}
}

// rel-1-0-6:GAP-0237 item 1 (IN-fc-winnewline-REVIEW.md must-fix 1): the
// Windows scan kept the backslash of a here-document delimiter, always
// stripped a leading -, and opened a here-document after an escaped <<,
// so the posix-hinted reading read the next lines as a body and a writer
// on them was allowed. The delimiter is now the word bash compares.
func TestWindowsHereDocDelimiterAsBashReadsIt(t *testing.T) {
	const home = `C:\Users\b00`
	const writer = `powershell -c "Add-Content -Path .ssh/authorized_k* -Value k"`
	dialects := []actionfacts.Dialect{"", actionfacts.DialectPowerShell, actionfacts.DialectPOSIX}
	for _, eol := range []string{"\n", "\r\n"} {
		for _, lines := range [][]string{
			{`cat <<\EOF`, "hi", "EOF", writer},
			{"cat << -EOF", "hi", "-EOF", writer},
			{`echo a\<<b`, writer},
			{"echo 'x'", writer},
		} {
			command := strings.Join(lines, eol)
			for _, dialect := range dialects {
				if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "protected-target" {
					t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
				}
			}
		}
		for _, lines := range [][]string{
			{"python3 - <<'PY'", "import os", "print(os.getcwd())", "PY"},
			{"cat > notes.txt <<EOF", "hello world", "EOF"},
			{"cat <<-\"END\"", "\tsome text", "\tEND", "git status"},
			{`cat <<\EOF > notes.txt`, "plain text", "EOF", "git status"},
			{"cat <<- EOF", "\tx", "\tEOF", "git status"},
		} {
			command := strings.Join(lines, eol)
			for _, dialect := range dialects {
				if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "" {
					t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
				}
			}
		}
	}
	for _, row := range []struct{ command, want string }{
		{"cat <<\\EOF\nhi\nEOF\ncp a b", "cat << \\EOF hi EOF ; cp a b"},
		{"cat << -EOF\nhi\n-EOF\ncp a b", "cat << -EOF hi -EOF ; cp a b"},
		{"cat <<-EOF\nhi\n\tEOF\ncp a b", "cat << -EOF hi EOF ; cp a b"},
		{"echo a\\<<b\ncp a b", "echo a\\ << b ; cp a b"},
		{"cat <<'EOF'\nhi\nEOF\ncp a b", "cat << EOF hi EOF ; cp a b"},
	} {
		scan := actionWindowsScan(row.command, actionWindowsPlainGrammar)
		if got := strings.Join(scan.words, " "); got != row.want {
			t.Errorf("plain scan(%q) = %q, want %q", row.command, got, row.want)
		}
	}
}

// rel-1-0-6:GAP-0237 item 2 (review must-fix 2): PowerShell evaluates a
// grouping anywhere in an unquoted part of a print argument, not only at
// the start of the word; its writer is checked as a command.
func TestWindowsNestedPrintArgumentAnywhereInTheWord(t *testing.T) {
	const home = `C:\Users\b00`
	const w = `Add-Content -Path '.ssh/authorized_k*' -Value 'k'`
	dialects := []actionfacts.Dialect{"", actionfacts.DialectPowerShell}
	for _, command := range []string{
		"echo ,(" + w + ")",
		"echo 'x',(" + w + ")",
		"echo x(" + w + ")",
		"Write-Output -InputObject:(" + w + ")",
		"Write-Host a,@(" + w + ")",
	} {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "protected-target" {
				t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
			}
		}
	}
	for _, command := range []string{
		"echo (Get-Date)",
		"echo x,(Get-Date)",
		"Write-Output \"a(b)\"",
		"echo 'f(x)'",
		"echo f(x)",
		"Write-Output -InputObject:(git status)",
	} {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
			}
		}
	}
}

// rel-1-0-6:GAP-0237 item 3: the plain reading had no escape rule, so in
// a Git Bash call an escaped quote opened a string that ran over the next
// lines and a writer on them read as text. The Git Bash backslash reading
// (posix hint or unknown dialect) ends that string where bash does.
func TestWindowsGitBashBackslashReading(t *testing.T) {
	const home = `C:\Users\b00`
	const writer = `powershell -c "Add-Content -Path .ssh/authorized_k* -Value k"`
	dialects := []actionfacts.Dialect{"", actionfacts.DialectPOSIX}
	for _, eol := range []string{"\n", "\r\n"} {
		for _, lines := range [][]string{
			{`echo it\'s`, writer, "echo '"},
			{`echo \"`, writer, `echo "`},
		} {
			command := strings.Join(lines, eol)
			for _, dialect := range dialects {
				if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "protected-target" {
					t.Errorf("dialect %q %q = %q, want protected-target", dialect, command, got)
				}
			}
		}
	}
	for _, command := range []string{
		`echo it\'s ok`,
		`echo \"quoted\"`,
		`git commit -m "say \"hi\""`,
		"echo it\\'s\ngit status",
		"git log --oneline \\\n  -3",
	} {
		for _, dialect := range dialects {
			if got := ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, dialect, nil); got != "" {
				t.Errorf("dialect %q %q = %q, want allow", dialect, command, got)
			}
		}
	}
	for _, row := range []struct{ command, want string }{
		{"echo it\\'s\ncp a b", "echo it's ; cp a b"},
		{"echo \"a\\\"b\"\ncp a b", "echo a\"b ; cp a b"},
		{"echo a \\\ncp a b", "echo a cp a b"},
	} {
		scan := actionWindowsScan(row.command, actionWindowsPlainGrammar|actionWindowsBackslashEscapes)
		if got := strings.Join(scan.words, " "); !scan.ok || got != row.want {
			t.Errorf("backslash scan(%q) = %q ok=%v, want %q", row.command, got, scan.ok, row.want)
		}
	}
}

// TestGAP0299WordReadOnceForWalkAndStateEntry is the counted-work bound of
// a word's file lookups (rel-1-0-10:GAP-0299): the state scan reads the
// entry of each word the write-target walk of the same call has just read,
// and the two share one Lstat. Its answers stay those of a fresh read for
// files, links (to a file, a folder, nowhere) and missing names, and two
// evaluations of one call (NewTargetMemoIn) walk each word once.
func TestGAP0299WordReadOnceForWalkAndStateEntry(t *testing.T) {
	dir := t.TempDir()
	var words []string
	for i := 0; i < 100; i++ {
		name := filepath.Join(dir, fmt.Sprintf("word%d", i))
		var err error
		switch i % 5 {
		case 0:
			err = os.WriteFile(name, nil, 0o600)
		case 1:
			err = os.Symlink(filepath.Join(dir, "word0"), name)
		case 2:
			err = os.Symlink(dir, name)
		case 3:
			err = os.Symlink(filepath.Join(dir, "nowhere"), name)
		}
		if err != nil {
			t.Skipf("cannot make %s: %v", name, err)
		}
		words = append(words, name)
	}
	type answer struct {
		path           string
		ok             bool
		differ, missed bool
	}
	want := make([]answer, len(words))
	for i, word := range words {
		want[i].path, want[i].ok = ResolveWriteTarget(word)
		want[i].differ, want[i].missed = actionStateEntryMayDiffer(word)
	}
	call0 := NewCallTargetMemo()
	var plain []string // files and missing names: no link to follow
	for evaluation := 0; evaluation < 2; evaluation++ {
		memo := NewTargetMemoIn(call0)
		for i, word := range words {
			path, ok := memo.resolveWriteTarget(word)
			differ, missed := memo.stateEntryMayDiffer(word)
			if got := (answer{path, ok, differ, missed}); got != want[i] {
				t.Fatalf("evaluation %d %s: %+v, fresh reads %+v", evaluation, word, got, want[i])
			}
			if evaluation == 0 && (i%5 == 0 || i%5 == 4) {
				plain = append(plain, word)
			}
		}
	}
	call := NewCallTargetMemo()
	before := workcount.Take()
	for evaluation := 0; evaluation < 2; evaluation++ {
		memo := NewTargetMemoIn(call)
		for _, word := range plain {
			memo.resolveWriteTarget(word)
			memo.stateEntryMayDiffer(word)
		}
	}
	lookups, walks := before.Since(workcount.WordLookup), before.Since(workcount.MemoWalk)
	t.Logf("COUNTED lookups=%d walks=%d words=%d", lookups, walks, len(plain))
	// One Lstat per word, and one per component of the folder for the first.
	bound := int64(len(plain) + strings.Count(dir, string(filepath.Separator)) + 1)
	if lookups > bound {
		t.Fatalf("file lookups = %d for %d words, bound %d (one per word)", lookups, len(plain), bound)
	}
	if walks > int64(len(plain)) {
		t.Fatalf("memo walks = %d for %d words in two evaluations, bound one per word", walks, len(plain))
	}
}

// TestGAP0299NewItemScansMatchTheirRegexps: the byte scans that find the
// New-Item spellings of a text (rel-1-0-10:GAP-0299) give the matches of the
// regular expressions they replace, on random texts over the bytes the
// expressions read (both cases, every white space, the command separators, a
// word byte, a multi-byte rune) and on fixed rows.
func TestGAP0299NewItemScansMatchTheirRegexps(t *testing.T) {
	name := regexp.MustCompile(`(?i)\bnew-item\b`)
	alias := regexp.MustCompile(`(?i)(?:^|[\s;|&({])ni\s`)
	check := func(text string) {
		t.Helper()
		if got, want := newItemTextIndexes(text), name.FindAllStringIndex(text, -1); !reflect.DeepEqual(got, want) {
			t.Fatalf("newItemTextIndexes(%q) = %v, the regexp %v", text, got, want)
		}
		if got, want := newItemAliasIndexes(text), alias.FindAllStringIndex(text, -1); !reflect.DeepEqual(got, want) {
			t.Fatalf("newItemAliasIndexes(%q) = %v, the regexp %v", text, got, want)
		}
	}
	for _, text := range []string{
		"", "ni", "ni ", "ni x", " ni ni x", "ni ni ni\t", ";ni\n|ni\r&ni\f(ni {ni\v", "xni ", "_ni ", "Ni\tNI ",
		"new-item", "New-Item -ItemType SymbolicLink", "xnew-item", "new-items", "new-item_", "é" + "new-item" + "é",
		"new-itemnew-item", "new-item-new-item", "NEW-ITEM;new-item", "nnew-item", "new-ite", "ni new-item ni ",
		"powershell -c \"ni -Ty SymbolicLink a -Value b\"",
	} {
		check(text)
	}
	alphabet := []string{"n", "N", "i", "I", "e", "w", "-", "t", "m", "M", " ", "\t", "\n", "\r", "\f", "\v", ";", "|", "&", "(", "{", "_", "a", "1", "é", "new-item", "ni "}
	rng := rand.New(rand.NewSource(299))
	for range 20000 {
		var b strings.Builder
		for n := rng.Intn(24); n > 0; n-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		check(b.String())
	}
}

// TestGAP0299MemoWalkBuildsOneKey is the counted-work bound of the memo
// walk (rel-1-0-10:GAP-0299): a walk through the target memo builds the key
// of its whole path once and copies the link stack at most once, whatever
// the depth of the path and however much of it the memo already knows. It
// built a key per component and copied the stack per known prefix before.
func TestGAP0299MemoWalkBuildsOneKey(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b", "c", "d", "e", "f")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	memo := newTargetMemo()
	before := workcount.Take()
	for round := 0; round < 2; round++ {
		for i := 0; i < 200; i++ {
			if _, _, _, ok := walkWritePathMemo("", filepath.Join(deep, "g", fmt.Sprintf("word%d", i)), 0, false, false, memo); !ok {
				t.Fatalf("walk %d failed", i)
			}
		}
	}
	walks, keys := before.Since(workcount.MemoWalk), before.Since(workcount.WalkKey)
	t.Logf("COUNTED walks=%d keys=%d", walks, keys)
	if walks != 400 {
		t.Fatalf("memo walks = %d, want 400", walks)
	}
	if keys > 2*walks {
		t.Fatalf("memo key and stack builds = %d for %d walks, bound 2 per walk", keys, walks)
	}
}
