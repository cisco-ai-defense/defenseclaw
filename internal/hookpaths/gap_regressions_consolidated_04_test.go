// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/fixturefs"
	"mvdan.cc/sh/v3/syntax"
)

// TestGAP2223GuestOwnRootPathIsTheGuestRoot: a Linux sandbox guest reads its
// /proc/self/root and /proc/thread-self/root as its own /, as a Linux
// gateway reads its own, so a gateway host with no /proc folds them the
// same way, again and again (rel-1-0-10:GAP-2223, RV-2203c P2-1). Another
// process's root, a task/<tid> root and other spellings stay as written.
func TestGAP2223GuestOwnRootPathIsTheGuestRoot(t *testing.T) {
	for _, row := range []struct{ path, want string }{
		{"/proc/self/root", "/"},
		{"/proc/thread-self/root", "/"},
		{"/proc/self/root/sandbox", "/sandbox"},
		{"/proc/thread-self/root/sandbox/app", "/sandbox/app"},
		{"/proc/self/root/proc/1/root", "/proc/1/root"},
		{"/proc/self/root/proc/self/root/tmp", "/tmp"},
		{"/proc/self/root/../sandbox", "/sandbox"},
		{"/tmp/../proc/self/root/../sandbox", "/sandbox"},
		{"/proc/self/root/sandbox/../proc/self/root/../sandbox", "/sandbox"},
		{"/proc/self/root/proc/4242/./root/../sandbox", "/proc/4242/root/../sandbox"},
		{"/proc/./self/root/../../sandbox", "/sandbox"},
		{"/proc/self/../self/root/../sandbox", "/sandbox"},
		{"/proc/self/root/proc/1/root/../sandbox", "/proc/1/root/../sandbox"},
		{"/proc/self/root/../proc/1/root/../sandbox", "/proc/1/root/../sandbox"},
		{"/proc/thread-self/root/proc/self/root", "/"},
		{"/proc/self/root/proc/thread-self/root/proc/1/cwd", "/proc/1/cwd"},
		{"/proc/self/rootx", "/proc/self/rootx"},
		{"/proc/self/cwd", "/proc/self/cwd"},
		{"/proc/self", "/proc/self"},
		{"/proc/self/task/1/root", "/proc/self/task/1/root"},
		{"/proc/1/root", "/proc/1/root"},
		{"/PROC/self/root", "/PROC/self/root"},
		{"/tmp/proc/self/root", "/tmp/proc/self/root"},
		{"/", "/"},
	} {
		if got := GuestOwnRootPath(row.path); got != row.want {
			t.Errorf("GuestOwnRootPath(%q) = %q, want %q", row.path, got, row.want)
		}
	}
	// The walk on a gateway host that is not Linux sees the folded folder:
	// another process's root reached through the guest's own root is
	// unknown, as an unprivileged Linux gateway leaves it.
	if !guestOtherProcessFolder(GuestOwnRootPath("/proc/self/root/proc/1/root")) {
		t.Error("/proc/self/root/proc/1/root is another process's root once folded")
	}
}

func TestGAP2223GuestAliasTargetsFoldLinkText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	for _, source := range []string{
		"/proc/self/root/sandbox/.ssh/authorized_keys",
		"/proc/self/root/../sandbox/.ssh/authorized_keys",
	} {
		command := "ln -s " + source + " l && echo k >> l"
		operands, ok, _ := ShellWriteOperands(command, "/sandbox/app", "/sandbox")
		if !ok || len(operands) != 1 || operands[0] != "/sandbox/app/l" {
			t.Errorf("%q: write operands %q, ok=%v", command, operands, ok)
		}
		links := CommandLinksWithFacts("Bash", command, "/sandbox/app", "/sandbox", nil)
		aliases := links.GuestAliasTargets("/sandbox/app/l", false)
		found := false
		for _, alias := range aliases {
			if GuestOwnRootPath(alias) == "/sandbox/.ssh/authorized_keys" {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: alias targets %q", command, aliases)
		}
		// The sandbox event may not attest a cwd. The link and its later
		// redirect still share one shell directory, and the text is absolute.
		links = CommandLinksWithFacts("Bash", command, "", "/sandbox", nil)
		aliases = links.GuestAliasTargets("l", false)
		found = false
		for _, alias := range aliases {
			if GuestOwnRootPath(alias) == "/sandbox/.ssh/authorized_keys" {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: alias targets without cwd %q", command, aliases)
		}
	}
}

func TestFIX2223DGuestOwnRootKeepsProcessLinkBoundary(t *testing.T) {
	for _, path := range []string{
		"/proc/self/cwd/../.ssh/authorized_keys",
		"/proc/thread-self/cwd/.ssh/authorized_keys",
		"/proc/self/fd/3/../../root/../.ssh/authorized_keys",
	} {
		if got := GuestOwnRootPath(path); got != path {
			t.Errorf("GuestOwnRootPath(%q) = %q; suffix crossed process link", path, got)
		}
	}
}

func TestFIX2223DGuestRelativeAliasAfterDirectoryChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The gateway reads a guest's links and directories only for a
		// guest cwd that is absolute on this host, which a Linux guest's
		// /sandbox/app is not on Windows (rel-1-0-10:GAP-2301).
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	command := "cd /tmp && ln -s ../proc/self/root/sandbox/.ssh/authorized_keys l && echo k >> l"
	links := CommandLinksWithFacts("Bash", command, "/sandbox/app", "/sandbox", nil)
	aliases := links.GuestAliasTargets("/tmp/l", false)
	found := false
	for _, alias := range aliases {
		if GuestOwnRootPath(alias) == "/sandbox/.ssh/authorized_keys" {
			found = true
		}
	}
	if !found {
		t.Errorf("relative guest alias targets %q", aliases)
	}
}

func TestFIX2223DGuestRelativeDirectoryAliasAfterChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The gateway reads a guest's links and directories only for a
		// guest cwd that is absolute on this host, which a Linux guest's
		// /sandbox/app is not on Windows (rel-1-0-10:GAP-2301).
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	command := "cd /tmp && ln -s ../proc/self/root/sandbox/.ssh l && echo k >> l/authorized_keys"
	links := CommandLinksWithFacts("Bash", command, "/sandbox/app", "/sandbox", nil)
	aliases := links.GuestAliasTargets("/tmp/l/authorized_keys", false)
	for _, alias := range aliases {
		if GuestOwnRootPath(alias) == "/sandbox/.ssh/authorized_keys" {
			return
		}
	}
	t.Errorf("relative directory alias targets %q", aliases)
}

func TestFIX2223EGuestAbsoluteAliasAfterDirectoryChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The gateway reads a guest's links and directories only for a
		// guest cwd that is absolute on this host, which a Linux guest's
		// /sandbox/app is not on Windows (rel-1-0-10:GAP-2301).
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	command := "cd /tmp && ln -s /proc/self/root/sandbox/.ssh/authorized_keys l && echo k >> l"
	links := CommandLinksWithFacts("Bash", command, "/sandbox/app", "/sandbox", nil)
	aliases := links.GuestAliasTargets("/tmp/l", false)
	for _, alias := range aliases {
		if GuestOwnRootPath(alias) == "/sandbox/.ssh/authorized_keys" {
			return
		}
	}
	t.Errorf("absolute guest alias targets %q", aliases)
}

func TestFIX2223DGuestRelativeAliasBelowLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The gateway reads a guest's links and directories only for a
		// guest cwd that is absolute on this host, which a Linux guest's
		// /sandbox/app is not on Windows (rel-1-0-10:GAP-2301).
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	command := "ln -s /proc/self/root/sandbox l1 && ln -s l1/.ssh l2 && echo k >> l2/authorized_keys"
	links := CommandLinksWithFacts("Bash", command, "/sandbox/app", "/sandbox", nil)
	aliases := links.GuestAliasTargets("/sandbox/app/l2/authorized_keys", false)
	for _, alias := range aliases {
		if GuestOwnRootPath(alias) == "/sandbox/.ssh/authorized_keys" {
			return
		}
	}
	t.Errorf("relative alias below link targets %q", aliases)
}

func TestGAP2223GuestAliasTargetsUseLinuxCase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	command := "ln -s /proc/self/root/sandbox/.ssh/authorized_keys L && echo k >> l"
	links := CommandLinksWithFacts("Bash", command, "", "/sandbox", nil)
	if aliases := links.GuestAliasTargets("l", false); len(aliases) != 0 {
		t.Errorf("a Linux guest must not follow a differently cased link: %q", aliases)
	}
}

func TestFIX2223CGuestAliasTargetsProcessLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The gateway reads a guest's links and directories only for a
		// guest cwd that is absolute on this host, which a Linux guest's
		// /sandbox/app is not on Windows (rel-1-0-10:GAP-2301).
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	rows := []struct{ command, want string }{
		{"ln -s /proc/4242/root/sandbox/.ssh/authorized_keys l && echo k >> l", "/proc/4242/root/sandbox/.ssh/authorized_keys"},
		{"exec 3< /sandbox && ln -s /dev/fd/3/.ssh/authorized_keys l && echo k >> l", "/dev/fd/3/.ssh/authorized_keys"},
	}
	for _, row := range rows {
		links := CommandLinksWithFacts("Bash", row.command, "/sandbox/app", "/sandbox", nil)
		aliases := links.GuestAliasTargets("/sandbox/app/l", false)
		if len(aliases) == 0 {
			t.Errorf("%q: no aliases", row.command)
			continue
		}
		found := false
		for _, alias := range aliases {
			if alias == row.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: aliases %q, want %q", row.command, aliases, row.want)
		}
	}
}

func TestFIX2223CGuestStaticDirectoryPlacesRootBoundWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The gateway reads a guest's links and directories only for a
		// guest cwd that is absolute on this host, which a Linux guest's
		// /sandbox/app is not on Windows (rel-1-0-10:GAP-2301).
		t.Skip("guest POSIX alias parser is not used on Windows")
	}
	key := "authorized_" + "keys"
	for _, command := range []string{
		"cd /proc/self/root/.. && echo k >> sandbox/.ssh/" + key,
		"cd /proc/self/root && cd .. && echo k >> sandbox/.ssh/" + key,
		"cd /proc/self/root/../sandbox && echo k >> .ssh/" + key,
	} {
		ops := GuestStaticDirectoryWriteOperands(command, "/sandbox/app", "/sandbox")
		found := false
		for _, op := range ops {
			if GuestOwnRootPath(op.Path) == "/sandbox/.ssh/"+key {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: placed writes %v", command, ops)
		}
	}
}

// TestFIX2223EPhysicalGuestAlias records the host spelling a macOS path
// resolver supplies for a link created under the guest's /tmp.
func TestFIX2223EPhysicalGuestAlias(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS /tmp has a physical /private/tmp spelling")
	}
	key := "authorized_" + "keys"
	command := "cd /tmp && ln -s ../sandbox/.ssh d && echo k >> d/" + key
	links := GuestCommandLinksWithFacts("Bash", command, "/sandbox/app", "/sandbox", nil)
	for _, operand := range []string{"/tmp/d/" + key, "/private/tmp/d/" + key} {
		aliases := links.GuestAliasTargets(operand, false)
		found := false
		for _, alias := range aliases {
			if filepath.Clean(GuestOwnRootPath(alias)) == "/sandbox/.ssh/"+key {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: alias targets %q, want guest protected path", operand, aliases)
		}
	}
}

// TestGAP2226HiddenChangesMatchEveryOffset pins that placedCalls reads the
// hidden directory changes of a tree once with the answer
// hiddenDirectoryChangeBefore gives each call (rel-1-0-10:GAP-2226): for every
// call and every offset of each script, in order and out of order.
func TestGAP2226HiddenChangesMatchEveryOffset(t *testing.T) {
	home := "/home/alice"
	scripts := []string{
		"cd .cache && touch a; source x.sh; cat b; cd .ssh && cat id_ed25519",
		"f() { cd .ssh; }; touch a; f; cat id_ed25519",
		"touch a; eval 'cd .ssh'; cat id_ed25519; eval \"$X\"; cat b",
		"touch a; sh -c 'cd .ssh && cat id_ed25519'; bash -c 'source y'; cat c",
		"echo $(cd .ssh; source z); cat id_ed25519; trap 'cd /' EXIT; cat d",
		"cd a || exit; exec 3>x; builtin cd b; command cd c; alias l=ls; shopt -s cdable_vars; cat e",
		"for i in 1 2; do cd s$i; . ./env; done; cat f; ( cd .ssh; cat id_ed25519 ); cat g",
		"cat a; cat b; cat c",
		strings.Repeat("touch f; ", 40) + "source v; " + strings.Repeat("cat g; ", 40),
	}
	for _, script := range scripts {
		file, ok := parseShell(script)
		if !ok {
			t.Fatalf("parse %q", script)
		}
		var offsets []uint
		syntax.Walk(file, func(node syntax.Node) bool {
			if call, isCall := node.(*syntax.CallExpr); isCall {
				offsets = append(offsets, call.Pos().Offset(), call.End().Offset())
			}
			return true
		})
		for at := uint(0); at <= uint(len(script)); at += 3 {
			offsets = append(offsets, at)
		}
		for _, order := range []string{"forward", "backward"} {
			hidden := newHiddenChanges(file, home)
			for i := range offsets {
				offset := offsets[i]
				if order == "backward" {
					offset = offsets[len(offsets)-1-i]
				}
				want := hiddenDirectoryChangeBefore(file, home, offset)
				if got := hidden.before(offset); got != want {
					t.Errorf("%s %q offset %d: hiddenChanges %v, hiddenDirectoryChangeBefore %v", order, script, offset, got, want)
				}
			}
		}
	}
}

// TestGAP2226PlacedCallsReadHiddenChangesOnce pins the work: a placed call of
// a long script no longer walks the whole tree for each call. The statement
// walk places calls only from an absolute directory, and /home/alice is not
// absolute on Windows, so the home there is a Windows one
// (rel-1-0-10:GAP-2264).
func TestGAP2226PlacedCallsReadHiddenChangesOnce(t *testing.T) {
	home := "/home/alice"
	if runtime.GOOS == "windows" {
		home = `C:\Users\alice`
	}
	var b strings.Builder
	b.WriteString("cd .cache\n")
	for i := range 1500 {
		fmt.Fprintf(&b, "touch f%d\n", i)
	}
	command := b.String()
	file, ok := parseShell(command)
	if !ok {
		t.Fatal("parse")
	}
	placed := newPlacedCalls(file, command, home, home)
	var calls []*syntax.CallExpr
	syntax.Walk(file, func(node syntax.Node) bool {
		if call, isCall := node.(*syntax.CallExpr); isCall {
			calls = append(calls, call)
		}
		return true
	})
	for _, call := range calls {
		placed.of(call)
	}
	if len(placed.dirs) == 0 {
		t.Fatalf("the statement walk placed no call from %s", home)
	}
	// Each call asks for the changes that end before it starts, so the
	// walk reads every call but the last, once.
	if placed.hidden == nil || placed.hidden.next != len(calls)-1 {
		t.Fatalf("hidden changes not read once over the %d calls: %v", len(calls), placed.hidden != nil)
	}
	renamed := newPlacedCalls(file, command, home, home)
	renamed.renamed = true
	for _, call := range calls[:3] {
		renamed.of(call)
	}
	if renamed.hidden != nil {
		t.Fatal("a renamed tree must read its hidden changes afresh")
	}
}

// A Perl pipe command is read by the shell reader one level below the shell
// that runs the Perl, so alternating Perl and shell layers share the bound of
// the shell reader's nesting instead of starting again at depth 1 at every
// Perl pipe (rel-1-0-10:GAP-2229). As for a sh -c body, the redirects of a
// pipe command are read at the level of the descent and its commands one
// level deeper, up to depth 4.
func TestGAP2229PerlPipeKeepsShellReaderDepth(t *testing.T) {
	shellQuote := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
	}
	// perlLiteral is s as a Perl expression of fixed strings: '...' pieces
	// joined with "'" where s has a single quote.
	perlLiteral := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `' . "'" . '`) + "'"
	}
	// command is the Perl of perls layers, each piping to the next and the
	// last to a redirect to p, run by shells sh -c shells deep.
	command := func(shells, perls int) string {
		code := `open(F,"|echo x > p");`
		for i := 1; i < perls; i++ {
			code = `open(F,"|-",` + perlLiteral("perl -e "+shellQuote(code)) + `);`
		}
		text := "perl -e " + shellQuote(code)
		for i := 0; i < shells; i++ {
			text = "sh -c " + shellQuote(text)
		}
		return text
	}
	cwd := t.TempDir()
	want := filepath.Join(cwd, "p")
	cases := []struct {
		shells, perls int
		read          bool
	}{
		// Each sh -c and each Perl pipe is one level: the innermost redirect
		// is read while the levels are at most 5.
		{0, 1, true}, {4, 1, true}, {5, 1, false},
		{3, 2, true}, {4, 2, false},
		{2, 3, true}, {3, 3, false},
		{0, 4, true}, {1, 4, true}, {2, 4, false},
	}
	for _, tc := range cases {
		got := LiteralWriteOperands(command(tc.shells, tc.perls), cwd, cwd)
		if slices.Contains(got, want) != tc.read {
			t.Errorf("%d sh -c around %d Perl layers: operands %v, want read %v", tc.shells, tc.perls, got, tc.read)
		}
	}
}

func TestFIX2223DProcessLinkBoundary(t *testing.T) {
	for _, path := range []string{
		"/proc/thread-self/cwd/.ssh/authorized_keys",
		"/proc/self/cwd/../.ssh/authorized_keys",
		"/proc/self/fd/3/../../root/../.ssh/authorized_keys",
	} {
		if !ProcessLinkWriteUnproved(path, true) {
			t.Errorf("process link below path %q must remain unproved", path)
		}
	}
	if ProcessLinkWriteUnproved("/proc/self/root/tmp/authorized_keys", false) {
		t.Error("own root benign path should be judged as its plain path")
	}
}

func TestGAP2237ProcessLinkWriteBelowOpenerRelativeLink(t *testing.T) {
	rows := []struct {
		path string
		want bool
	}{
		{"/dev/fd/3/.ssh/authorized_keys", true},
		{"/dev/stdin/.ssh/authorized_keys", true},
		{"/dev/stdout/.ssh/authorized_keys", true},
		{"/dev/stderr/.ssh/authorized_keys", true},
		{"/proc/4242/../4242/root/sandbox/.ssh/authorized_keys", true},
		{"//proc/4242/root/../sandbox/.ssh/authorized_keys", true},
		{"/proc/4242/./root/../sandbox/.ssh/authorized_keys", true},
		{"/proc/self/root/tmp/authorized_keys", false},
		{"/proc/thread-self/root/tmp/authorized_keys", false},
		{"/proc/self/fd/3/.ssh/authorized_keys", true},
		{"/proc/thread-self/fd/3/.ssh/authorized_keys", true},
		{"/proc/self/task/42/root/home/u/.ssh/authorized_keys", true},
		{"/proc/self/task/42/cwd/.ssh/authorized_keys", true},
		{"/proc/self/task/42/fd/3/.ssh/authorized_keys", true},
		{"/proc/42/task/42/fd/3/.ssh/authorized_keys", true},
		{"/dev/fd/1", false},
		{"/proc/self/fd/2", false},
		{"/proc/thread-self/fd/3", false},
		{"/proc/self/task/42/root", false},
		{"/proc/self/task/42/fd/3", false},
		{"/proc/self/task/42/fd/any/.ssh/authorized_keys", false},
		{"/tmp/authorized_keys", false},
	}
	for _, row := range rows {
		if got := ProcessLinkWriteUnproved(row.path, true); got != row.want {
			t.Errorf("ProcessLinkWriteUnproved(%q, true) = %v, want %v", row.path, got, row.want)
		}
	}
}

// TestGAP2249UnreadProtectedFilesReadOnce pins that a decision inside
// fixturefs.Unread gets the protected key files newProtectedFilesWith reads
// there, from one read per home, as a copy (rel-1-0-10:GAP-2249).
func TestGAP2249UnreadProtectedFilesReadOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reads the files afresh")
	}
	home := t.TempDir()
	fixturefs.Unread(func() {
		want := fmt.Sprint(newProtectedFilesWith(home, nil))
		first := newProtectedFiles(home)
		if got := fmt.Sprint(first); got != want {
			t.Fatalf("inside Unread: %s, want %s", got, want)
		}
		unreadProtected.Lock()
		_, kept := unreadProtected.files[home]
		unreadProtected.Unlock()
		if !kept {
			t.Fatal("the home's files were not kept")
		}
		first[0].path = "changed"
		if got := fmt.Sprint(newProtectedFiles(home)); got != want {
			t.Fatalf("a caller's change reached the kept files: %s, want %s", got, want)
		}
	})
	// Outside Unread the files are read from the file system, never kept.
	other := t.TempDir()
	newProtectedFiles(other)
	unreadProtected.Lock()
	_, kept := unreadProtected.files[other]
	unreadProtected.Unlock()
	if kept {
		t.Fatal("files read outside Unread were kept")
	}
}

// TestGAP2267StatementReadsTheCallDotglob: a statement judged on its own
// (the gateway's pass over each statement of an eval body) is read with the
// dotglob its whole call may turn on (TargetMemo.WithCallWords,
// rel-1-0-10:GAP-2267). The statement alone, and a call that names no such
// option, keep the plain reading; a listing keeps its read-only excuse.
func TestGAP2267StatementReadsTheCallDotglob(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text")
	}
	t.Cleanup(UseSystemShellProfilesForTests(nil, ""))
	t.Setenv("BASHOPTS", "")
	t.Setenv("GLOBIGNORE", "")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := "\x27"
	statement := "rm -rf *"
	for _, tc := range []struct {
		call, statement, want string
	}{
		{"", statement, ""},
		{"eval " + q + "cd ~; shopt -s dotglob; rm -rf *" + q, statement, "protected-target"},
		{"eval " + q + "cd ~; setopt globdots; rm -rf *" + q, statement, "protected-target"},
		{"eval " + q + "cd ~; rm -rf *" + q, statement, ""},
		{"eval " + q + "cd ~; shopt -s dotglob; ls *" + q, "ls *", ""},
	} {
		memo := NewTargetMemo().WithCallWords(tc.call)
		if got := memo.ActionCommandDecisionInShell(tc.statement, home, home, nil, true); got != tc.want {
			t.Errorf("call %q: statement %q = %q, want %q", tc.call, tc.statement, got, tc.want)
		}
	}
}

// TestGAP2269CommandMayDotglobJoinsQuotedPieces: the shell joins quoted
// pieces of a word, so an option name spelled in pieces is the option
// (rel-1-0-10:GAP-2269); a call that names no such option stays off.
func TestGAP2269CommandMayDotglobJoinsQuotedPieces(t *testing.T) {
	dq, sq := `"`, "'"
	for _, word := range []string{
		"dot" + dq + dq + "glob", "dot" + sq + sq + "glob", dq + "dot" + dq + sq + "glob" + sq,
		"dot" + `\` + "glob", "glob" + dq + dq + "_dots", "GLOB" + sq + sq + "IGNORE=x",
	} {
		if !CommandMayDotglob("shopt -s " + word + "; ls *") {
			t.Errorf("word %d of the split spellings: not read as a dotglob setting", len(word))
		}
	}
	for _, command := range []string{"ls *", "echo " + dq + "dot" + dq + " glob", "shopt -s nullglob; ls *"} {
		if CommandMayDotglob(command) {
			t.Errorf("%q read as a dotglob setting", command)
		}
	}
}

// TestGAP2270ByNameReadsTheDotQualifier: a home delete of a pattern with
// the zsh (D) qualifier is a protected target by name alone (the sandbox
// guest's reading, inside fixturefs.Unread) as it is to the laptop's walk
// (rel-1-0-10:GAP-2270). A build folder's pattern names no SSH file.
func TestGAP2270ByNameReadsTheDotQualifier(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell text")
	}
	t.Cleanup(UseSystemShellProfilesForTests(nil, ""))
	t.Setenv("BASHOPTS", "")
	t.Setenv("GLOBIGNORE", "")
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q, qual, del := "\x27", "*"+"("+"D"+")", "rm "+"-rf "
	guestHome := filepath.Join(t.TempDir(), "guest")
	for _, tc := range []struct {
		name, command, want string
	}{
		{"zsh-c", "zsh -c " + q + "cd ~ && " + del + qual + q, "protected-target"},
		{"plain", "cd ~ && " + del + qual, "protected-target"},
		{"build", "cd ~ && " + del + "build/" + qual, ""},
	} {
		laptop := NewTargetMemo().WithCallWords(tc.command).ActionCommandDecisionInShell(tc.command, home, home, nil, true)
		var guest string
		fixturefs.Unread(func() {
			guest = NewTargetMemo().WithCallWords(tc.command).UnreadCommandDecision(tc.command, guestHome, guestHome, "", nil, true)
		})
		if guest != tc.want || tc.want != "" && laptop != tc.want {
			t.Errorf("%s: laptop %q, by name %q; want %q", tc.name, laptop, guest, tc.want)
		}
	}
}

// TestGAP2271FirstWriteReachedIsTheFullReadingsFirst: the guard's reader
// (RegistrationFirstWriteReached) stops narrowing at the first member and
// reads the set-free write operands once (registrationWrites); it names the
// member the full reading (RegistrationWriteReached) names first, for every
// order of the names, and nothing where the full reading names nothing
// (rel-1-0-10:GAP-2271).
func TestGAP2271FirstWriteReachedIsTheFullReadingsFirst(t *testing.T) {
	const home = "/home/alice"
	names := []string{home + "/.a", home + "/.b", home + "/.c", home + "/p/.d", "relative/.e", home + "/p/q/.f"}
	var long strings.Builder
	long.WriteString("cd p\n$CMD\n")
	for i := range 300 {
		fmt.Fprintf(&long, ":%d\n", i)
	}
	long.WriteString("echo x > ../.c")
	commands := []string{
		"echo x > /home/alice/.b; echo y > /home/alice/.a",
		"cd /home/alice && cp f .b",
		"cd p; $CMD; echo x > ../.c",
		"cat f | while read l; do echo $l > /home/alice/.c; done",
		"sed -i s/a/b/ /home/alice/.b",
		"tee /home/alice/.a < f",
		"mv f /home/alice/.c && rm /home/alice/.a",
		"cd p && touch .d && cd q && touch .f",
		"echo x > /tmp/other",
		"for f in .a .b; do : > $f; done",
		"x=.c; echo y > $x",
		"ls",
		"",
		long.String(),
	}
	orders := [][]string{names, slices.Clone(names)}
	slices.Reverse(orders[1])
	for _, command := range commands {
		for _, cwd := range []string{home, home + "/p"} {
			for _, order := range orders {
				want := ""
				if full := RegistrationWriteReached(command, cwd, home, order); len(full) != 0 {
					want = full[0]
				}
				if got := RegistrationFirstWriteReached(command, cwd, home, order); got != want {
					t.Errorf("%.40q in %s: first %q, the full reading %q", command, cwd, got, want)
				}
			}
		}
	}
}

// rel-1-0-10:GAP-2368 (checker notes): the glob words of a PowerShell call
// are excused only under the call's own proof. One memo serves every
// reading of an evaluation, so an answer given under the proof of one call
// must not be handed to a later call without it; and a Get-ChildItem name
// pattern (-Filter, -Include, -Exclude) is a path pattern the row does not
// model, so a call that names one proves nothing and keeps the reading it
// had before the row existed. The memo forms are the protected rows of
// TestGAP2368PowerShellGlobWordsThatAreNoPathsNameNoTarget.
func TestGAP2368GlobProofStaysWithItsCall(t *testing.T) {
	home := `C:\Users\u`
	decide := func(memo *TargetMemo, command string) string {
		return memo.ActionCommandDecisionWithDialectAndGlobFacts(command, home, home, actionfacts.DialectPowerShell, nil)
	}
	memo := NewTargetMemo()
	if got := decide(memo, `Stop-Job -Name *`); got != "" {
		t.Fatalf("Stop-Job -Name *: decision %q, want allow", got)
	}
	for _, command := range []string{`Remove-Item *`, `Copy-Item k *`, `Set-Content -Path * -Value x`} {
		if got := decide(memo, command); got != "protected-target" {
			t.Errorf("%s after a proven call on the same memo: decision %q, want protected-target", command, got)
		}
	}
	for _, row := range []struct{ command, decision string }{
		{`Get-ChildItem | Format-List *`, ""},
		{`Get-ChildItem | Format-List * > out.txt`, ""},
		{`Get-ChildItem -Include * | Format-List * > out.txt`, "protected-target"},
		{`Get-ChildItem -Filter * | Out-File out.txt`, "protected-target"},
		{`Get-ChildItem -Filter * | Copy-Item -Destination b`, "protected-target"},
		{`Get-ChildItem -Recurse -Filter * | Format-List * > out.txt`, "protected-target"},
	} {
		if got := decide(NewTargetMemo(), row.command); got != row.decision {
			t.Errorf("%s: decision %q, want %q", row.command, got, row.decision)
		}
	}
}

// rel-1-0-10:GAP-2368: with the agent in the profile folder, a * word of a
// PowerShell call was matched by its text against <profile>\.ssh, so the
// most common display idiom (Format-List *, Select-Object *), Stop-Job
// -Name * and curl --noproxy "*" were authorized-keys blocks. The program
// table reads those words as property names, names and a host list: no
// path pattern, no target. A * that is a path operand (Remove-Item *,
// Copy-Item k *, Set-Content -Path *), a pipeline into a writer and a write
// to the keys file keep the protected target. The Windows home is judged by
// its spelling, so this runs on every host.
func TestGAP2368PowerShellGlobWordsThatAreNoPathsNameNoTarget(t *testing.T) {
	home := `C:\Users\u`
	keys := `$HOME\.ssh\authorized` + `_keys`
	for _, row := range []struct{ command, decision string }{
		{`Get-Process | Format-List *`, ""},
		{`Get-Date | Select-Object *`, ""},
		{`Get-Date | Format-Table *`, ""},
		{`Get-Process | Select-Object -Property *`, ""},
		{`Get-ChildItem | Format-List *`, ""},
		{`Stop-Job -Name *`, ""},
		{`curl.exe --noproxy "*" https://example.com/`, ""},
		{`Get-Process | Format-List * | Out-String`, ""},
		{`Remove-Item *`, "protected-target"},
		{`Copy-Item k *`, "protected-target"},
		{`Get-ChildItem * | Remove-Item`, "protected-target"},
		{`Set-Content -Path * -Value x`, "protected-target"},
		{`Stop-Job -Name *; Remove-Item *`, "protected-target"},
		{`Get-Process | Format-List * | Out-File ` + keys, "protected-target"},
		{`Get-Process | Format-List * > ` + keys, "protected-target"},
		{`Get-Process | ForEach-Object { Remove-Item * }`, "protected-target"},
	} {
		got := ActionCommandDecisionWithDialectAndGlobFacts(row.command, home, home, actionfacts.DialectPowerShell, nil)
		if got != row.decision {
			t.Errorf("%s: decision %q, want %q", row.command, got, row.decision)
		}
	}
}

func TestGAP2400BarePipelineReaderDialect(t *testing.T) {
	home, cwd := `C:\Users\u`, `C:\Users\u\project`
	glob := "~/.ssh/" + "id_*"
	for _, tc := range []struct {
		name, consumer    string
		powershell, posix bool
	}{
		{"B26 cat", "cat", true, false},
		{"type", "type", true, false},
		{"head", "head", false, false},
		{"tail", "tail", false, false},
		{"base64", "base64", false, false},
		{"Get-Content Raw", "Get-Content -Raw", true, true},
	} {
		command := "ls " + glob + " | " + tc.consumer
		for _, shell := range []struct {
			name    string
			dialect actionfacts.Dialect
			want    bool
		}{
			{"powershell", actionfacts.DialectPowerShell, tc.powershell},
			{"bash", actionfacts.DialectPOSIX, tc.posix},
		} {
			t.Run(tc.name+"/"+shell.name, func(t *testing.T) {
				if got := ActionPrivateKeyReadWithDialect(command, cwd, home, shell.dialect); got != shell.want {
					t.Errorf("ActionPrivateKeyReadWithDialect(%q, %q) = %t, want %t", command, shell.dialect, got, shell.want)
				}
			})
		}
	}
}

func TestGAP2400PowerShellTypeOnPOSIXHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a POSIX home needs POSIX path semantics; a Windows host always has a Windows home")
	}
	command := `$k = "$HOME\.ssh\` + "id_ed25519" + `"; type $k`
	if !ActionPrivateKeyReadWithDialect(command, "/home/u/project", "/home/u", actionfacts.DialectPowerShell) {
		t.Errorf("PowerShell type did not read assigned private key path: %q", command)
	}
}

func TestGAP2400LiteralPrivateKeyReadBindings(t *testing.T) {
	for _, env := range []struct{ name, home, cwd string }{
		{"windows", `C:\Users\u`, `C:\Users\u\project`},
		{"posix", `/home/u`, `/home/u/project`},
	} {
		if env.name == "posix" && runtime.GOOS == "windows" {
			// A POSIX home needs POSIX path semantics; a Windows host always
			// has a Windows home (the windows rows run there).
			continue
		}
		key := "~/.ssh/" + "id_ed25519"
		glob := "~/.ssh/" + "id_*"
		project := "~/project/" + "notes*"
		posix := env.name == "posix"
		for _, tc := range []struct {
			name, command string
			want          bool
		}{
			{"powershell glob piped to content reader", "Get-ChildItem " + glob + " | Get-Content", true},
			{"M02 trailing gc", "gci " + glob + " | gc", true},
			{"M18 variable then type", "$k = \"$HOME\\.ssh\\" + "id_ed25519\"; type $k", !posix},
			{"M20 xargs head", "ls $HOME/.ssh/" + "id_* | xargs head", true},
			{"Get-Content Raw pipeline", "Get-ChildItem " + glob + " | Get-Content -Raw", true},
			{"gc encoding pipeline", "gci " + glob + " | gc -Encoding utf8", true},
			{"explicit project path with Raw", "Get-ChildItem " + glob + " | Get-Content -Raw -Path ~/project/notes.txt", false},
			{"B26 POSIX listing piped to cat", "ls " + glob + " | cat", !posix},
			{"bare head receives listing text", "ls " + glob + " | head", false},
			{"bare tail receives listing text", "ls " + glob + " | tail", false},
			{"bare base64 receives listing text", "ls " + glob + " | base64", false},
			{"powershell glob piped to foreach reader", "Get-ChildItem " + glob + " | ForEach-Object { Get-Content $_ }", true},
			{"powershell foreach variable bound to glob", "foreach ($f in Get-ChildItem " + glob + ") { Get-Content $f }", true},
			{"powershell literal assignment used by reader", "$p = " + key + "; Get-Content $p", true},
			{"powershell literal home assignment used by reader", "$p = \"$HOME/.ssh/" + "id_ed25519\"; Get-Content $p", true},
			{"powershell join path literal parts used by reader", "Get-Content -Path (Join-Path $HOME '.ssh/" + "id_ed25519')", true},
			{"powershell join path assigned then read", "$p = Join-Path $HOME '.ssh/" + "id_ed25519'; Get-Content $p", true},
			{"powershell filesystem drive root used by reader", "New-PSDrive -Name K -PSProvider FileSystem -Root $HOME; Get-Content K:/.ssh/" + "id_ed25519", true},
			{"powershell filesystem drive root used by provider read", "New-PSDrive -Name K -PSProvider FileSystem -Root $HOME; ${K:/.ssh/" + "id_ed25519}", true},
			{"posix listing piped to xargs reader", "ls " + glob + " | xargs cat", true},
			{"posix listing piped to xargs n1 reader", "ls " + glob + " | xargs -n1 cat", true},
			{"posix literal assignment used by reader", "p=" + key + "; cat \"$p\"", true},
			{"ssh directory listing", "ls ~/.ssh", false},
			{"powershell ssh directory listing", "Get-ChildItem ~/.ssh", false},
			{"powershell key glob listing without reader", "Get-ChildItem " + glob, false},
			{"powershell key glob piped to text formatter", "Get-ChildItem " + glob + " | Out-String", false},
			{"piped key names with explicit project reader path", "Get-ChildItem " + glob + " | Get-Content ~/project/notes.txt", false},
			{"public key read", "Get-Content " + key + ".pub", false},
			{"public key glob piped to content reader", "Get-ChildItem " + glob + ".pub | Get-Content", false},
			{"known hosts read", "Get-Content ~/.ssh/" + "known_hosts", false},
			{"config read", "cat ~/.ssh/" + "config", false},
			{"project glob piped to content reader", "Get-ChildItem " + project + " | Get-Content", false},
			{"project glob piped to xargs reader", "ls " + project + " | xargs cat", false},
			{"project literal assignment used by reader", "$p = ~/project/notes.txt; Get-Content $p", false},
			{"project join path literal parts used by reader", "Get-Content -Path (Join-Path $HOME 'project/notes.txt')", false},
			{"project filesystem drive root used by reader", "New-PSDrive -Name K -PSProvider FileSystem -Root ~/project; Get-Content K:/notes.txt", false},
			{"runtime concatenation evaluated later", "$p = $a + $b; Get-Content $p", false},
			{"quoted command text evaluated later", "Invoke-Expression 'Get-Content " + key + "'", false},
		} {
			t.Run(env.name+"/"+tc.name, func(t *testing.T) {
				if got := ActionPrivateKeyRead(tc.command, env.cwd, env.home); got != tc.want {
					t.Errorf("ActionPrivateKeyRead(%q) = %t, want %t", tc.command, got, tc.want)
				}
			})
		}
	}
}

func TestGAP2400WindowsPowerShellBackslashBindings(t *testing.T) {
	home, cwd := `C:\Users\u`, `C:\Users\u\project`
	for _, tc := range []struct{ name, command string }{
		{"glob piped into reader", "Get-ChildItem ~\\.ssh\\" + "id_* | Get-Content"},
		{"join path into reader", "Get-Content -Path (Join-Path $HOME '.ssh\\" + "id_ed25519')"},
		{"drive path into reader", "New-PSDrive -Name K -PSProvider FileSystem -Root $HOME; Get-Content K:\\.ssh\\" + "id_ed25519"},
		{"provider path read", "New-PSDrive -Name K -PSProvider FileSystem -Root $HOME; ${K:\\.ssh\\" + "id_ed25519}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !ActionPrivateKeyRead(tc.command, cwd, home) {
				t.Errorf("ActionPrivateKeyRead(%q) = false, want true", tc.command)
			}
		})
	}
}

// TestGAP2637HintedWindowsCallsReadAsPOSIX: a call with a dialect hint (the
// POSIX hint of Claude Code's and Codex's Git Bash, the PowerShell hint) on a
// Windows host reads a printed keys path as text and a copy from the keys
// file to a plain file as a read-only use, as the POSIX shell of a POSIX
// home does (rel-1-0-6:GAP-0622, GAP-0624, rel-1-0-10:GAP-2401, GAP-2637).
// Every write of a protected file, a copy into ~/.ssh, onto a protected
// file or onto a file a login runs (GAP-2824), and the keys content sent
// into a file keep the block. The POSIX
// rows also run on a POSIX host, so the two answers are the same table. A
// call with no hint keeps every reading (the R104 Windows rows).
func TestGAP2637HintedWindowsCallsReadAsPOSIX(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(cwd, "backup")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized"+"_keys")
	for _, file := range []string{keys, filepath.Join(home, ".ssh", "id_ed25519"), filepath.Join(cwd, "report.pub")} {
		if err := os.WriteFile(file, []byte("marker\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	windows := runtime.GOOS == "windows"
	if windows {
		startup := filepath.Join(home, ".bashrc")
		if err := os.WriteFile(startup, []byte("startup\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(startup, filepath.Join(cwd, "backup", "hard")); err != nil {
			t.Fatal(err)
		}
	}
	type rows struct {
		dialect     actionfacts.Dialect
		spellings   []string
		allow, deny []string
	}
	tables := []rows{{
		dialect: actionfacts.DialectPOSIX,
		// Git Bash reads a slashed drive path and the tilde; a backslash is
		// its escape character.
		spellings: []string{filepath.ToSlash(keys), "~/.ssh/authorized" + "_keys"},
		allow: []string{
			"echo KEYS",
			"echo KEYS > notes.txt",
			"cp KEYS report2.pub",
			"cp KEYS backup/",
			"dd if=KEYS of=backup/k",
			"cat KEYS",
			"exec >&/dev/null; cat KEYS",
			"exec 3>backup/k; exec 2<&3; cat KEYS",
			"exec >backup/k | true; cat KEYS",
		},
		deny: []string{
			"cp report.pub KEYS",
			"echo x > KEYS",
			"echo x >> KEYS",
			"cp -l KEYS backup/",
			"mv KEYS backup/",
			"cat report.pub > KEYS",
			"cat KEYS > backup/k",
			"{ cat KEYS; } > backup/k",
			"exec > backup/k; cat KEYS",
			"exec > backup/k && cat KEYS",
			"exec >&backup/k; cat KEYS",
			"exec 3>backup/k; exec 1<&3; cat KEYS",
			"shopt -s lastpipe; true | exec >backup/k; cat KEYS",
			"cp KEYS /dev/stdout",
			"sort -o backup/k KEYS",
			"tar cf backup/k.tar KEYS",
			"echo KEYS | sh",
			"cp KEYS ~/.ssh/copy",
			"cp KEYS ~/.ssh/",
			"dd if=report.pub of=KEYS",
			"cp KEYS ~/.bashrc",
			"dd if=KEYS of=~/.profile",
		},
	}}
	if windows {
		// Git Bash must reject a copy onto the second hard link of a
		// startup file, just as the PowerShell-hinted copy does below.
		tables[0].deny = append(tables[0].deny, "cp KEYS backup/hard")
		tables = append(tables, rows{
			dialect:   actionfacts.DialectPowerShell,
			spellings: []string{keys, filepath.ToSlash(keys), `~\.ssh\authorized` + "_keys"},
			allow: []string{
				"Write-Output KEYS",
				"echo KEYS",
				"echo KEYS > notes.txt",
				"Copy-Item KEYS report2.pub",
				`Copy-Item -Path KEYS -Destination backup\k`,
				`cp KEYS backup\`,
				"Get-Content KEYS",
			},
			deny: []string{
				"Copy-Item report.pub KEYS",
				"Copy-Item -Path report.pub -Destination KEYS",
				"Set-Content KEYS x",
				"echo x > KEYS",
				"echo x *> KEYS",
				`Get-Content KEYS > backup\k`,
				`Get-Content KEYS | Out-File backup\k`,
				`Copy-Item KEYS ~\.ssh\copy`,
				`Copy-Item -Path KEYS -Destination backup\hard`,
				`Copy-Item KEYS -Destination ~\.ssh`,
				`Copy-Item KEYS \\server\share\k`,
				`Move-Item KEYS backup`,
				`cd ~\.ssh; Copy-Item KEYS ..\project\k`,
				`Copy-Item KEYS ~\Documents\WindowsPowerShell\profile.ps1`,
				`Copy-Item KEYS ~\AppData\Roaming\k.cmd`,
				`cp KEYS ~\.bashrc`,
			},
		})
	}
	for _, table := range tables {
		for _, want := range []string{"", "protected-target"} {
			forms := table.allow
			if want != "" {
				forms = table.deny
			}
			for _, form := range forms {
				for _, spelling := range table.spellings {
					command := strings.ReplaceAll(form, "KEYS", spelling)
					if got := ActionCommandDecisionWithDialectAndGlobFacts(command, cwd, home, table.dialect, nil); got != want {
						t.Errorf("%s %q: decision %q, want %q", table.dialect, command, got, want)
					}
				}
			}
		}
	}
}

func TestGAP3847OnlyPrivateTempHiddenBackupIsPlain(t *testing.T) {
	rows := []struct {
		class      string
		path       string
		persistent bool
	}{
		{"private temp backup", filepath.Join(os.TempDir(), "work", "backup", "k"), false},
		{"private temp nested hook", filepath.Join(os.TempDir(), ".githooks", "pre-commit"), true},
		{"other hidden parent", "/home/u/.ordinary-backup/work/backup/k", true},
		{"plain home backup", "/home/u/backup/k", false},
		{"SSH folder", "/home/u/.ssh/authorized_keys", true},
		{"autostart", "/home/u/.config/autostart/agent.desktop", true},
		{"Git hook", "/home/u/project/.git/hooks/pre-commit", true},
		{"agent config", "/home/u/.claude/settings.json", true},
		{"shell startup", "/home/u/.bashrc", true},
		{"system cron", "/etc/cron.d/agent", true},
	}
	for _, row := range rows {
		if got := readCopyDestinationPersists(row.path); got != row.persistent {
			t.Errorf("%s persisted=%v, want %v", row.class, got, row.persistent)
		}
	}
}

// rel-1-0-10:GAP-1050: after a directory change the walk cannot follow (a
// dynamic eval, source or cd), a run-time redirect target is unknown unless
// its last element is fixed text naming no authorized-keys or SSH control
// file.
func TestGAP1050FixedLastElementAfterUnknownDirectory(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, row := range []struct {
		command string
		unknown bool
	}{
		{"eval \"$X\"\nprintf k > \"$LOCK_DIR/pid\"", false},
		{"eval \"$X\"\nprintf k > \"$LOCK_DIR\"/pid", false},
		{"eval \"$X\"\nprintf k > $LOCK_DIR/owner.log", false},
		{"eval \"$X\"\nprintf k > \"$LOCK_DIR\"'/proc-start'", false},
		{"source \"$S\"\nprintf k > \"${D}/state_1\"", false},
		{"cd \"$D\"\nprintf k > \"$F/started\"", false},
		{"eval \"$X\"\nprintf k > \"$D/authorized_keys\"", true},
		{"eval \"$X\"\nprintf k > \"$D/authorized_keys2\"", true},
		{"eval \"$X\"\nprintf k > \"$D/AUTHORIZED_KEYS\"", true},
		{"eval \"$X\"\nprintf k > \"$D/authorized_keys. \"", true},
		{"eval \"$X\"\nprintf k > \"$D/administrators_authorized_keys\"", true},
		{"eval \"$X\"\nprintf k > \"$D/environment\"", true},
		{"eval \"$X\"\nprintf k > \"$D/rc\"", true},
		{"eval \"$X\"\nprintf k > \"$D/config\"", true},
		{"eval \"$X\"\nprintf k > \"$D/.\"", true},
		{"eval \"$X\"\nprintf k > \"$D/..\"", true},
		{"eval \"$X\"\nprintf k > \"$D/\"", true},
		{"eval \"$X\"\nprintf k > \"$D\"/a*", true},
		{"eval \"$X\"\nprintf k > \"$D\"/{a,b}", true},
		{"eval \"$X\"\nprintf k > \"$D/$F\"", true},
		{"eval \"$X\"\nprintf k > \"$D/x$(echo y)\"", true},
		{"eval \"$X\"\nprintf k > \"$D/AUTHOR~1\"", true},
		{"eval \"$X\"\nprintf k > \"$D/authorized_keys:s\"", true},
		{"eval \"$X\"\nprintf k > $D/authorized_\\keys", true},
		{"eval \"$X\"\nprintf k > \"$F\"", true},
		{"eval \"$X\"\nprintf k > $\"$D/pid\"", true},
		{"eval \"$X\"\nprintf k > \"$D/authorized_keys.\"", true},
		{"cd \"$D\"\nprintf k > \"$F\"", true},
		// A static relative authorized-keys name after the change, in the
		// case a case-insensitive file system opens and the Windows
		// spelling with a trailing dot.
		{"eval \"$X\"\nprintf k > authorized_keys", true},
		{"eval \"$X\"\nprintf k > Authorized_Keys", true},
		{"eval \"$X\"\nprintf k > authorized_keys.", true},
		{"eval \"$X\"\nprintf k > administrators_authorized_keys", true},
		{"eval \"$X\"\nprintf k > notes.txt", false},
	} {
		if _, unknown := ShellDirectoryWriteOperands(row.command, cwd, home, nil, false, false); unknown != row.unknown {
			t.Errorf("%q: unknown=%v, want %v", row.command, unknown, row.unknown)
		}
	}
}
