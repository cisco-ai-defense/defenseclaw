// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// GAP-2287: a write through a link the same command makes keeps the spelling
// the kernel follows, so the write proofs resolve the link first: a dot-dot
// that steps out of the link, and a plain write through a link to a process
// link. Without the link, the dot-dot is cleaned as before (GAP-2274), and a
// mv/install/rsync destination outside process links is not listed
// (GAP-2275).
func TestGAP2287LiteralWritesKeepSameCommandLinkSteps(t *testing.T) {
	key := "authorized_" + "keys"
	if runtime.GOOS == "windows" {
		gap2287WindowsLiteralWriteRows(t, key)
		return
	}
	const cwd, home = "/sandbox/app", "/sandbox"
	for _, writer := range []string{"mv /tmp/k", "install /tmp/k", "rsync /tmp/k", "cp /tmp/k"} {
		for _, row := range []struct{ link, dest, want string }{
			{"ln -s /proc/self/cwd L", "L/../.ssh/" + key, cwd + "/L/../.ssh/" + key},
			{"ln -s /proc/self/cwd/.. L", "L/.ssh/" + key, cwd + "/L/.ssh/" + key},
			{"ln -s /sandbox/.ssh/x L", "L/../" + key, cwd + "/L/../" + key},
		} {
			command := row.link + " && " + writer + " " + row.dest
			if got := LiteralWriteOperands(command, cwd, home); !slices.Contains(got, row.want) {
				t.Errorf("%q: literal writes %q, want %s among them", command, got, row.want)
			}
		}
	}
	for _, command := range []string{
		"mv a.txt x/../notes.txt",
		"install a.txt x/../notes.txt",
		"rsync -a src/ x/../backup/",
	} {
		if got := LiteralWriteOperands(command, cwd, home); len(got) != 0 {
			t.Errorf("%q: literal writes %q, want none (GAP-2275)", command, got)
		}
	}
	// A plain write through a link to a plain folder stays with the link
	// reader; only the link name of the ln call is listed.
	if got := LiteralWriteOperands("ln -s /sandbox/out L && mv a.txt L/b.txt", cwd, home); slices.Contains(got, cwd+"/L/b.txt") {
		t.Errorf("a move through a link to a plain folder is listed: %q", got)
	}
	if got := LiteralWriteOperands("cp a.txt x/../notes.txt", cwd, home); !slices.Equal(got, []string{cwd + "/notes.txt"}) {
		t.Errorf("cp through a plain x/..: literal writes %q, want the cleaned name (GAP-2274)", got)
	}
}

// gap2287WindowsLiteralWriteRows are the rows of
// TestGAP2287LiteralWritesKeepSameCommandLinkSteps from a drive folder. A
// Windows host has no process links and reads a dot-dot step by name
// (dotDotReadsLexically): a cp through a link the same command makes writes
// the file the cleaned spelling names, whatever the link reaches; a mv,
// install or rsync destination is not listed, as GAP-2275 lists none without
// a link to follow; the link name of the ln call is listed (rel-1-0-10:GAP-2308).
func gap2287WindowsLiteralWriteRows(t *testing.T, key string) {
	t.Helper()
	cwd := filepath.Join(`C:\`, "sandbox", "app")
	home := filepath.Dir(cwd)
	at := func(parts ...string) string {
		return filepath.ToSlash(filepath.Join(append([]string{cwd}, parts...)...))
	}
	listed := func(command string) []string {
		got := LiteralWriteOperands(command, cwd, home)
		for i := range got {
			got[i] = filepath.ToSlash(got[i])
		}
		return got
	}
	process := "/proc/self/" + "cwd"
	drive := filepath.ToSlash(filepath.Join(home, ".ssh", "x"))
	for _, row := range []struct{ link, dest, want string }{
		{"ln -s " + process + " L", "L/../.ssh/" + key, at(".ssh", key)},
		{"ln -s " + drive + " L", "L/../" + key, at(key)},
	} {
		command := row.link + " && cp /tmp/k " + row.dest
		if got := listed(command); !slices.Contains(got, row.want) || !slices.Contains(got, at("L")) {
			t.Errorf("%q: literal writes %q, want %s and the link name among them", command, got, row.want)
		}
		for _, writer := range []string{"mv /tmp/k", "install /tmp/k", "rsync /tmp/k"} {
			command := row.link + " && " + writer + " " + row.dest
			if got := listed(command); !slices.Equal(got, []string{at("L")}) {
				t.Errorf("%q: literal writes %q, want only the link name %s (GAP-2275)", command, got, at("L"))
			}
		}
	}
	for _, command := range []string{
		"mv a.txt x/../notes.txt",
		"install a.txt x/../notes.txt",
		"rsync -a src/ x/../backup/",
	} {
		if got := listed(command); len(got) != 0 {
			t.Errorf("%q: literal writes %q, want none (GAP-2275)", command, got)
		}
	}
	if got := listed("cp a.txt x/../notes.txt"); !slices.Equal(got, []string{at("notes.txt")}) {
		t.Errorf("cp through a plain x/..: literal writes %q, want the cleaned name (GAP-2274)", got)
	}
}

func TestGAP2287LinkBeforeStep(t *testing.T) {
	made := madeLinks{"/w/L": "/proc/self/cwd", "/w/P": "/srv/plain"}
	for _, row := range []struct {
		path string
		want bool
	}{
		{"/w/L/x", true},
		{"/w/P/../x", true},
		{"/w/P/x", false},
		{"/w/Q/../x", false},
		{"/w/x", false},
		{"rel/../x", false},
	} {
		if got := made.linkBeforeStep(row.path); got != row.want {
			t.Errorf("linkBeforeStep(%q) = %t, want %t", row.path, got, row.want)
		}
	}
	var none madeLinks
	if none.linkBeforeStep("/w/L/x") {
		t.Error("no made link and no dot-dot: no link to follow")
	}
	dir := t.TempDir()
	err := os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "disk"))
	if runtime.GOOS == "windows" {
		// Windows reads a dot-dot step after a link by name
		// (dotDotReadsLexically): the spelling is cleaned there, in either
		// separator (rel-1-0-10:GAP-2309). An account that may not make a
		// link (a Limited token) has read the rows above.
		if err != nil {
			return
		}
		for _, path := range []string{filepath.Join(dir, "disk") + `\..\x`, filepath.ToSlash(filepath.Join(dir, "disk")) + "/../x"} {
			if none.linkBeforeStep(path) {
				t.Errorf("linkBeforeStep(%q) on Windows: a dot-dot after a link on disk is read by name", path)
			}
		}
		return
	}
	if err != nil {
		t.Skip(err)
	}
	if !none.linkBeforeStep(filepath.Join(dir, "disk") + "/../x") {
		t.Error("a dot-dot after a link on disk keeps its spelling")
	}
}

// GAP-2288: the hook config guard gets the cleaned destination of a move,
// install or sync spelled through x/.., and nothing for a plain spelling.
func TestGAP2288DotDotMoveDestinations(t *testing.T) {
	home := t.TempDir()
	cwd := filepath.Join(home, "app")
	want := filepath.Join(cwd, ".claude", "settings.json")
	for _, writer := range []string{"mv /tmp/s", "install /tmp/s", "rsync /tmp/s", "install -m 600 /tmp/s", "mv -t x/../.claude /tmp/settings.json"} {
		// The folder in the shell spelling an agent writes (C:/... on Windows).
		for _, dest := range []string{" x/../.claude/settings.json", " " + filepath.ToSlash(cwd) + "/x/../.claude/settings.json"} {
			command := writer + dest
			if writer == "mv -t x/../.claude /tmp/settings.json" {
				command = writer
			}
			got := DotDotMoveDestinations(command, cwd, home)
			for i := range got {
				got[i] = filepath.FromSlash(got[i])
			}
			if !slices.Equal(got, []string{want}) {
				t.Errorf("%q: %q, want [%s]", command, got, want)
			}
		}
	}
	for _, command := range []string{"mv /tmp/s .claude/settings.json", "cp /tmp/s x/../.claude/settings.json", "mv /tmp/s $D/../x"} {
		if got := DotDotMoveDestinations(command, cwd, home); len(got) != 0 {
			t.Errorf("%q: %q, want none", command, got)
		}
	}
}

// CHK-T6-2287 H1: once the command makes a link, linkBeforeStep read each
// part of a placed path by joining every part before it, so a long path cost
// its length squared: a 60 KB command (under actionfacts.MaxCommandBytes) took
// seconds. The walk keeps a running prefix now, so it costs one pass.
func TestGAP2287LinkBeforeStepScale(t *testing.T) {
	cwd, home, out := "/sandbox/app", "/sandbox", "/srv/out"
	if runtime.GOOS == "windows" {
		// The same rows from a drive folder, with a drive link target
		// (rel-1-0-10:GAP-2310).
		cwd = filepath.Join(`C:\`, "sandbox", "app")
		home, out = filepath.Dir(cwd), "C:/srv/out"
	}
	long := strings.Repeat("d/", 29000)
	made := madeLinks{"/w/L": "/srv/out"}
	for _, path := range []string{"/w/L/" + long + "f", "/w/L/" + long + "../f", "/w/" + long[:40000] + strings.Repeat("x/../", 3000) + "f"} {
		if allocs := testing.AllocsPerRun(3, func() { made.linkBeforeStep(path) }); allocs > 64 {
			t.Errorf("linkBeforeStep of a %d-byte path: %.0f allocations, want a few (one pass, not one per part)", len(path), allocs)
		}
	}
	// The squared walk took about 4 s on this path in a plain build against
	// 8 ms for one pass. A -race build runs the one pass up to about 80
	// times slower (631 ms best of three on a hosted race runner, CI run
	// 46219699704), and a busy host stretches any window, so the bound is
	// 250 ms plain, 2 s under -race, times the host slowdown: the squared
	// walk stays far over it in either build.
	bound := 250 * time.Millisecond
	if raceDetector {
		bound = 2 * time.Second
	}
	bound = testenv.Scale(bound, testenv.HostSlowdown())
	for _, row := range []struct {
		name string
		run  func() int
	}{
		{"cp through a made link", func() int {
			return len(LiteralWriteOperands("ln -s "+out+" L && cp a.txt L/"+long+"f", cwd, home))
		}},
		{"mv dot-dot through a made link", func() int {
			return len(LiteralWriteOperands("ln -s "+out+" L && mv a.txt L/"+long+"../f", cwd, home))
		}},
		{"guard mv dot-dot through a made link", func() int {
			return len(DotDotMoveDestinations("ln -s "+out+" L && mv a.txt L/"+long+"../f", cwd, home))
		}},
	} {
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			if row.run() == 0 {
				t.Errorf("%s: no write read", row.name)
			}
			best = min(best, time.Since(start))
		}
		t.Logf("%s: %v", row.name, best)
		if best > bound {
			t.Errorf("%s, a %d-byte path: %v, want one pass (well under %v)", row.name, len(long), best, bound)
		}
	}
}
