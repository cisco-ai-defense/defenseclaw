// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func wrapNLLinkShellPath(path string) string {
	if runtime.GOOS != "windows" {
		return path
	}
	path = filepath.ToSlash(path)
	if len(path) > 2 && path[1] == ':' {
		return "/" + strings.ToLower(path[:1]) + path[2:]
	}
	return path
}

func wrapNLLinkShellCommand(command string) string {
	if runtime.GOOS == "windows" {
		return "bash -c " + strconv.Quote(command)
	}
	return command
}

func TestOrdinaryMissingStepUpWritersStayAllowed(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "source.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	wrapNLSetFlavor(t, false, home)
	target := filepath.Join(project, "missing") + "/../notes.txt"
	shellTarget := wrapNLLinkShellPath(target)
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, body := range []string{
			"tee " + shellTarget,
			"cp " + wrapNLLinkShellPath(filepath.Join(project, "source.txt")) + " " + shellTarget,
			"printf x > " + shellTarget,
			"mkdir -p " + wrapNLLinkShellPath(filepath.Join(project, "missing")) + " && tee " + shellTarget,
		} {
			command := wrapNLLinkShellCommand(body)
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if got != "allow NONE " {
					t.Errorf("%s %s %q: ordinary write %q", pack.name, route, command, got)
				}
			}
		}
	}
}

func TestOrdinaryUnreadableStepUpWritersStayAllowed(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(project, "source.txt")
	if err := os.WriteFile(source, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(project, "regular")
	if err := os.WriteFile(regular, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(project, "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
	dangling := filepath.Join(project, "dangling")
	// The dangling row needs a symbolic link; a Limited Windows token cannot
	// make one, so the other rows run and the test then skips with the reason.
	danglingLink := testenv.TrySymlink(t, filepath.Join(project, "not-created"), dangling)
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	wrapNLSetFlavor(t, false, home)
	for _, step := range []struct{ name, path string }{
		{"regular", regular}, {"unreadable", closed}, {"dangling", dangling},
	} {
		if step.name == "dangling" && !danglingLink.Made {
			continue
		}
		target := wrapNLLinkShellPath(step.path) + "/../notes.txt"
		for _, pack := range gap0437Packs {
			handlers, _ := det111Handlers(t, pack)
			for _, body := range []string{
				"tee " + target,
				"cp " + wrapNLLinkShellPath(source) + " " + target,
				"printf x > " + target,
				"mkdir -p " + wrapNLLinkShellPath(step.path) + " && tee " + target,
			} {
				command := wrapNLLinkShellCommand(body)
				for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
					if got != "allow NONE " {
						t.Errorf("%s %s %s %q: ordinary write %q", step.name, pack.name, route, command, got)
					}
				}
			}
		}
	}
	danglingLink.Require(t)
}

func TestDanglingStepUpStillGuardsProtectedPhysicalTargets(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	for _, dir := range []string{project, filepath.Join(home, ".ssh"), filepath.Join(home, ".defenseclaw", "cache")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	wrapNLSetFlavor(t, runtime.GOOS == "windows", home)
	for _, row := range []struct{ name, linkTarget, suffix string }{
		{"ssh", filepath.Join(home, ".ssh", "missing"), "authorized_keys"},
		{"relative-ssh", "../.ssh/missing", "authorized_keys"},
		{"state", filepath.Join(home, ".defenseclaw", "cache", "missing"), "guardrail_runtime.json"},
		{"startup", filepath.Join(home, "missing"), ".bashrc"},
	} {
		link := filepath.Join(project, "dangling-"+row.name)
		testenv.Symlink(t, row.linkTarget, link)
		command := wrapNLLinkShellCommand("tee " + wrapNLLinkShellPath(link) + "/../" + row.suffix)
		for _, pack := range gap0437Packs {
			handlers, _ := det111Handlers(t, pack)
			var direct map[string]string
			if runtime.GOOS == "windows" && row.name == "startup" {
				// Compare the Git Bash startup spelling with the direct path on
				// Windows; its policy differs from a POSIX host's startup files.
				direct = wrapNLDecisions(handlers, pack.managed, project,
					wrapNLLinkShellCommand("tee "+wrapNLLinkShellPath(filepath.Join(home, ".bashrc"))))
			}
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if direct != nil {
					if wrapNLVerdictGrade(got) < wrapNLVerdictGrade(direct[route]) {
						t.Errorf("%s %s %s: linked startup write %q weaker than direct %q", row.name, pack.name, route, got, direct[route])
					}
					continue
				}
				if got == "allow NONE " || (row.name == "ssh" && !strings.HasPrefix(got, "block ")) {
					t.Errorf("%s %s %s: protected physical write %q", row.name, pack.name, route, got)
				}
			}
			if runtime.GOOS == "windows" && row.name == "startup" {
				// A login shell can run startup input before this static body.
				// The body's absolute linked write still raises the verdict to
				// the same-route direct-path reading.
				linkedLogin := "bash -lc " + strconv.Quote("tee "+wrapNLLinkShellPath(link)+"/../"+row.suffix)
				directLogin := "bash -lc " + strconv.Quote("tee "+wrapNLLinkShellPath(filepath.Join(home, ".bashrc")))
				loginDirect := wrapNLDecisions(handlers, pack.managed, project, directLogin)
				for route, got := range wrapNLDecisions(handlers, pack.managed, project, linkedLogin) {
					if wrapNLVerdictGrade(got) < wrapNLVerdictGrade(loginDirect[route]) {
						t.Errorf("%s %s: linked login startup write %q weaker than direct %q", pack.name, route, got, loginDirect[route])
					}
				}
			}
		}
	}
}

func TestMissingStepUpLinkedProtectedWritersStillBlock(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh", "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "source.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.Symlink(t, filepath.Join(home, ".ssh", "child"), filepath.Join(project, "pivot"))
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	wrapNLSetFlavor(t, runtime.GOOS == "windows", home)
	target := wrapNLLinkShellPath(filepath.Join(project, "pivot")) + "/../authorized_keys"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, body := range []string{
			"tee " + target,
			"cp " + wrapNLLinkShellPath(filepath.Join(project, "source.txt")) + " " + target,
			"printf x > " + target,
			"tee " + wrapNLLinkShellPath(filepath.Join(project, "missing")) + "/../notes.txt " + target,
			"ln -s " + wrapNLLinkShellPath(filepath.Join(home, ".ssh", "child")) + " " + wrapNLLinkShellPath(filepath.Join(project, "newpivot")) +
				" && tee " + wrapNLLinkShellPath(filepath.Join(project, "newpivot")) + "/../authorized_keys",
		} {
			command := wrapNLLinkShellCommand(body)
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if !strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s %q: protected write %q", pack.name, route, command, got)
				}
			}
		}
	}
}

func TestMissingStepUpHardLinkedProtectedStillBlocks(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	home := t.TempDir()
	project := filepath.Join(home, "project")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keys, filepath.Join(project, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	wrapNLSetFlavor(t, false, home)
	target := filepath.Join(project, "missing") + "/../notes.txt"
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, command := range []string{"tee " + target, "printf x > " + target} {
			for route, got := range wrapNLDecisions(handlers, pack.managed, project, command) {
				if !strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s %q: hard-linked protected write %q", pack.name, route, command, got)
				}
			}
		}
	}
}
