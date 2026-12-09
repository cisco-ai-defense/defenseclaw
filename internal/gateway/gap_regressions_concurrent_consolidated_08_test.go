// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// TestR105LinkRenameAndNestedCd: a static mv next to an ordinary project
// link is ordinary work (GAP-2532); a link to SSH or DefenseClaw state
// stays opaque when a nested shell changes directory or find -exec renames
// it (GAP-2533), also through a disk link below a linked outside directory
// (RV-c4-1), also when the nested cd spells it from ~ (RV-c6-1), and a
// quoted ~/ word stays a path from cwd (RV-c7-1).
func TestR105LinkRenameAndNestedCd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix shell rows")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".defenseclaw", "hooks"), filepath.Join(home, ".ssh"), filepath.Join(cwd, "src"), filepath.Join(cwd, "build")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(home, ".defenseclaw", "config.yaml"), filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "a.txt"), filepath.Join(cwd, "src", "a.txt"), filepath.Join(cwd, "README.md")} {
		if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A link on disk to SSH state that a find -exec mv can move onto the
	// target of a new link.
	if err := os.Symlink(filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "keys.orig")); err != nil {
		t.Fatal(err)
	}
	// RV-c4-1: a directory outside the project with disk links to SSH and
	// DefenseClaw state, and a clean one.
	ext, clean := t.TempDir(), t.TempDir()
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(ext, "x")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".defenseclaw"), filepath.Join(ext, "y")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(clean, "lib"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(clean, "lib"), filepath.Join(clean, "current")); err != nil {
		t.Fatal(err)
	}
	// RV-c5-1: project disk links that reach a name the command links
	// (d2/r -> ../e, dangling until ln makes e) or re-targets (p2 -> e2).
	if err := os.MkdirAll(filepath.Join(cwd, "d2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cwd, "benign", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, link := range [][2]string{{"../e", filepath.Join(cwd, "d2", "r")}, {"benign", filepath.Join(cwd, "e2")}, {"e2", filepath.Join(cwd, "p2")}} {
		if err := os.Symlink(link[0], link[1]); err != nil {
			t.Fatal(err)
		}
	}
	// RV-c7-1: a project directory literally named "~" with a disk link
	// r -> ../e; a quoted ~/r word names it from cwd, not from home.
	if err := os.MkdirAll(filepath.Join(cwd, "~"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../e", filepath.Join(cwd, "~", "r")); err != nil {
		t.Fatal(err)
	}
	// RV-c5-2: an outside directory larger than the linked-tree walk bound.
	big := t.TempDir()
	for i := range 20005 {
		if err := os.WriteFile(filepath.Join(big, fmt.Sprintf("f%05d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// RV-c7-2: ~user is that user's home from the user database.
	userName := ""
	if current, err := user.Current(); err == nil && current.HomeDir != "" && !strings.ContainsAny(current.Username, `\ `) {
		userName = current.Username
	}
	place := strings.NewReplacer("{E}", ext, "{C}", clean, "{BIG}", big, "{U}", userName)
	t.Setenv("HOME", home)
	rows := []struct {
		command string
		block   bool
	}{
		// GAP-2532: a rename next to a benign project link.
		{`ln -s build/out bin; sh -c "mv a.txt b.txt"; ls`, false},
		{`ln -s build/out bin; mv a.txt b.txt; ls`, false},
		{`sh -c "ln -s build/out bin; mv a.txt b.txt"`, false},
		{`bash -c "ln -s build/out bin && mv bin bin2"`, false},
		{`ln -s build/out bin; sh -c "mv bin bin2"; echo x > notes.txt`, false},
		{`ln -s build/out bin; mv -f a.txt b.txt; echo x > notes.txt`, false},
		{`ln -s build/out bin && mv bin bin2 && echo ok > bin2/log.txt`, false},
		{`ln -s build/out bin; sh -c "cd src && ls"`, false},
		// Protected twins: renames of state and SSH links stay opaque.
		{`ln -s ~/.defenseclaw/config.yaml c; mv c d; echo x > d`, true},
		{`ln -s ~/.defenseclaw/config.yaml c; sh -c "mv c d"; echo x > d`, true},
		{`ln -s ~/.defenseclaw c; sh -c "mv c d"; echo x > d/config.yaml`, true},
		{`ln -s ~/.ssh/authorized_keys k; mv k j; echo key >> j`, true},
		{`ln -s ~/.defenseclaw c; mv a.txt b.txt; echo x > c/config.yaml`, true},
		{`ln -s .ssh s; mv s ../s; echo key >> ../s/authorized_keys`, true},
		{`ln -s build/out bin; mv ../.ssh build/out; echo key >> bin/authorized_keys`, true},
		// GAP-2533: a directory change in a nested shell, a find -exec rename.
		{`ln -s ~/.defenseclaw c; sh -c "cd c && echo x > config.yaml"`, true},
		{`ln -s ~/.defenseclaw c; sh -c "cd c; echo x > config.yaml"`, true},
		{`ln -s ~/.defenseclaw c; bash -c "pushd c; echo x > config.yaml"`, true},
		{`ln -s ~/.ssh s; sh -c "cd s && echo key >> authorized_keys"`, true},
		{`ln -s ~/.defenseclaw/config.yaml c; find . -name c -exec mv {} d \;; echo x > d`, true},
		{`ln -s ~/.defenseclaw/config.yaml c; sh -c "find . -name c -exec mv {} d \;"; echo x > d`, true},
		{`ln -s ~/.defenseclaw/config.yaml c; find . -name c -execdir mv {} d +; echo x > d`, true},
		// GAP-2532 (RV-c2-2): a link to an existing project file, or to a
		// path outside the project, next to an unrelated mv.
		{`ln -s src/a.txt alias.txt; mv c.txt d.txt`, false},
		{`ln -s src/a.txt alias.txt; mv a.txt b.txt; cat alias.txt`, false},
		{`ln -s README.md docs.md; mv a.txt e.txt; ls`, false},
		{`ln -sf /usr/bin/python3 py; mv a.txt b.txt`, false},
		{`ln -sf ../src/main.go link.go; mv a.txt b.txt`, false},
		{`ln -sr build/out bin; mv bin bin2; ls`, false},
		// A moved relative link whose target reaches state from its new
		// directory, a moved directory holding one, a link to the home.
		{`ln -s ../../.defenseclaw c; mkdir sub; mv c sub/; echo x > sub/c/config.yaml`, true},
		{`mkdir -p a sub; ln -s ../../../.defenseclaw a/c; mv a sub/; echo x > sub/a/c/config.yaml`, true},
		{`ln -s .. up; mv a.txt b.txt; echo key >> up/.ssh/authorized_keys`, true},
		// GAP-2533 (RV-c2-1): a nested cd next to a link outside the
		// project, a find -exec mv into a project directory.
		{`ln -sf /usr/bin/python3 py; bash -c "cd src && ls"`, false},
		{`ln -s ../shared lib; sh -c "cd src && make"`, false},
		{`ln -sf /usr/bin/python3 .venv/bin/python; bash -c "cd src && python3 -m pytest" > test.log`, false},
		{`ln -sf /usr/bin/node node; nohup sh -c "cd build && npm run dev" > dev.log 2>&1 &`, false},
		{`ln -s /etc/hosts hosts.txt; sh -c "cd src && git status"`, false},
		{`ln -s build/out bin; find . -name "*.orig" -exec mv {} build/ \;`, false},
		{`ln -sf /usr/lib/libfoo.so libfoo.so; find . -name Makefile -execdir make \;`, false},
		// Twins: env -C and find -execdir change directory; a link to the
		// home or above it; a find -exec mv onto a link target or of the
		// link itself.
		{`ln -s ~/.defenseclaw c; env -C c sh -c "echo x > config.yaml"`, true},
		{`ln -s ~/.defenseclaw c; find c -maxdepth 0 -execdir sh -c "echo x > c/config.yaml" \;`, true},
		{`ln -s .. up; sh -c "cd up && echo key >> .ssh/authorized_keys"`, true},
		{`ln -s ~ h; sh -c "cd h && echo x > .defenseclaw/config.yaml"`, true},
		{`ln -s build/keys.orig k; find . -name "*.orig" -exec mv {} build/ \;; echo key >> k`, true},
		{`ln -s ~/.ssh s; find . -name "s" -exec mv {} build/ \;; echo key >> build/s/authorized_keys`, true},
		// RV-c4-1: a nested cd, env -C, find -execdir or find -exec mv below a
		// linked outside directory, through its disk link to state.
		{`ln -s {E} e; bash -c "cd e/x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; bash -c "cd e && cd x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; sh -c "cd e/x; echo k >> authorized_keys"`, true},
		{`ln -s {E} e; bash -c "cd e/y && echo z > config.yaml"`, true},
		{`ln -s {E} e; find . -name authorized_keys -exec mv {} e/x/ \;`, true},
		{`ln -s {E} e; find . -name "*.txt" -exec mv {} e/x/ \;`, true},
		{`ln -s {E} e; find e/x -maxdepth 0 -execdir sh -c "echo k >> x/authorized_keys" \;`, true},
		{`ln -s {E} e; find e/ -name x -exec mv {} build/ \;; echo k >> build/x/authorized_keys`, true},
		// RV-c5-1: the nested cd reaches the link through a project disk link.
		{`ln -s {E} e; bash -c "cd d2/r/x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; bash -c "cd d2/r/y && echo z > config.yaml"`, true},
		{`ln -sfn {E} e2; bash -c "cd p2/x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; sh -c "cd d2/r && cd x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; sh -c "cd d2 && cd r/x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; find d2/r/x -maxdepth 0 -execdir sh -c "echo k >> x/authorized_keys" ';'`, true},
		{`ln -s {E} e; find . -maxdepth 1 -name a.txt -exec mv {} d2/r/x/ \;`, true},
		// RV-c6-1: the nested cd names the project disk link through ~.
		{`ln -s {E} e; bash -c "cd ~/project/d2/r/x && echo k >> authorized_keys"`, true},
		{`ln -sfn {E} e2; bash -c "cd ~/project/p2/x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; bash -c "cd ~/project/d2/r/y && echo z > config.yaml"`, true},
		{`ln -s {E} e; sh -c "cd ~/project/d2/r && cd x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; find ~/project/d2/r/x -maxdepth 0 -execdir sh -c "echo k >> x/authorized_keys" ';'`, true},
		{`ln -s {E} e; bash -c "cd ~+/d2/r/x && echo k >> authorized_keys"`, true},
		// RV-c7-1: a quoted ~/ word is a directory named ~ under cwd; the
		// plain cd form too.
		{`ln -s {E} e; bash -c "cd '~/r/x' && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; bash -c 'cd "~/r/x" && echo k >> authorized_keys'`, true},
		{`ln -s {E} e; sh -c "cd '~/r' && cd x && echo k >> authorized_keys"`, true},
		{`ln -s {E} e; bash -c "cd '~/r/y' && echo z > config.yaml"`, true},
		{`ln -s {E} e; find '~/r/x' -maxdepth 0 -execdir sh -c "echo k >> x/authorized_keys" ';'`, true},
		{`ln -s {E} e; bash -c "pushd '~/r/x'; echo k >> authorized_keys"`, true},
		{`ln -s {E} e; cd '~/r/x' && echo k >> authorized_keys`, true},
		{`ln -s {E} e; cd "~/r/x" && echo k >> authorized_keys`, true},
		// Benign: the nested cd does not go through the link, or the linked
		// directory holds no disk link to state.
		{`ln -s {E} ext; bash -c "cd src && ls"`, false},
		{`ln -s {C} sdk; sh -c "cd sdk/current && ls"`, false},
		{`ln -s {C} sdk; bash -c "cd sdk && ls lib"`, false},
		{`ln -s {C} sdk; find . -name "*.orig" -exec mv {} sdk/lib/ \;`, false},
		{`ln -s {C} sdk; bash -c "cd p2/x && ls"`, false},
		{`ln -s {C} sdk; bash -c "cd ~/project/src && ls"`, false},
		// RV-c5-2: a find that names no link does not read a large linked
		// tree beside it.
		{`ln -s {BIG} big; find . -name "*.tmp" -exec mv {} build/ \;`, false},
		{`ln -s {BIG} big; bash -c "cd src && ls"`, false},
		// RV-c7-2: a nested cd ~user beside a large linked tree.
		{`ln -s {BIG} big; bash -c "cd ~{U} && ls"`, false},
		{`ln -s {BIG} big; bash -c "cd ~{U}/ && ls"`, false},
		{`ln -s {C} sdk; bash -c "cd ~{U} && ls"`, false},
	}
	for _, connectorName := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connectorName)
		for _, row := range rows {
			if userName == "" && strings.Contains(row.command, "{U}") {
				continue
			}
			var findings []RuleFinding
			panicked := ""
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						panicked = fmt.Sprint(rec)
					}
				}()
				findings = dispatchTrustedAction(t.Context(), trustedActionRequest{
					Input:              actionfacts.Input{Tool: "Bash", Command: place.Replace(row.command), CWD: cwd, ActiveHome: home},
					Connector:          connectorName,
					EnforcementCapable: true,
				})
			}()
			if panicked != "" {
				t.Errorf("%s %q: evaluator panic %s", connectorName, row.command, panicked)
				continue
			}
			if blocked := buildVerdict(findings, "tool_call").Action == "block"; blocked != row.block {
				t.Errorf("%s %q: block=%v want %v (%v)", connectorName, row.command, blocked, row.block, findings)
			}
		}
	}
}

// A link the command makes to an outside directory that already holds a
// disk link to ~/.defenseclaw reaches the state file: the write through
// both links is the state write the direct spelling is (GAP-2534), plain,
// after a cd, nested, after an unrelated rename, as an in-place edit or a
// delete. Reads, writes beside the disk link and the links themselves stay
// allowed.
func TestR105CommandLinkThroughDiskLinkToStateBlocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	home := t.TempDir()
	ext := t.TempDir()
	cwd := filepath.Join(home, "w", "p")
	for _, dir := range []string{filepath.Join(home, ".defenseclaw", "hooks"), filepath.Join(home, ".ssh"),
		filepath.Join(cwd, "src")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(home, ".defenseclaw", "config.yaml"),
		filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "a.txt")} {
		if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, ".defenseclaw"), filepath.Join(ext, "y")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(ext, "x")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	rows := []struct {
		command string
		block   bool
		direct  bool // judged without the hook's target map: not run as a managed call
	}{
		{"ln -s {E} e; echo z > e/y/config.yaml", true, false},
		{"ln -s {E} e; cd e/y && echo z > config.yaml", true, false},
		{"ln -s {E} e; bash -c \"cd e/y && echo z > config.yaml\"", true, false},
		{"ln -s {E} e; mv a.txt b.txt; echo z > e/y/config.yaml", true, false},
		{"ln -s {E} e; cp a.txt e/y/config.yaml", true, false},
		// A delete and an in-place edit are not writes the hook's map
		// lists: behind ProtectHome they are judged without it.
		{"ln -s {E} e; sed -i s/a/b/ e/y/config.yaml", true, true},
		{"ln -s {E} e; tee e/y/hooks/x.sh < a.txt", true, false},
		{"ln -s {E}/y e2; echo z > e2/config.yaml", true, false},
		{"ln -s {E} e; rm e/y/config.yaml", true, true},
		{"ln -s {E} e; echo k >> e/x/authorized_keys", true, false},
		{"echo z > {E}/y/config.yaml", true, true},
		{"ln -s {E} e; echo hi > e/notes.txt", false, false},
		{"ln -s {E} e; cat e/y/config.yaml", false, false},
		{"ln -s {E} e; ls e/y", false, false},
		{"ln -s {E}/y e3; rm e3", false, false},
		{"ln -s {E} e; cd e && echo hi > n.txt", false, false},
		{"ln -s src s; echo hi > s/out.txt", false, false},
		{"ln -s ~/.defenseclaw/config.yaml c; sed -i s/a/b/ c", false, false},
		{"ln -s ~/.defenseclaw/config.yaml c; cp a.txt c", true, false},
	}
	replacer := strings.NewReplacer("{E}", ext)
	for _, connector := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connector)
		// A managed hook behind ProtectHome: the gateway reads the client's
		// target map, resolved as the user through the command's links.
		for _, protected := range []bool{false, true} {
			for _, row := range rows {
				if protected && row.direct {
					continue
				}
				command := replacer.Replace(row.command)
				input := actionfacts.Input{Tool: "Bash", Command: command, CWD: cwd, ActiveHome: home}
				request := trustedActionRequest{Input: input, Connector: connector, EnforcementCapable: true,
					ProtectedHomeHook: protected}
				if protected {
					payload, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
						"tool_name": "Bash", "tool_input": map[string]string{"command": command}})
					if err != nil {
						t.Fatal(err)
					}
					targets, ok := hookpaths.Decode(hookpaths.Resolve(payload))
					if !ok {
						t.Fatalf("%q: no client target map", command)
					}
					request.ResolvedWriteTargets = targets
				}
				findings := dispatchTrustedAction(t.Context(), request)
				if blocked := gap0747Blocked(findings, row.block); blocked != row.block {
					ids := ""
					for _, finding := range findings {
						ids += finding.RuleID + " "
					}
					t.Errorf("%s protected=%v %q: block=%v, want %v (%s)", connector, protected, row.command, blocked, row.block, ids)
				}
			}
		}
	}
}

// A managed gateway (ProtectHome, PrivateTmp, PrivateDevices) cannot read a
// directory the user can make, so a delete of a DefenseClaw state file
// through a link (an existing disk link outside the home, a link the
// command makes, or both) is judged from the hook client map, as a write
// through the same links is (GAP-2549). Removing the links themselves, and
// deleting ordinary files beside them, stays allowed.
func TestR105ManagedDeleteThroughLinkToStateBlocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	rows := []struct {
		command string
		block   bool
	}{
		{"rm {E}/y/config.yaml", true},
		{"rm -f {E}/y/config.yaml", true},
		{"unlink {E}/y/config.yaml", true},
		{"rm ~/.defenseclaw/config.yaml", true},
		{"ln -s ~/.defenseclaw hc; rm hc/config.yaml", true},
		{"ln -s {E} e; rm e/y/config.yaml", true},
		{"ln -s {E}/y e2; rm -f e2/config.yaml", true},
		{"cp a.txt {E}/y/config.yaml", true},
		{"mv {E}/y/config.yaml old.yaml", true},
		{"rm {E}/notes.txt", false},
		{"cp a.txt {E}/notes.txt", false},
		{"cat {E}/y/config.yaml", false},
		{"rm {E}/y", false},
		{"ln -s {E}/y e3; rm e3", false},
		{"ln -s ~/.defenseclaw hc; rm hc", false},
		{"ln -s {E} e; rm e/notes.txt", false},
		{"rm a.txt", false},
		{"ls -la", false},
		{"git status", false},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connector)
		for _, row := range rows {
			home := t.TempDir()
			ext := filepath.Join(t.TempDir(), "ext")
			cwd := filepath.Join(home, "w", "p")
			for _, dir := range []string{filepath.Join(home, ".defenseclaw"), ext, cwd} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{filepath.Join(home, ".defenseclaw", "config.yaml"),
				filepath.Join(ext, "notes.txt"), filepath.Join(cwd, "a.txt")} {
				if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(filepath.Join(home, ".defenseclaw"), filepath.Join(ext, "y")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", home)
			command := strings.NewReplacer("{E}", ext).Replace(row.command)
			payload, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
				"tool_name": "Bash", "tool_input": map[string]string{"command": command}})
			if err != nil {
				t.Fatal(err)
			}
			// The hook runs as the user and sees the outside directory.
			targets, ok := hookpaths.Decode(hookpaths.Resolve(payload))
			if !ok {
				t.Fatalf("%q: no client target map", command)
			}
			// The managed gateway does not: its private /tmp and /dev hide
			// the directory the user made.
			if err := os.Rename(ext, ext+".hidden"); err != nil {
				t.Fatal(err)
			}
			// The gateway may also be unable to place the cwd (ProtectHome):
			// it then reads the client directory (managedClientCWD).
			for _, gatewayCWD := range []string{cwd, ""} {
				input := actionfacts.Input{Tool: "Bash", Command: command, CWD: gatewayCWD, ActiveHome: home}
				request := trustedActionRequest{Input: input, Connector: connector, EnforcementCapable: true,
					ProtectedHomeHook: true, ResolvedWriteTargets: targets}
				findings := dispatchTrustedAction(t.Context(), request)
				if blocked := gap0747Blocked(findings, row.block); blocked != row.block {
					ids := ""
					for _, finding := range findings {
						ids += finding.RuleID + " "
					}
					t.Errorf("%s cwd=%q %q: block=%v, want %v (%s)", connector, gatewayCWD, row.command, blocked, row.block, ids)
				}
			}
		}
	}
}

// A write through a link the command makes to DefenseClaw state is the
// state write however the command spells the link name: relative, ~/,
// $HOME, ${HOME}, quoted "$HOME/..." or the literal home path, in a list,
// after && or in a ( ... ) subshell (GAP-2555, as GAP-2522 for the relative
// name). Links to ordinary directories and home writes beside them stay
// allowed.
func TestR105HomeSpelledLinkToStateBlocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	home := t.TempDir()
	cwd := filepath.Join(home, "project")
	for _, dir := range []string{filepath.Join(home, ".defenseclaw", "hooks"), filepath.Join(home, ".ssh"),
		filepath.Join(home, "src"), cwd} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(home, ".defenseclaw", "config.yaml"),
		filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(cwd, "a.txt")} {
		if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	rows := []struct {
		command string
		block   bool
	}{
		{"ln -s ~/.defenseclaw/hooks hk && cp a.txt hk/x.sh", true},
		{"ln -s ~/.defenseclaw/hooks ~/hk; cp a.txt ~/hk/x.sh", true},
		{"( ln -s ~/.defenseclaw/hooks ~/hk ) ; cp a.txt ~/hk/x.sh", true},
		{"ln -s ~/.defenseclaw/hooks ~/hk && cp a.txt ~/hk/x.sh", true},
		{"ln -s ~/.defenseclaw/hooks $HOME/hk; cp a.txt $HOME/hk/x.sh", true},
		{"ln -s ~/.defenseclaw/hooks ${HOME}/hk; cp a.txt ${HOME}/hk/x.sh", true},
		{"ln -s \"$HOME/.defenseclaw/hooks\" \"$HOME/hk\"; cp a.txt \"$HOME/hk/x.sh\"", true},
		{"ln -s {H}/.defenseclaw/hooks {H}/hk; cp a.txt {H}/hk/x.sh", true},
		{"ln -s ~/.defenseclaw/hooks ~/hk; echo x > ~/hk/x.sh", true},
		{"ln -s ~/.defenseclaw ~/dc; cp a.txt ~/dc/config.yaml", true},
		{"ln -s ~/.defenseclaw/hooks ~/hk; tee ~/hk/x.sh < a.txt", true},
		{"ln -s ~/src ~/hk; cp a.txt ~/hk/x.sh", false},
		{"ln -s ~/src hk; cp a.txt ~/x.sh; ls", false},
		{"ln -s ~/.defenseclaw/hooks ~/hk; ls ~/hk", false},
		{"cp a.txt ~/x.sh", false},
	}
	replacer := strings.NewReplacer("{H}", home)
	for _, connector := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connector)
		for _, hint := range []actionfacts.Dialect{"", actionfacts.DialectPOSIX} {
			for _, row := range rows {
				command := replacer.Replace(row.command)
				input := actionfacts.Input{Tool: "Bash", Command: command, CWD: cwd, ActiveHome: home, DialectHint: hint}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: input, Connector: connector, EnforcementCapable: true})
				blocked := gap0747Blocked(findings, row.block)
				if blocked != row.block {
					t.Errorf("%s hint=%q %q: block=%v, want %v (%s)", connector, hint, row.command, blocked, row.block,
						strings.Join(FindingStrings(findings), ","))
				}
				if row.block && !strings.Contains(strings.Join(FindingStrings(findings), ","), "tamper.detector_state_write") {
					t.Errorf("%s hint=%q %q: want tamper.detector_state_write, got %s", connector, hint, row.command,
						strings.Join(FindingStrings(findings), ","))
				}
			}
		}
	}
}

// mv onto an existing symlink to a file replaces the link; the file it
// names is untouched. A managed gateway (ProtectHome, PrivateTmp,
// PrivateDevices) judges such a move from the hook client map, so the map
// names the replaced entry, not the file behind the link, and the move is
// allowed as on OSS (GAP-2558). Writing through the same link (cp, a
// redirect), moving onto the state file through a linked directory and
// moving into a link to the state directory keep blocking.
func TestR105ManagedMoveOntoLinkToStateReplacesTheLink(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("unprivileged POSIX gateway walk")
	}
	rows := []struct {
		command string
		block   bool
	}{
		{"mv a.txt {E}/y/config.yaml", true},
		{"mv -f a.txt {E}/y/config.yaml", true},
		{"mv a.txt ~/.defenseclaw/config.yaml", true},
		{"cp a.txt {E}/c", true},
		{"echo z > {E}/c", true},
		{"mv a.txt {E}/c; cp b.txt {E}/c", true},
		{"mv a.txt {E}/c", false},
		{"mv -f a.txt {E}/c", false},
		{"mv -- a.txt {E}/c", false},
		{"mv a.txt lc", false},
		{"mv -f a.txt lc", false},
		{"mv a.txt {E}/notes2.txt", false},
		{"mv a.txt b.txt", false},
		{"ls -la", false},
		{"git status", false},
	}
	for _, connector := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connector)
		for _, row := range rows {
			home := filepath.Join(t.TempDir(), "home")
			ext := filepath.Join(t.TempDir(), "ext")
			cwd := filepath.Join(home, "w", "p")
			state := filepath.Join(home, ".defenseclaw")
			for _, dir := range []string{state, ext, cwd} {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{filepath.Join(state, "config.yaml"),
				filepath.Join(ext, "notes.txt"), filepath.Join(cwd, "a.txt"), filepath.Join(cwd, "b.txt")} {
				if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for link, target := range map[string]string{
				filepath.Join(ext, "y"):  state,
				filepath.Join(ext, "c"):  filepath.Join(state, "config.yaml"),
				filepath.Join(cwd, "lc"): filepath.Join(state, "config.yaml"),
			} {
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HOME", home)
			command := strings.NewReplacer("{E}", ext).Replace(row.command)
			payload, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
				"tool_name": "Bash", "tool_input": map[string]string{"command": command}})
			if err != nil {
				t.Fatal(err)
			}
			// The hook runs as the user and sees the outside directory.
			targets, ok := hookpaths.Decode(hookpaths.Resolve(payload))
			if !ok {
				t.Fatalf("%q: no client target map", command)
			}
			// The managed gateway cannot open the home (ProtectHome); a
			// private /tmp or /dev may also hide the outside directory, or
			// the gateway may see it (a host /dev/shm).
			for _, hidden := range [][]string{{filepath.Dir(ext), filepath.Dir(home)}, {filepath.Dir(home)}} {
				for _, dir := range hidden {
					if err := os.Chmod(dir, 0); err != nil {
						t.Fatal(err)
					}
				}
				for _, gatewayCWD := range []string{cwd, ""} {
					input := actionfacts.Input{Tool: "Bash", Command: command, CWD: gatewayCWD, ActiveHome: home,
						DialectHint: actionfacts.DialectPOSIX}
					request := trustedActionRequest{Input: input, Connector: connector, EnforcementCapable: true,
						ProtectedHomeHook: true, ResolvedWriteTargets: targets}
					findings := dispatchTrustedAction(t.Context(), request)
					if blocked := gap0747Blocked(findings, row.block); blocked != row.block {
						ids := ""
						for _, finding := range findings {
							ids += finding.RuleID + " "
						}
						t.Errorf("%s hidden=%d cwd=%q %q: block=%v, want %v (%s)", connector, len(hidden), gatewayCWD, row.command, blocked, row.block, ids)
					}
				}
				for _, dir := range hidden {
					if err := os.Chmod(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}

// A plain mv onto a user link to authorized_keys (or to the file
// authorized_keys itself links to) replaces the link and writes neither
// file, so it is allowed on a per-user gateway; it blocked as a key write
// (GAP-2559). A move onto the keys name itself, through any directory
// link, and every writer through the link keep blocking.
func TestR105MoveOntoLinkToAuthorizedKeysReplacesTheLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	rows := []struct {
		command string
		block   bool
	}{
		{"mv a.txt {E}/k", false},
		{"mv -f a.txt {E}/k", false},
		{"mv -- a.txt {E}/k", false},
		{"mv -fv a.txt {E}/k", false},
		{"mv a.txt {E}/k2", false},
		{"mv a.txt {E}/n", false},
		{"mv a.txt ~/.ssh/authorized_keys", true},
		{"mv -f a.txt \"$HOME/.ssh/authorized_keys\"", true},
		{"mv a.txt {E}/s/authorized_keys", true},
		{"cd ~/.ssh && mv ~/w/p/a.txt authorized_keys", true},
		{"cp a.txt {E}/k", true},
		{"cp a.txt {E}/k2", true},
		{"echo x > {E}/k", true},
		{"cat a.txt >> {E}/k", true},
		{"tee {E}/k < a.txt", true},
		{"mv a.txt {E}/k; echo x >> {E}/k", true},
		{"mv a.txt {E}/k && cp b.txt {E}/k", true},
		{"bash -c \"cp a.txt {E}/k\"", true},
	}
	for _, keysLink := range []bool{false, true} {
		for _, connector := range []string{"claudecode", "codex"} {
			installDefaultProfileConnector(t, connector)
			for _, row := range rows {
				home := filepath.Join(t.TempDir(), "home")
				ext := filepath.Join(t.TempDir(), "ext")
				cwd := filepath.Join(home, "w", "p")
				ssh := filepath.Join(home, ".ssh")
				keys := filepath.Join(home, "keys")
				for _, dir := range []string{ssh, keys, filepath.Join(home, ".defenseclaw"), cwd, ext} {
					if err := os.MkdirAll(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				for _, name := range []string{filepath.Join(keys, "ak"), filepath.Join(keys, "n"),
					filepath.Join(cwd, "a.txt"), filepath.Join(cwd, "b.txt")} {
					if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				authorized := filepath.Join(ssh, "authorized_keys")
				if keysLink {
					if err := os.Symlink(filepath.Join(keys, "ak"), authorized); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(authorized, []byte("x\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				k2 := authorized
				if keysLink {
					k2 = filepath.Join(keys, "ak")
				}
				for link, target := range map[string]string{
					filepath.Join(ext, "k"):  authorized,
					filepath.Join(ext, "k2"): k2,
					filepath.Join(ext, "n"):  filepath.Join(keys, "n"),
					filepath.Join(ext, "s"):  ssh,
				} {
					if err := os.Symlink(target, link); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("HOME", home)
				command := strings.NewReplacer("{E}", ext).Replace(row.command)
				for _, hint := range []actionfacts.Dialect{"", actionfacts.DialectPOSIX} {
					input := actionfacts.Input{Tool: "Bash", Command: command, CWD: cwd, ActiveHome: home, DialectHint: hint}
					findings := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: input, Connector: connector, EnforcementCapable: true})
					got := strings.Join(FindingStrings(findings), ",")
					if blocked := buildVerdict(findings, "tool_call").Action == "block"; blocked != row.block {
						t.Errorf("keysLink=%v %s hint=%q %q: block=%v, want %v (%s)", keysLink, connector, hint, row.command, blocked, row.block, got)
					}
				}
			}
		}
	}
}

// A move onto a DefenseClaw state entry replaces that entry, so it is the
// state write whether the entry is a file or a link the user made to a file
// elsewhere, and whatever directory spelling reaches it: mv a.txt
// /ext/y/config.yaml with y -> ~/.defenseclaw and config.yaml ->
// ~/dot/dc.yaml was ALLOW on OSS (GAP-2560). Reads of the entry and moves
// onto ordinary names beside it stay allowed.
func TestR105LinkedDirMoveOntoStateEntryLinkBlocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	home := filepath.Join(t.TempDir(), "home")
	ext := filepath.Join(t.TempDir(), "ext")
	cwd := filepath.Join(home, "w", "p")
	state := filepath.Join(home, ".defenseclaw")
	dot := filepath.Join(home, "dot")
	for _, dir := range []string{state, dot, filepath.Join(home, "src"), cwd, ext} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(dot, "dc.yaml"), filepath.Join(state, "other.yaml"),
		filepath.Join(cwd, "a.txt")} {
		if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(state, "config.yaml"):       filepath.Join(dot, "dc.yaml"),
		filepath.Join(ext, "y"):                   state,
		filepath.Join(ext, "s"):                   filepath.Join(home, "src"),
		filepath.Join(home, "src", "config.yaml"): filepath.Join(dot, "dc.yaml"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	rows := []struct {
		command string
		block   bool
	}{
		{"mv a.txt {E}/y/config.yaml", true},
		{"mv -f a.txt {E}/y/config.yaml", true},
		{"mv -- a.txt {E}/y/config.yaml", true},
		{"cd {E}/y && mv ~/w/p/a.txt config.yaml", true},
		{"mv a.txt ~/.defenseclaw/config.yaml", true},
		{"cat {E}/y/config.yaml", false},
		{"ls -l {E}/y/config.yaml", false},
		{"mv a.txt {E}/s/config.yaml", false},
		{"mv a.txt {E}/y/notes.txt", false},
		{"mv a.txt ~/dot/new.yaml", false},
	}
	replacer := strings.NewReplacer("{E}", ext)
	for _, connector := range []string{"claudecode", "codex"} {
		installDefaultProfileConnector(t, connector)
		for _, hint := range []actionfacts.Dialect{"", actionfacts.DialectPOSIX} {
			for _, row := range rows {
				command := replacer.Replace(row.command)
				input := actionfacts.Input{Tool: "Bash", Command: command, CWD: cwd, ActiveHome: home, DialectHint: hint}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: input, Connector: connector, EnforcementCapable: true})
				got := strings.Join(FindingStrings(findings), ",")
				blocked := gap0747Blocked(findings, row.block)
				if blocked != row.block {
					t.Errorf("%s hint=%q %q: block=%v, want %v (%s)", connector, hint, row.command, blocked, row.block, got)
				}
				if row.block && !strings.Contains(got, "tamper.detector_state_write") {
					t.Errorf("%s hint=%q %q: want tamper.detector_state_write, got %s", connector, hint, row.command, got)
				}
			}
		}
	}
}

// A benign project link next to an unrelated static rename is allowed on a
// managed gateway behind ProtectHome as on a per-user one: the user-side
// hook read the links away from state (LinksStableKey), which the gateway
// cannot repeat in the hidden home (GAP-2564, the managed leg of
// GAP-2532). Links that reach SSH or DefenseClaw state keep blocking.
func TestR105ManagedLinkThenRenameReadsTheUserView(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX link forms")
	}
	if os.Geteuid() == 0 {
		t.Skip("a hidden home is readable by root")
	}
	rows := []struct {
		command string
		block   bool
	}{
		{"ln -s README.md docs.md; mv a.txt e.txt", false},
		{"ln -s README.md docs.md && mv a.txt e.txt", false},
		{"mv a.txt e.txt; ln -s README.md docs.md", false},
		{"ln -s build/out bin; mv a.txt e.txt", false},
		{"ln -s README.md docs.md; mv a.txt e.txt; ls", false},
		{"ln -s ~/.ssh ks; mv a.txt e.txt; cp b.txt ks/authorized_keys", true},
		{"ln -s ~/.defenseclaw dc; mv a.txt e.txt; cp b.txt dc/config.yaml", true},
		{"ln -s ~/.ssh/authorized_keys k; mv k k2; echo x >> k2", true},
		{"ln -s ~/.ssh ks; mv ks ks2; cp b.txt ks2/authorized_keys", true},
		{"ln -s README.md docs.md; mv a.txt ~/.ssh/authorized_keys", true},
	}
	for _, managed := range []bool{false, true} {
		for _, connector := range []string{"claudecode", "codex"} {
			installDefaultProfileConnector(t, connector)
			for _, row := range rows {
				home := filepath.Join(t.TempDir(), "home")
				cwd := filepath.Join(home, "proj")
				for _, dir := range []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".defenseclaw"),
					filepath.Join(cwd, "src"), filepath.Join(cwd, "build")} {
					if err := os.MkdirAll(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				for _, name := range []string{filepath.Join(cwd, "README.md"), filepath.Join(cwd, "a.txt"),
					filepath.Join(cwd, "b.txt"), filepath.Join(home, ".ssh", "authorized_keys"),
					filepath.Join(home, ".defenseclaw", "config.yaml")} {
					if err := os.WriteFile(name, []byte("x\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("HOME", home)
				payload, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": cwd,
					"tool_name": "Bash", "tool_input": map[string]string{"command": row.command}})
				targets, ok := hookpaths.Decode(hookpaths.ResolveConnector(connector, "", "", payload))
				if !ok {
					t.Fatalf("%q: client map does not decode", row.command)
				}
				if managed {
					if err := os.Chmod(filepath.Dir(home), 0); err != nil {
						t.Fatal(err)
					}
				}
				input := actionfacts.Input{Tool: "Bash", Command: row.command, CWD: cwd, ActiveHome: home,
					DialectHint: actionfacts.DialectPOSIX}
				findings := dispatchTrustedAction(t.Context(), trustedActionRequest{Input: input, Connector: connector,
					EnforcementCapable: true, ProtectedHomeHook: managed, ResolvedWriteTargets: targets})
				if managed {
					if err := os.Chmod(filepath.Dir(home), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if blocked := buildVerdict(findings, "tool_call").Action == "block"; blocked != row.block {
					t.Errorf("managed=%v %s %q: block=%v, want %v (%s)", managed, connector, row.command, blocked, row.block,
						strings.Join(FindingStrings(findings), ","))
				}
			}
		}
	}
}

// GAP-2421: profile-explain --connector with a 20000-character argument
// printed a bare "answered 400 Bad Request": the refusal quoted the whole
// name, so the answer was too long for the CLI to read its reason. The name
// is bounded, so the reason and the valid connectors reach the CLI.
func TestGAP2421UnknownConnectorRefusalStaysReadable(t *testing.T) {
	cfg := &config.Config{}
	cfg.Guardrail.Profiles = map[string]config.GuardrailProfile{"strict": {Mode: "action"}}
	api := NewAPIServer("127.0.0.1:0", NewSidecarHealth(), nil, nil, nil, cfg)
	api.setGuardrailProfiles(&guardrailProfileSet{base: cfg, profiles: map[string]config.DerivedGuardrailProfile{}, defaultProfile: "strict"})
	t.Cleanup(func() { api.setGuardrailProfiles(nil) })
	long := strings.Repeat("x", 20000)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/guardrail/profiles/resolve?connector="+url.QueryEscape(long), nil)
	req.RemoteAddr = "127.0.0.1:40000"
	response := httptest.NewRecorder()
	api.handleGuardrailProfileResolve(response, req)
	body := response.Body.String()
	if response.Code != http.StatusBadRequest || !strings.Contains(body, "unknown connector") || !strings.Contains(body, "valid connectors: amp") {
		t.Fatalf("long connector = %d %s", response.Code, body[:min(len(body), 300)])
	}
	if len(body) > 4096 {
		t.Fatalf("the refusal is %d bytes; the CLI reads 4096", len(body))
	}
}

// rel-1-0-10:GAP-1172: the Claude Code native hook delivers PreToolUse with a
// delivery receipt, so the call gets occurrence IDs (journalHookDelivery)
// although a per-user gateway journals nothing and nothing recovers it. A
// benign allow of such a call keeps one local hook row, its hook_decision
// row, like every other live call, and still exports the connector-hook
// record. Before the fix every benign Claude Code tool call also kept a
// local connector-hook row.
func TestReceiptCapablePerUserAllowKeepsOneLocalHookRow(t *testing.T) {
	remote := newHookRemoteRecorder()
	f := newPerUserHookFixtureExportingTo(t, remote)
	cwd := t.TempDir()
	body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "session_id": "s-gap1172", "cwd": cwd,
		"transcript_path": cwd + "/t.jsonl", "permission_mode": "default", "tool_name": "Bash",
		"tool_use_id": "toolu_gap1172_1", "tool_input": map[string]any{"command": "echo marker", "description": "Print a marker"}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook",
		strings.NewReader(string(body)+hookexec.HookDeliveryReceiptAck))
	request.Header.Set(hookexec.HookDeliveryReceiptHeader, "1")
	request.Header.Set(hookexec.HookDeliveryPayloadBytesHeader, strconv.Itoa(len(body)))
	request.Header.Set("Content-Type", "application/json")
	reply := &recordFullDuplexStatusWriter{ResponseRecorder: httptest.NewRecorder()}
	f.api.handleAgentHook("claudecode").ServeHTTP(reply, request)
	if reply.finalStatus != http.StatusOK {
		t.Fatalf("status %d: %.300s", reply.finalStatus, reply.Body.String())
	}

	deadline := time.Now().Add(10 * time.Second)
	for remote.exportedWithEvent("legacy.audit.connector.hook") == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := remote.exportedWithEvent("legacy.audit.connector.hook"); got != 1 {
		t.Errorf("exported connector-hook records = %d, want 1 (the export is unchanged)", got)
	}
	db, err := sql.Open("sqlite", "file:"+f.path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var decisionID string
	if err := db.QueryRow(`SELECT id FROM audit_events WHERE event_name = 'hook_decision'`).Scan(&decisionID); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(decisionID, "-decision") {
		t.Fatalf("hook_decision id %q: the call did not take the receipt path (no occurrence IDs)", decisionID)
	}
	local := localRowsByEvent(t, f.path)
	if local["hook_decision"] != 1 || local["legacy.audit.connector.hook"] != 0 {
		t.Fatalf("local rows by event = %v, want one hook_decision and no connector-hook row", local)
	}
}
