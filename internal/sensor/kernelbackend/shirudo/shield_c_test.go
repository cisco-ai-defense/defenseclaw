//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// The shield's own matcher (read_names, glob_matches, pattern_matches and
// anchor_matches from agent-shield.bpf.c), compiled for this host with a
// small main, decides on Go-encoded rodata. The tests compare it with Go.
const shieldHarnessHead = `#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
typedef uint8_t __u8; typedef uint16_t __u16; typedef uint32_t __u32; typedef uint64_t __u64; typedef int32_t __s32;
#include "policy.h"
#define __noinline
#undef __always_inline
#define __always_inline inline
#define NAME_MAX 255
struct qstr { unsigned int len; const unsigned char *name; };
struct dentry { struct qstr d_name; struct dentry *d_parent; };
static long bpf_probe_read_kernel(void *dst, __u32 n, const void *src) { memcpy(dst, src, n); return 0; }
static struct dc_shield_policy dc_policy;
`

// Each input line is "ino dev" then the names leaf first, tab separated;
// the last name is the root (its own parent). Each output line is the
// target bits, the agent pattern bits and the connector an exec anchors.
const shieldHarnessMain = `
int main(int argc, char **argv) {
	FILE *f = fopen(argv[1], "rb");
	if (!f || fread(&dc_policy, 1, sizeof(dc_policy), f) != sizeof(dc_policy)) { printf("READFAIL\n"); return 2; }
	fclose(f);
	char line[4096];
	while (fgets(line, sizeof line, stdin)) {
		line[strcspn(line, "\n")] = 0;
		struct dentry d[8]; char *parts[9] = {0}; int n = 0;
		for (char *tok = strtok(line, "\t"); tok && n < 9; tok = strtok(NULL, "\t")) parts[n++] = tok;
		if (n < 2) { printf("BADLINE\n"); continue; }
		unsigned long long ino = 0; unsigned int dev = 0;
		sscanf(parts[0], "%llu %u", &ino, &dev);
		for (int i = 1; i < n; i++) {
			d[i-1].d_name.len = strlen(parts[i]); d[i-1].d_name.name = (const unsigned char *)parts[i];
			d[i-1].d_parent = i + 1 < n ? &d[i] : &d[i-1];
		}
		struct dc_names names = {};
		read_names(&d[0], &names);
		printf("T");
		for (__u32 t = 0; t < dc_policy.nr_targets; t++) printf("%d", pattern_matches(&dc_policy.targets[t].file, &names));
		printf(" A");
		for (__u32 a = 0; a < dc_policy.nr_agents; a++) printf("%d", pattern_matches(&dc_policy.agents[a].exe, &names));
		__u32 connector = 0;
		for (__u32 a = 0; a < dc_policy.nr_anchors && a < DC_ANCHOR_MAX; a++)
			if (anchor_matches(&dc_policy.anchors[a], &names, ino, dev, &connector)) break;
		printf(" X%u\n", connector);
	}
	return 0;
}
`

func shieldSourceDir() string {
	return filepath.Join("..", "..", "..", "..", "shields", "defenseclaw-agent-shield")
}

func buildShieldHarness(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler on this host: the shield's matcher is compared with Go where one is")
	}
	src, err := os.ReadFile(filepath.Join(shieldSourceDir(), "agent-shield.bpf.c"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	from, to := strings.Index(s, "/* The first and last bytes"), strings.Index(s, "/* End of the matcher")
	if from < 0 || to < from {
		t.Fatal("agent-shield.bpf.c lost the matcher markers")
	}
	body := s[from:to]
	// counters() reads a BPF map; the matcher does not use it.
	if i, j := strings.Index(body, "static __always_inline struct dc_counters"), strings.Index(body, "static __noinline int read_names"); i >= 0 && j > i {
		body = body[:i] + body[j:]
	}
	dir := t.TempDir()
	c := filepath.Join(dir, "harness.c")
	if err := os.WriteFile(c, []byte(shieldHarnessHead+body+shieldHarnessMain), 0o600); err != nil {
		t.Fatal(err)
	}
	include, err := filepath.Abs(shieldSourceDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "harness")
	if out, err := exec.Command(cc, "-std=gnu11", "-O1", "-Wall", "-Werror", "-I", include, "-o", bin, c).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	return bin
}

// kernelNames are the names read_names sees: leaf first, with "/" for the
// root of the filesystem or of the mount at mountRoot.
func kernelNames(file, mountRoot string) []string {
	file = path.Clean(file)
	var names []string
	for len(names) < 8 {
		if file == "/" || file == mountRoot {
			return append(names, "/")
		}
		names = append(names, path.Base(file))
		file = path.Dir(file)
	}
	return names
}

type shieldCase struct {
	file, mountRoot string
	id              FileID
}

func runShieldHarness(t *testing.T, bin string, p Policy, cases []shieldCase) []string {
	t.Helper()
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(t.TempDir(), PolicyFilename)
	if err := os.WriteFile(policy, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var in bytes.Buffer
	for _, c := range cases {
		fmt.Fprintf(&in, "%d %d\t%s\n", c.id.Ino, c.id.Dev, strings.Join(kernelNames(c.file, c.mountRoot), "\t"))
	}
	cmd := exec.Command(bin, policy)
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("harness: %v %s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("harness answered %d of %d cases: %s", len(lines), len(cases), out)
	}
	return lines
}

func goShieldRow(p Policy, c shieldCase) string {
	var b strings.Builder
	b.WriteString("T")
	for _, target := range p.Targets {
		fmt.Fprintf(&b, "%d", btoi(target.File.Match(c.file)))
	}
	b.WriteString(" A")
	for _, agent := range p.Agents {
		fmt.Fprintf(&b, "%d", btoi(agent.Exe.Match(c.file)))
	}
	connector, _ := p.Anchored(c.file, c.id)
	fmt.Fprintf(&b, " X%d", connector)
	return b.String()
}

// shieldPlan is a host with a native Codex, a versioned native Claude Code
// and a native OpenCode for one account, and the AWS credentials control
// on.
func shieldPlan(t *testing.T) (Policy, string) {
	t.Helper()
	in := catalogPlanInput(t)
	home := in.Homes[1001]
	in.Installs = append(in.Installs,
		kernelpolicy.Install{UID: 1001, Connector: "claudecode", Native: []string{home + "/.local/share/claude/versions/2.1.3"}},
		kernelpolicy.Install{UID: 1001, Connector: "opencode", Native: []string{home + "/.opencode/bin/opencode"}},
	)
	in.Controls = []string{awsCredID}
	p, err := BuildPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Anchors) != 3 {
		t.Fatalf("anchors %+v", p.Anchors)
	}
	return p, home
}

// The real C anchor and Go agree that an agent exec is the planned file
// under its agent's names: a copy elsewhere with the same last names, or a
// new file beside the planned one, is not an agent; a hard link of the
// planned file at a matching path is.
func TestShieldAnchorsOnThePlannedFile(t *testing.T) {
	bin := buildShieldHarness(t)
	p, home := shieldPlan(t)
	claude := home + "/.local/share/claude/versions/2.1.3"
	opencode := home + "/.opencode/bin/opencode"
	cases := []struct {
		shieldCase
		agent bool
	}{
		{shieldCase{file: "/usr/bin/codex", id: pathID("/usr/bin/codex")}, true},
		{shieldCase{file: claude, id: pathID(claude)}, true},
		{shieldCase{file: opencode, id: pathID(opencode)}, true},
		// Forged copies: same last names, another inode.
		{shieldCase{file: "/tmp/x/share/claude/versions/anything", id: pathID("/tmp/x/share/claude/versions/anything")}, false},
		{shieldCase{file: "/dev/shm/q/.local/share/claude/versions/9", id: pathID("/dev/shm/q/.local/share/claude/versions/9")}, false},
		{shieldCase{file: "/tmp/dev/.opencode/bin/opencode", id: pathID("/tmp/dev/.opencode/bin/opencode")}, false},
		{shieldCase{file: "/tmp/w/usr/bin/codex", id: pathID("/tmp/w/usr/bin/codex")}, false},
		// The same inode number on another device is another file.
		{shieldCase{file: "/usr/bin/codex", id: FileID{Dev: testDev + 1, Ino: pathID("/usr/bin/codex").Ino}}, false},
		// An update's new file beside the planned one: stale, not an agent.
		{shieldCase{file: home + "/.local/share/claude/versions/2.1.4", id: pathID(home + "/.local/share/claude/versions/2.1.4")}, false},
		// Hard links of the planned file: the agent itself where its names
		// match, nothing elsewhere.
		{shieldCase{file: "/tmp/x/share/claude/versions/linked", id: pathID(claude)}, true},
		{shieldCase{file: "/tmp/x/bin/claude", id: pathID(claude)}, false},
		// A planned file under another agent's names is not that agent.
		{shieldCase{file: "/tmp/x/share/claude/versions/codex", id: pathID("/usr/bin/codex")}, false},
	}
	var in []shieldCase
	for _, c := range cases {
		in = append(in, c.shieldCase)
	}
	got := runShieldHarness(t, bin, p, in)
	for i, c := range cases {
		if want := goShieldRow(p, c.shieldCase); got[i] != want {
			t.Errorf("%s: C %s, Go %s", c.file, got[i], want)
		}
		if anchored := !strings.HasSuffix(got[i], " X0"); anchored != c.agent {
			t.Errorf("%s (inode %d): agent = %v, want %v", c.file, c.id.Ino, anchored, c.agent)
		}
	}
}

// Go models the root folder's name "/" as the kernel reads it, and a mount
// root inside a home hides its name from the shield: the plan refuses such
// a home, because nothing would match there.
func TestShieldNamesAtRootsMatchGo(t *testing.T) {
	bin := buildShieldHarness(t)
	p, home := shieldPlan(t)
	for _, extra := range []string{"*/settings.json", "*/*/hosts.yml", "settings.json"} {
		p.Targets = append(p.Targets, Target{File: mustParse(t, extra), Connectors: 1, Ops: OpOpenWrite})
	}
	var cases []shieldCase
	for _, file := range []string{"/settings.json", "/a/settings.json", "/hosts.yml", "/gh/hosts.yml", "/x/gh/hosts.yml",
		home + "/.aws/credentials", home + "/.claude/settings.json", "/srv/x/dev/.aws/credentials", "/usr/bin/codex"} {
		cases = append(cases, shieldCase{file: file, id: pathID(file)})
	}
	got := runShieldHarness(t, bin, p, cases)
	for i, c := range cases {
		if want := goShieldRow(p, c); got[i] != want {
			t.Errorf("%s: C %s, Go %s", c.file, got[i], want)
		}
	}
	// The same home as the root of its own mount: the kernel sees "/" for
	// it, so its credentials and its agent never match.
	cred := shieldCase{file: home + "/.aws/credentials", mountRoot: home}
	agent := shieldCase{file: home + "/.opencode/bin/opencode", mountRoot: home, id: pathID(home + "/.opencode/bin/opencode")}
	rows := runShieldHarness(t, bin, p, []shieldCase{cred, agent})
	credTarget := -1
	for i, target := range p.Targets {
		if target.File.Match(cred.file) && target.Ops&OpOpenRead != 0 {
			credTarget = i
		}
	}
	if credTarget < 0 || rows[0][1+credTarget] != '0' {
		t.Errorf("a mount-root home's credentials matched in the kernel: %s (target %d)", rows[0], credTarget)
	}
	if !strings.HasSuffix(rows[1], " X0") {
		t.Errorf("an agent in a mount-root home anchored in the kernel: %s", rows[1])
	}
}

func mustParse(t *testing.T, s string) Pattern {
	t.Helper()
	p, err := ParsePattern(s)
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return p
}
