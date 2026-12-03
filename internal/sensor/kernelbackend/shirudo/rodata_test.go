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
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// The Go encoder and the shield's policy.h must agree on every limit and
// size; the header is the C side's only definition, so the test reads it.
func TestLayoutMatchesPolicyHeader(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "shields", "defenseclaw-agent-shield", "policy.h"))
	if err != nil {
		t.Fatal(err)
	}
	defines := map[string]int{}
	for _, m := range regexp.MustCompile(`(?m)^#define\s+(DC_\w+)\s+(\d+)\b`).FindAllStringSubmatch(string(src), -1) {
		n, _ := strconv.Atoi(m[2])
		defines[m[1]] = n
	}
	for name, want := range map[string]int{
		"DC_GLOB_MAX": GlobMax, "DC_DEPTH": Depth, "DC_AGENT_MAX": AgentMax, "DC_TARGET_MAX": TargetMax,
		"DC_ANCHOR_MAX": AnchorMax, "DC_POLICY_VERSION": PolicyVersion, "DC_LABEL_ROOT": 1, "DC_LABEL_DESC": 2,
	} {
		if got, ok := defines[name]; !ok || got != want {
			t.Errorf("policy.h %s = %d (found %v), Go = %d", name, got, ok, want)
		}
	}
	for comment, want := range map[string]int{
		"68 bytes": globSize, "272 bytes": patternSize, "276 bytes": agentSize, "284 bytes": targetSize,
		"16 bytes": anchorSize, "24656 bytes": PolicySize,
	} {
		if !strings.Contains(string(src), comment) || strconv.Itoa(want)+" bytes" != comment {
			t.Errorf("policy.h size note %q does not match Go %d", comment, want)
		}
	}
	ops := map[string]Op{
		"DC_OP_OPEN_WRITE": OpOpenWrite, "DC_OP_OPEN_READ": OpOpenRead, "DC_OP_TRUNCATE": OpTruncate,
		"DC_OP_RENAME": OpRename, "DC_OP_UNLINK": OpUnlink, "DC_OP_CREATE": OpCreate, "DC_OP_LINK": OpLink,
		"DC_OP_SYMLINK": OpSymlink,
	}
	for _, m := range regexp.MustCompile(`(?m)^#define\s+(DC_OP_\w+)\s+\(1u << (\d+)\)`).FindAllStringSubmatch(string(src), -1) {
		shift, _ := strconv.Atoi(m[2])
		if want, ok := ops[m[1]]; !ok || want != 1<<shift {
			t.Errorf("policy.h %s = 1<<%d, Go = %#x", m[1], shift, uint16(want))
		}
		delete(ops, m[1])
	}
	if len(ops) != 0 {
		t.Errorf("operations missing from policy.h: %v", ops)
	}
}

func TestMarshalBinaryLayout(t *testing.T) {
	exe, _ := ParsePattern("claude/versions/*")
	file, _ := ParsePattern(".claude/settings.json")
	p := Policy{
		Agents:  []Agent{{Exe: exe, Connector: 1 << 2}},
		Targets: []Target{{File: file, Connectors: 0x7, Rule: 3, Ops: OpOpenWrite | OpUnlink, Enforce: true}},
		Anchors: []Anchor{{Agent: 0, File: FileID{Dev: 259<<20 | 3, Ino: 1 << 40}}},
	}
	out, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	if len(out) != PolicySize || le.Uint32(out) != PolicyVersion || le.Uint32(out[4:]) != 1 || le.Uint32(out[8:]) != 1 ||
		le.Uint32(out[12:]) != 1 {
		t.Fatalf("header: len %d %x", len(out), out[:16])
	}
	if anchor := out[anchorsAt:]; le.Uint64(anchor) != 1<<40 || le.Uint32(anchor[8:]) != 259<<20|3 || le.Uint32(anchor[12:]) != 0 {
		t.Fatalf("anchor %x", anchor[:anchorSize])
	}
	agent := out[headerSize:]
	// part 0 "*": wildcard, used, no prefix or suffix.
	if agent[2*GlobMax] != 0 || agent[2*GlobMax+1] != 0 || agent[2*GlobMax+2] != 1 || agent[2*GlobMax+3] != 1 {
		t.Fatalf("agent part 0 flags %x", agent[2*GlobMax:2*GlobMax+4])
	}
	// part 1 "versions", part 2 "claude": exact.
	if string(agent[globSize:globSize+8]) != "versions" || agent[globSize+2*GlobMax] != 8 || agent[globSize+2*GlobMax+2] != 0 {
		t.Fatalf("agent part 1 %q", agent[globSize:globSize+GlobMax])
	}
	if string(agent[2*globSize:2*globSize+6]) != "claude" || le.Uint32(agent[patternSize:]) != 1<<2 {
		t.Fatal("agent part 2 or connector")
	}
	target := out[targetsAt:]
	if string(target[:13]) != "settings.json" || string(target[globSize:globSize+7]) != ".claude" || target[2*globSize+2*GlobMax+3] != 0 {
		t.Fatal("target parts")
	}
	if le.Uint32(target[patternSize:]) != 7 || le.Uint16(target[patternSize+4:]) != 3 ||
		Op(le.Uint16(target[patternSize+6:])) != OpOpenWrite|OpUnlink || target[patternSize+8] != 1 {
		t.Fatalf("target fields %x", target[patternSize:targetSize])
	}
	// Unused slots stay zero.
	for i, b := range out[agentsAt+agentSize : targetsAt] {
		if b != 0 {
			t.Fatalf("unused agent slot byte %d = %d", i, b)
		}
	}
}

func TestPatternMatchesAsTheShieldDoes(t *testing.T) {
	for _, c := range []struct {
		pattern, file string
		want          bool
	}{
		{"claude/versions/*", "/home/u/.local/share/claude/versions/2.1.3", true},
		{"claude/versions/*", "/home/u/.local/share/claude/versions", false},
		{"claude/versions/*", "/opt/other/versions/2.1.3", false},
		{".claude/settings.json", "/home/u/.claude/settings.json", true},
		{".claude/settings.json", "/home/u/repo/.claude/settings.json", true},
		{".claude/settings.json", "/home/u/.claude/settings.json.bak", false},
		{".claude/settings.json", "/home/u/claude/settings.json", false},
		{"settings.json", "/settings.json", true},
		{".aws/credentials", "/root/.aws/credentials", true},
		{"codex", "/usr/local/bin/codex", true},
		{"codex-*", "/usr/local/bin/codex-x86_64-unknown-linux-musl", true},
		{"*.json", "/a/b/hooks.json", true},
		{"hooks/*.json", "/p/.kiro/hooks/defenseclaw.json", true},
		{"hooks/*.json", "/p/.kiro/other/defenseclaw.json", false},
		{"?odex", "/bin/codex", true},
		// Only the first and last 32 bytes are compared: a long name
		// matches a prefix*suffix pattern by its ends.
		{"a*z", "/x/a" + strings.Repeat("m", 100) + "z", true},
	} {
		p, err := ParsePattern(c.pattern)
		if err != nil {
			t.Fatalf("%s: %v", c.pattern, err)
		}
		if got := p.Match(c.file); got != c.want {
			t.Errorf("%s ~ %s = %v, want %v", c.pattern, c.file, got, c.want)
		}
	}
}

func TestParseRefusals(t *testing.T) {
	for _, s := range []string{"", "/abs/name", "a/b/c/d/e", "a//b", "a/../b", "x*y*z", "dir/", strings.Repeat("n", ExactMax+1), strings.Repeat("n", GlobMax+1) + "*"} {
		if _, err := ParsePattern(s); err == nil {
			t.Errorf("ParsePattern(%q) accepted", s)
		}
	}
	if g, err := ParseGlob(strings.Repeat("n", GlobMax) + "*" + strings.Repeat("s", GlobMax)); err != nil || !g.Wildcard {
		t.Fatalf("a 32-byte prefix and suffix fit: %v", err)
	}
}

func TestValidateLimits(t *testing.T) {
	file, _ := ParsePattern(".aws/credentials")
	target := Target{File: file, Connectors: 1, Ops: OpOpenRead}
	many := Policy{Targets: make([]Target, TargetMax+1)}
	for i := range many.Targets {
		many.Targets[i] = target
	}
	if _, err := many.MarshalBinary(); !errors.Is(err, ErrLimit) {
		t.Fatalf("over the target limit: %v", err)
	}
	files := Policy{Agents: []Agent{{Exe: file, Connector: 1}}, Anchors: make([]Anchor, AnchorMax+1)}
	for i := range files.Anchors {
		files.Anchors[i] = Anchor{File: FileID{Dev: 1, Ino: uint64(i + 1)}}
	}
	if _, err := files.MarshalBinary(); !errors.Is(err, ErrLimit) {
		t.Fatalf("over the agent file limit: %v", err)
	}
	for name, p := range map[string]Policy{
		"no ops":        {Targets: []Target{{File: file, Connectors: 1}}},
		"unknown op":    {Targets: []Target{{File: file, Connectors: 1, Ops: 1 << 9}}},
		"no connector":  {Targets: []Target{{File: file, Ops: OpOpenRead}}},
		"no file name":  {Targets: []Target{{Connectors: 1, Ops: OpOpenRead}}},
		"agent no bit":  {Agents: []Agent{{Exe: file}}},
		"agent no file": {Agents: []Agent{{Exe: file, Connector: 1}}},
		"file no agent": {Agents: []Agent{{Exe: file, Connector: 1}}, Anchors: []Anchor{{Agent: 1, File: FileID{Dev: 1, Ino: 2}}}},
		"inode zero":    {Agents: []Agent{{Exe: file, Connector: 1}}, Anchors: []Anchor{{File: FileID{Dev: 1}}}},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The package's rodata generator checks the bytes against the same limits.
func TestGeneratorMatchesLayout(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "shields", "defenseclaw-agent-shield", "gen_rodata.py"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"SIZE": PolicySize, "VERSION": PolicyVersion}
	for name, value := range want {
		m := regexp.MustCompile(`(?m)^` + name + `\s*=\s*(\d+)`).FindStringSubmatch(string(src))
		if m == nil || m[1] != strconv.Itoa(value) {
			t.Errorf("gen_rodata.py %s = %v, Go = %d", name, m, value)
		}
	}
	if m := regexp.MustCompile(`(?m)^AGENT_MAX, TARGET_MAX, ANCHOR_MAX = (\d+), (\d+), (\d+)`).FindStringSubmatch(string(src)); m == nil ||
		m[1] != strconv.Itoa(AgentMax) || m[2] != strconv.Itoa(TargetMax) || m[3] != strconv.Itoa(AnchorMax) {
		t.Errorf("gen_rodata.py limits %v, Go %d/%d/%d", m, AgentMax, TargetMax, AnchorMax)
	}
}

// The shield matches the last Depth names of a path, so Depth is the
// deepest name in the kernel control catalog: a catalog name with more
// components would not fit the rodata and this test fails first.
func TestDepthCoversTheCatalog(t *testing.T) {
	set := kernel.MustLoad()
	deepest, name := 0, ""
	note := func(raw string) {
		clean := strings.Trim(raw, "/")
		if clean == "" {
			return
		}
		if n := len(strings.Split(clean, "/")); n > deepest {
			deepest, name = n, raw
		}
	}
	for _, control := range append(append([]kernel.Control(nil), set.Controls...), set.OptIn...) {
		for _, list := range [][]string{control.Files, control.Dirs, control.Postfixes, control.RenameDirs} {
			for _, entry := range list {
				note(entry)
			}
		}
	}
	if deepest != Depth {
		t.Fatalf("the deepest catalog name %q has %d components; Depth (policy.h DC_DEPTH) is %d", name, deepest, Depth)
	}
	if _, err := ParsePattern(strings.Trim(name, "/")); err != nil {
		t.Fatalf("the deepest catalog name does not parse: %v", err)
	}
}

// Exact names longer than GlobMax match exactly (no widening), up to
// ExactMax; every catalog component fits.
func TestExactLongNames(t *testing.T) {
	long := "application_default_credentials.json" // 36 bytes
	p, err := ParsePattern("gcloud/" + long)
	if err != nil {
		t.Fatal(err)
	}
	if g := p.Part[0]; g.Wildcard || len(g.Prefix) != GlobMax || g.Suffix != long[GlobMax:] || p.String() != "gcloud/"+long {
		t.Fatalf("part %+v string %q", g, p.String())
	}
	for file, want := range map[string]bool{
		"/h/.config/gcloud/" + long:                                        true,
		"/h/.config/gcloud/application_default_credentialsXjson":           false,
		"/h/.config/gcloud/application_default_credentials.json.bak":       false,
		"/h/.config/gcloud/application_default_credentials.x.json":         false,
		"/h/.config/gcloud/" + long[:GlobMax] + "-other-" + long[GlobMax:]: false,
		"/h/.config/gcloud/" + long[:GlobMax]:                              false,
	} {
		if got := p.Match(file); got != want {
			t.Errorf("%s = %v, want %v", file, got, want)
		}
	}
	out, err := Policy{Targets: []Target{{File: p, Connectors: 1, Ops: OpOpenRead}}}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	glob := out[targetsAt:]
	if string(glob[:GlobMax]) != long[:GlobMax] || string(glob[GlobMax:GlobMax+4]) != long[GlobMax:] ||
		glob[2*GlobMax] != GlobMax || glob[2*GlobMax+1] != 4 || glob[2*GlobMax+2] != 0 {
		t.Fatalf("encoded part %q", glob[:globSize])
	}
	if _, err := ParseGlob(strings.Repeat("x", ExactMax)); err != nil {
		t.Fatalf("an exact name of ExactMax bytes: %v", err)
	}
	if _, err := ParseGlob(strings.Repeat("x", ExactMax+1)); err == nil {
		t.Fatal("an exact name over ExactMax was accepted")
	}
	set := kernel.MustLoad()
	for _, control := range append(append([]kernel.Control(nil), set.Controls...), set.OptIn...) {
		for _, list := range [][]string{control.Files, control.Dirs, control.Postfixes, control.RenameDirs} {
			for _, entry := range list {
				for _, part := range strings.Split(strings.Trim(entry, "/"), "/") {
					if len(part) > ExactMax {
						t.Errorf("catalog %s component %q is longer than ExactMax %d", control.ID, part, ExactMax)
					}
				}
			}
		}
	}
}
