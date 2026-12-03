// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Package shirudo holds what the Shirudo kernel backend needs from
// DefenseClaw's side: the rodata policy of the DefenseClaw agent shield
// (shields/defenseclaw-agent-shield), written in the exact C layout of its
// policy.h.
//
// The shield takes no run-time input: its policy is compiled into the signed
// upatch, one build per host. This package turns the catalog and the host's
// agent installs into that policy and encodes it; it never talks to the
// kernel and never signs.
package shirudo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"
)

// Limits of the rodata, as policy.h defines them.
const (
	GlobMax       = 32 // bytes of a prefix or of a suffix
	Depth         = 4  // file name and three folders: the deepest catalog name (TestDepthCoversTheCatalog)
	AgentMax      = 16
	TargetMax     = 64
	AnchorMax     = 128 // planned agent files (device, inode)
	PolicyVersion = 2

	globSize    = 2*GlobMax + 4
	patternSize = Depth * globSize
	agentSize   = patternSize + 4
	targetSize  = patternSize + 4 + 2 + 2 + 1 + 3
	anchorSize  = 8 + 4 + 4
	headerSize  = 16

	agentsAt  = headerSize
	targetsAt = agentsAt + AgentMax*agentSize
	anchorsAt = targetsAt + TargetMax*targetSize

	// PolicySize is sizeof(struct dc_shield_policy).
	PolicySize = anchorsAt + AnchorMax*anchorSize
)

// Op is a set of operations a target covers (DC_OP_* in policy.h).
type Op uint16

const (
	OpOpenWrite Op = 1 << iota
	OpOpenRead
	OpTruncate
	OpRename
	OpUnlink
	OpCreate
	OpLink
	OpSymlink

	opAll = OpOpenWrite | OpOpenRead | OpTruncate | OpRename | OpUnlink | OpCreate | OpLink | OpSymlink
)

// Glob is one path component pattern: Prefix, then (when Wildcard) any
// bytes, then Suffix. A '?' in either matches any one byte. The zero Glob is
// unused and matches anything.
type Glob struct {
	Prefix   string
	Suffix   string
	Wildcard bool
	Used     bool
}

// ExactMax is the longest name an exact part matches exactly: its first
// GlobMax bytes in Prefix and the rest in Suffix.
const ExactMax = 2 * GlobMax

// ParseGlob reads one component pattern. "" is unused (anything). A
// pattern has at most one '*'; without one it is the whole name, at most
// ExactMax bytes (a longer one is refused, never widened).
func ParseGlob(s string) (Glob, error) {
	if s == "" {
		return Glob{}, nil
	}
	if strings.Contains(s, "/") {
		return Glob{}, fmt.Errorf("shirudo: pattern part %q holds a slash", s)
	}
	prefix, suffix, wildcard := strings.Cut(s, "*")
	if !wildcard {
		if len(s) > ExactMax {
			return Glob{}, fmt.Errorf("shirudo: pattern part %q is longer than the %d bytes an exact name may have", s, ExactMax)
		}
		prefix, suffix = s, ""
		if len(s) > GlobMax {
			prefix, suffix = s[:GlobMax], s[GlobMax:]
		}
		return Glob{Prefix: prefix, Suffix: suffix, Used: true}, nil
	}
	if strings.Contains(suffix, "*") {
		return Glob{}, fmt.Errorf("shirudo: pattern part %q has more than one '*'", s)
	}
	if len(prefix) > GlobMax || len(suffix) > GlobMax {
		return Glob{}, fmt.Errorf("shirudo: pattern part %q is longer than %d bytes on one side of '*'", s, GlobMax)
	}
	return Glob{Prefix: prefix, Suffix: suffix, Wildcard: wildcard, Used: true}, nil
}

// Pattern matches the last Depth components of a path: Part[0] the file
// name, Part[1] its folder, Part[2] and Part[3] the folders above.
type Pattern struct {
	Part [Depth]Glob
}

// ParsePattern reads "a/b/folder/name" (fewer parts are fine).
// Each part is a ParseGlob pattern; a leading slash or more than Depth
// parts is refused, since the shield sees only the last Depth names.
func ParsePattern(s string) (Pattern, error) {
	var p Pattern
	if s == "" || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") {
		return p, fmt.Errorf("shirudo: pattern %q must be 1 to %d relative parts", s, Depth)
	}
	parts := strings.Split(s, "/")
	if len(parts) > Depth {
		return p, fmt.Errorf("shirudo: pattern %q has more than %d parts", s, Depth)
	}
	for i := range parts {
		part := parts[len(parts)-1-i]
		if part == "" || part == "." || part == ".." {
			return p, fmt.Errorf("shirudo: pattern %q has an empty, . or .. part", s)
		}
		g, err := ParseGlob(part)
		if err != nil {
			return p, err
		}
		p.Part[i] = g
	}
	return p, nil
}

// String gives the pattern back in ParsePattern form.
func (p Pattern) String() string {
	var parts []string
	for i := Depth - 1; i >= 0; i-- {
		g := p.Part[i]
		if !g.Used {
			if len(parts) > 0 {
				parts = append(parts, "*")
			}
			continue
		}
		if g.Wildcard {
			parts = append(parts, g.Prefix+"*"+g.Suffix)
		} else {
			parts = append(parts, g.Prefix+g.Suffix)
		}
	}
	return strings.Join(parts, "/")
}

// Match reports whether the shield would match a cleaned absolute path on
// one filesystem, with the shield's own rules: it compares only the first
// and the last GlobMax bytes of each name, and the filesystem's root folder
// is a name of its own, "/", as the kernel names that dentry. A folder that
// is the root of another mount is also "/" to the kernel, which is why the
// plan refuses homes and agent folders that are mount roots.
func (p Pattern) Match(file string) bool {
	names := lastNames(file)
	if len(names) < Depth && path.IsAbs(file) {
		names = append(names, "/")
	}
	return p.matchNames(names)
}

// hostMatch is Match with the names the kernel sees on this host: a folder
// that is the root of a mount is "/" to the kernel, which hides every name
// above it.
func (p Pattern) hostMatch(file string, mountRoot func(string) (bool, error)) (bool, error) {
	var names []string
	for name := path.Clean(file); len(names) < Depth; name = path.Dir(name) {
		root := name == "/"
		if !root {
			var err error
			if root, err = mountRoot(name); err != nil {
				return false, fmt.Errorf("read the mounts of %s: %w", name, err)
			}
		}
		if root {
			names = append(names, "/")
			break
		}
		names = append(names, path.Base(name))
	}
	return p.matchNames(names), nil
}

// matchNames matches names, the file name first, as the shield does.
func (p Pattern) matchNames(names []string) bool {
	for i, g := range p.Part {
		if !g.Used {
			continue
		}
		if i >= len(names) || !globMatch(g, names[i]) {
			return false
		}
	}
	return true
}

func lastNames(file string) []string {
	file = path.Clean(file)
	var names []string
	for len(names) < Depth && file != "/" && file != "." && file != "" {
		names = append(names, path.Base(file))
		file = path.Dir(file)
	}
	return names
}

func globMatch(g Glob, name string) bool {
	if g.Wildcard {
		if len(name) < len(g.Prefix)+len(g.Suffix) {
			return false
		}
	} else if len(name) != len(g.Prefix)+len(g.Suffix) {
		return false
	}
	head := name
	if len(head) > GlobMax {
		head = head[:GlobMax]
	}
	tail := name
	if len(tail) > GlobMax {
		tail = tail[len(tail)-GlobMax:]
	}
	if len(g.Suffix) > len(tail) || len(g.Prefix) > len(head) {
		return false
	}
	return bytesMatch(g.Prefix, head[:len(g.Prefix)]) && bytesMatch(g.Suffix, tail[len(tail)-len(g.Suffix):])
}

func bytesMatch(pattern, value string) bool {
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '?' && pattern[i] != value[i] {
			return false
		}
	}
	return true
}

// Agent is one agent binary pattern and the connector bit it gives its
// lineage.
type Agent struct {
	Exe       Pattern
	Connector uint32
}

// FileID is a file as the shield's exec check sees it: the inode number and
// the device in the kernel's own encoding (major << 20 | minor, as
// inode->i_sb->s_dev), which is not stat's st_dev encoding (KernelDev).
type FileID struct {
	Dev uint32
	Ino uint64
}

// Anchor is one agent file the plan resolved: an exec is the agent only when
// the executed file is this one (same device and inode) and its names match
// Agents[Agent].Exe. Path is where the plan found it and Connector the
// connector it was resolved for; neither is encoded, the rule table records
// both.
type Anchor struct {
	Agent     int
	File      FileID
	Path      string
	Connector string
}

// Target is one protected file pattern.
type Target struct {
	File Pattern
	// Connectors are the agents (connector bits) whose descendants the
	// target covers.
	Connectors uint32
	// Rule indexes the build's rule table (the control ids, in order).
	Rule uint16
	Ops  Op
	// Enforce refuses; otherwise the shield records a would-deny only.
	Enforce bool
}

// Policy is struct dc_shield_policy.
type Policy struct {
	Agents  []Agent
	Targets []Target
	Anchors []Anchor
	// rules carries the builder's control IDs, homes the folders whose
	// names the targets use and protected the resolved files under them; the
	// rule table records all three, the rodata none.
	rules     []RuleEntry
	homes     []string
	protected []ProtectedEntry
}

// Anchored reports what the shield's exec check decides for an exec of
// file, whose identity is id: the connector bit of the agent it is, or false
// when it is no agent (dc_shield_exec in agent-shield.bpf.c).
func (p Policy) Anchored(file string, id FileID) (uint32, bool) {
	for _, anchor := range p.Anchors {
		if anchor.File != id || anchor.Agent < 0 || anchor.Agent >= len(p.Agents) {
			continue
		}
		if agent := p.Agents[anchor.Agent]; agent.Exe.Match(file) {
			return agent.Connector, true
		}
	}
	return 0, false
}

// ErrLimit is returned when a policy does not fit the rodata.
var ErrLimit = errors.New("shirudo: policy does not fit the shield's rodata")

// Validate checks the policy against the rodata limits.
func (p Policy) Validate() error {
	if len(p.Agents) > AgentMax {
		return fmt.Errorf("%w: %d agent patterns, at most %d", ErrLimit, len(p.Agents), AgentMax)
	}
	if len(p.Targets) > TargetMax {
		return fmt.Errorf("%w: %d targets, at most %d", ErrLimit, len(p.Targets), TargetMax)
	}
	if len(p.Anchors) > AnchorMax {
		return fmt.Errorf("%w: %d agent files, at most %d", ErrLimit, len(p.Anchors), AnchorMax)
	}
	anchored := make([]bool, len(p.Agents))
	for i, a := range p.Anchors {
		if a.Agent < 0 || a.Agent >= len(p.Agents) || a.File.Ino == 0 {
			return fmt.Errorf("shirudo: agent file %d (%s) names agent %d of %d, inode %d", i, a.Path, a.Agent, len(p.Agents), a.File.Ino)
		}
		anchored[a.Agent] = true
	}
	for i, ok := range anchored {
		if !ok {
			return fmt.Errorf("shirudo: agent pattern %d (%s) has no agent file, so no exec would anchor it", i, p.Agents[i].Exe)
		}
	}
	for i, a := range p.Agents {
		if a.Connector == 0 {
			return fmt.Errorf("shirudo: agent pattern %d (%s) has no connector bit", i, a.Exe)
		}
		if err := a.Exe.check(); err != nil {
			return fmt.Errorf("shirudo: agent pattern %d: %w", i, err)
		}
	}
	for i, t := range p.Targets {
		if t.Ops == 0 || t.Ops&^opAll != 0 {
			return fmt.Errorf("shirudo: target %d (%s) has operations %#x", i, t.File, uint16(t.Ops))
		}
		if t.Connectors == 0 {
			return fmt.Errorf("shirudo: target %d (%s) covers no connector", i, t.File)
		}
		if err := t.File.check(); err != nil {
			return fmt.Errorf("shirudo: target %d: %w", i, err)
		}
	}
	return nil
}

// check refuses a pattern with no used part (it would match every file) or
// a part the C side cannot hold.
func (p Pattern) check() error {
	if !p.Part[0].Used {
		return fmt.Errorf("pattern %q names no file", p.String())
	}
	for _, g := range p.Part {
		if len(g.Prefix) > GlobMax || len(g.Suffix) > GlobMax {
			return fmt.Errorf("pattern %q has a part longer than %d bytes", p.String(), GlobMax)
		}
	}
	return nil
}

// MarshalBinary encodes the policy as the shield's rodata: PolicySize bytes,
// little-endian, unused slots zero.
func (p Policy) MarshalBinary() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, PolicySize)
	le := binary.LittleEndian
	le.PutUint32(out[0:], PolicyVersion)
	le.PutUint32(out[4:], uint32(len(p.Agents)))
	le.PutUint32(out[8:], uint32(len(p.Targets)))
	le.PutUint32(out[12:], uint32(len(p.Anchors)))
	for i, a := range p.Agents {
		at := agentsAt + i*agentSize
		putPattern(out[at:], a.Exe)
		le.PutUint32(out[at+patternSize:], a.Connector)
	}
	for i, a := range p.Anchors {
		at := anchorsAt + i*anchorSize
		le.PutUint64(out[at:], a.File.Ino)
		le.PutUint32(out[at+8:], a.File.Dev)
		le.PutUint32(out[at+12:], uint32(a.Agent))
	}
	for i, t := range p.Targets {
		at := targetsAt + i*targetSize
		putPattern(out[at:], t.File)
		le.PutUint32(out[at+patternSize:], t.Connectors)
		le.PutUint16(out[at+patternSize+4:], t.Rule)
		le.PutUint16(out[at+patternSize+6:], uint16(t.Ops))
		if t.Enforce {
			out[at+patternSize+8] = 1
		}
	}
	return out, nil
}

func putPattern(out []byte, p Pattern) {
	for i, g := range p.Part {
		at := i * globSize
		if !g.Used {
			continue
		}
		copy(out[at:at+GlobMax], g.Prefix)
		copy(out[at+GlobMax:at+2*GlobMax], g.Suffix)
		out[at+2*GlobMax] = byte(len(g.Prefix))
		out[at+2*GlobMax+1] = byte(len(g.Suffix))
		if g.Wildcard {
			out[at+2*GlobMax+2] = 1
		}
		out[at+2*GlobMax+3] = 1
	}
}
