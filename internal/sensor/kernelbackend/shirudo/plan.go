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
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// HookConfigWriteRule is the rodata rule index for kernel.agent_hook_config_write.
const HookConfigWriteRule uint16 = 0

const (
	hookFileOps = OpOpenWrite | OpTruncate | OpRename | OpUnlink | OpCreate | OpLink | OpSymlink
	hookLinkOps = OpRename | OpUnlink | OpSymlink
	hookDirOps  = OpRename | OpSymlink
)

// PlanInput describes a host for which the operator selected the hook-config
// write control. Installs come from the kernel install resolver. FS is the
// same read-only view of the target host used to discover the installs.
type PlanInput struct {
	Catalog  kernel.Set
	Installs []kernelpolicy.Install
	Homes    map[int]string
	FS       kernelpolicy.FS
	// Connectors limits the signed policy to the named connectors. Nil
	// includes all detected native CLI connectors.
	Connectors map[string]bool
	// Enforce is false for a signed observe policy.
	Enforce bool
}

// BuildPlan translates the hook-config control and resolved native CLI
// installs into a host-wide policy for MarshalBinary. The policy names
// dentry suffixes, the match form the shield supports. An input that
// exceeds those limits returns an error and no partial policy.
func BuildPlan(in PlanInput) (Policy, error) {
	control, ok := in.Catalog.OptInControl(kernel.ControlAgentHookConfigWrite)
	if !ok {
		return Policy{}, fmt.Errorf("shirudo: catalog lacks %s", kernel.ControlAgentHookConfigWrite)
	}
	if control.Access != kernel.AccessWrite || control.Subject != kernel.SubjectDescendants || control.RuleID == "" || !control.Links ||
		len(control.Dirs)+len(control.RenameDirs)+len(control.ExemptBinaries) != 0 ||
		len(control.Files)+len(control.Postfixes) == 0 {
		return Policy{}, fmt.Errorf("shirudo: unsupported catalog definition for %s", control.ID)
	}

	// Check complete catalog paths before using any host dentry suffixes. A
	// suffix must never drop a component of the original protected name.
	for _, file := range control.Files {
		if _, err := literalPattern(file); err != nil {
			return Policy{}, fmt.Errorf("shirudo: catalog file %q: %w", file, err)
		}
	}
	targets := make(map[string]Target)
	for _, postfix := range control.Postfixes {
		name, ok := strings.CutPrefix(postfix, "/")
		if !ok || !strings.Contains(name, "/") {
			return Policy{}, fmt.Errorf("shirudo: invalid catalog postfix %q", postfix)
		}
		pattern, err := literalPattern(name)
		if err != nil {
			return Policy{}, fmt.Errorf("shirudo: catalog postfix %q: %w", postfix, err)
		}
		if err := addTarget(targets, pattern, hookFileOps); err != nil {
			return Policy{}, err
		}
	}

	agents, homes, mask, err := planAgents(in, len(control.Files) != 0)
	if err != nil {
		return Policy{}, err
	}
	for _, home := range homes {
		files, links, folders, notes := kernelpolicy.DescendantPaths(in.FS, []string{home}, control)
		if len(notes) > 0 {
			reason, _, _ := strings.Cut(notes[0], ":")
			return Policy{}, fmt.Errorf("shirudo: cannot resolve every catalog hook-config path: %s", reason)
		}
		for _, group := range []struct {
			names []string
			ops   Op
		}{
			{files, hookFileOps},
			{links, hookLinkOps},
			{folders, hookDirOps},
		} {
			for _, file := range group.names {
				relative := strings.TrimPrefix(file, home+"/")
				if relative == file {
					return Policy{}, fmt.Errorf("shirudo: resolved hook-config path leaves its home")
				}
				relativePattern, err := literalPattern(relative)
				if err != nil {
					return Policy{}, fmt.Errorf("shirudo: resolved hook-config path: %w", err)
				}
				if target := targets[relative]; target.Ops&group.ops == group.ops {
					continue
				}
				// Include the home name when it fits to keep the match
				// local to that name. Files already covered by a catalog
				// postfix need no separate entry.
				pattern := relativePattern
				if !relativePattern.Part[Depth-1].Used {
					pattern, err = literalPattern(path.Base(home) + "/" + relative)
					if err != nil {
						return Policy{}, fmt.Errorf("shirudo: resolved hook-config path: %w", err)
					}
				}
				if err := addTarget(targets, pattern, group.ops); err != nil {
					return Policy{}, err
				}
			}
		}
	}

	policy := Policy{Agents: agents}
	for _, name := range slices.Sorted(maps.Keys(targets)) {
		target := targets[name]
		target.Connectors = mask
		target.Enforce = in.Enforce
		policy.Targets = append(policy.Targets, target)
	}
	if err := policy.Validate(); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func addTarget(targets map[string]Target, pattern Pattern, ops Op) error {
	name := pattern.String()
	target := targets[name]
	target.File = pattern
	target.Rule = HookConfigWriteRule
	target.Ops |= ops
	targets[name] = target
	if len(targets) > TargetMax {
		return fmt.Errorf("%w: more than %d hook-config target patterns", ErrLimit, TargetMax)
	}
	return nil
}

func planAgents(in PlanInput, needHomes bool) ([]Agent, []string, uint32, error) {
	patterns := make(map[Pattern]string)
	homes := make(map[int]string)
	connectors := make(map[string]uint32)
	for _, install := range in.Installs {
		connector := install.Connector
		if len(install.Native) == 0 || !kernelpolicy.IsCLIConnector(connector) ||
			(in.Connectors != nil && !in.Connectors[connector]) {
			continue
		}
		home, seen := homes[install.UID]
		if !seen {
			home = in.Homes[install.UID]
			if needHomes {
				if in.FS == nil || !cleanAbsolute(home) {
					return nil, nil, 0, fmt.Errorf("shirudo: native %s install requires a host filesystem and absolute home", connector)
				}
				real, err := in.FS.EvalSymlinks(home)
				if err != nil || !cleanAbsolute(real) {
					return nil, nil, 0, fmt.Errorf("shirudo: cannot resolve home of native %s install", connector)
				}
				info, err := in.FS.Stat(real)
				if err != nil || !info.IsDir() {
					return nil, nil, 0, fmt.Errorf("shirudo: home of native %s install is not a directory", connector)
				}
				home = real
			}
			homes[install.UID] = home
		}
		for _, exe := range install.Native {
			versioned := home != "" && kernelpolicy.IsVersionedInstallPath(connector, home, exe)
			pattern, err := hostPattern(exe, versioned)
			if err != nil {
				return nil, nil, 0, fmt.Errorf("shirudo: native %s install: %w", connector, err)
			}
			for prior, owner := range patterns {
				if owner != connector && anchorsOverlap(prior, pattern) {
					return nil, nil, 0, fmt.Errorf("shirudo: %s and %s native install patterns overlap", owner, connector)
				}
			}
			patterns[pattern] = connector
			if len(patterns) > AgentMax {
				return nil, nil, 0, fmt.Errorf("%w: more than %d native agent patterns", ErrLimit, AgentMax)
			}
		}
		connectors[connector] = 0
	}
	if len(patterns) == 0 {
		return nil, nil, 0, fmt.Errorf("shirudo: no selected native CLI install to anchor")
	}

	var mask uint32
	for i, name := range slices.Sorted(maps.Keys(connectors)) {
		bit := uint32(1) << i // no more connectors than AgentMax patterns
		connectors[name] = bit
		mask |= bit
	}
	agents := make([]Agent, 0, len(patterns))
	for pattern, connector := range patterns {
		agents = append(agents, Agent{Exe: pattern, Connector: connectors[connector]})
	}
	slices.SortFunc(agents, func(a, b Agent) int { return strings.Compare(a.Exe.String(), b.Exe.String()) })

	var targetHomes []string
	if needHomes {
		targetHomes = slices.Sorted(maps.Values(homes))
		targetHomes = slices.Compact(targetHomes)
	}
	return agents, targetHomes, mask, nil
}

// hostPattern uses as many trailing dentry names as the shield can see.
// Version directories known to the install resolver also match later native
// versions in that same directory.
func hostPattern(file string, versioned bool) (Pattern, error) {
	if !cleanAbsolute(file) {
		return Pattern{}, fmt.Errorf("expected a clean absolute Linux path with literal components")
	}
	names := lastNames(file)
	if len(names) < 2 {
		return Pattern{}, fmt.Errorf("a path must name a parent directory")
	}
	slices.Reverse(names)
	if versioned {
		names[len(names)-1] = "*"
	}
	return ParsePattern(strings.Join(names, "/"))
}

func anchorsOverlap(a, b Pattern) bool {
	for i, left := range a.Part {
		right := b.Part[i]
		if left.Used && right.Used && !left.Wildcard && !right.Wildcard && left.Prefix != right.Prefix {
			return false
		}
	}
	return true
}

func literalPattern(file string) (Pattern, error) {
	if !literalPath(file) {
		return Pattern{}, fmt.Errorf("expected literal path components")
	}
	if strings.Count(file, "/") >= Depth {
		return Pattern{}, fmt.Errorf("%w: path needs more than %d components", ErrLimit, Depth)
	}
	for part := range strings.SplitSeq(file, "/") {
		if len(part) > GlobMax {
			return Pattern{}, fmt.Errorf("%w: path component exceeds %d bytes", ErrLimit, GlobMax)
		}
	}
	return ParsePattern(file)
}

func cleanAbsolute(file string) bool {
	return path.IsAbs(file) && file != "/" && path.Clean(file) == file && literalPath(file)
}

func literalPath(file string) bool {
	return utf8.ValidString(file) && !strings.ContainsAny(file, "*?\\") && strings.IndexFunc(file, func(r rune) bool {
		return !unicode.IsPrint(r)
	}) == -1
}
