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
	hookFileOps       = OpOpenWrite | OpTruncate | OpRename | OpUnlink | OpCreate | OpLink | OpSymlink
	hookLinkOps       = OpRename | OpUnlink | OpSymlink
	dirOps            = OpRename | OpSymlink
	credentialFileOps = OpOpenRead | OpOpenWrite | OpRename | OpLink | OpSymlink
)

// PlanInput describes a host on which the operator wants a signed policy.
// Installs come from the kernel install resolver. FS is the same read-only
// view of the target host used to discover the installs.
type PlanInput struct {
	Catalog  kernel.Set
	Installs []kernelpolicy.Install
	Homes    map[int]string
	FS       kernelpolicy.FS
	// Controls is enterprise.kernel.controls. Empty leaves all opt-ins off.
	Controls []string
	// Connectors limits the signed policy to the named connectors. Nil
	// includes all detected native CLI connectors.
	Connectors map[string]bool
	// Enforce is false for a signed observe policy.
	Enforce bool
	// Files reads the agent files' identities and the mount roots; nil
	// reads this host (HostFiles).
	Files PlanFiles
}

// BuildPlan translates the selected controls and resolved native CLI installs
// into a host-wide policy. The policy names dentry suffixes, the match form the
// shield supports. Unrepresentable input returns an error and no partial policy.
func BuildPlan(in PlanInput) (Policy, error) {
	ids, err := kernel.Expand(in.Controls)
	if err != nil {
		return Policy{}, err
	}
	if len(ids) == 0 {
		return Policy{}, nil
	}
	// Index the full family so changing the selected subset cannot relabel a rule.
	credentialIDs, err := kernel.Expand([]string{kernel.FamilyCredentialFileRead})
	if err != nil {
		return Policy{}, err
	}
	ruleIndexes := map[string]uint16{kernel.ControlAgentHookConfigWrite: HookConfigWriteRule}
	for i, id := range credentialIDs {
		if i+1 >= TargetMax {
			return Policy{}, fmt.Errorf("%w: more than %d control rule indexes", ErrLimit, TargetMax)
		}
		ruleIndexes[id] = uint16(i + 1)
	}

	controls := make([]kernel.Control, 0, len(ids))
	needHomes := false
	for _, id := range ids {
		control, ok := in.Catalog.OptInControl(id)
		if !ok {
			return Policy{}, fmt.Errorf("shirudo: catalog lacks %s", id)
		}
		if err := validatePlanControl(control); err != nil {
			return Policy{}, err
		}
		needHomes = needHomes || len(control.Files) != 0
		controls = append(controls, control)
	}
	files := in.Files
	if files == nil {
		files = hostPlanFiles()
	}
	agents, anchors, homes, mask, err := planAgents(in, files, needHomes)
	if err != nil {
		return Policy{}, err
	}
	policy := Policy{Agents: agents, Anchors: anchors, homes: homes}
	for _, control := range controls {
		rule, ok := ruleIndexes[control.ID]
		if !ok {
			return Policy{}, fmt.Errorf("shirudo: no rule index for %s", control.ID)
		}
		targets, protected, err := planTargets(in.FS, files, homes, control)
		if err != nil {
			return Policy{}, fmt.Errorf("shirudo: %s: %w", control.ID, err)
		}
		policy.protected = append(policy.protected, protected...)
		if len(policy.Targets)+len(targets) > TargetMax {
			return Policy{}, fmt.Errorf("%w: more than %d target patterns", ErrLimit, TargetMax)
		}
		if len(targets) != 0 {
			policy.rules = append(policy.rules, RuleEntry{Index: rule, Control: control.ID})
		}
		for _, name := range slices.Sorted(maps.Keys(targets)) {
			policy.Targets = append(policy.Targets, Target{
				File: targets[name].pattern, Rule: rule, Ops: targets[name].ops,
				Connectors: mask, Enforce: in.Enforce,
			})
		}
	}
	if err := policy.Validate(); err != nil {
		return Policy{}, err
	}
	slices.SortFunc(policy.protected, func(a, b ProtectedEntry) int {
		return strings.Compare(a.Home+"\x00"+a.Path, b.Home+"\x00"+b.Path)
	})
	policy.protected = slices.Compact(policy.protected)
	return policy, nil
}

func validatePlanControl(control kernel.Control) error {
	access := kernel.AccessOpen
	if control.ID == kernel.ControlAgentHookConfigWrite {
		access = kernel.AccessWrite
	}
	if control.Access != access || control.Subject != kernel.SubjectDescendants || control.RuleID == "" || !control.Links ||
		len(control.Dirs)+len(control.RenameDirs)+len(control.ExemptBinaries) != 0 ||
		len(control.Files)+len(control.Postfixes) == 0 || (access == kernel.AccessOpen && len(control.Postfixes) != 0) {
		return fmt.Errorf("shirudo: unsupported catalog definition for %s", control.ID)
	}
	// A suffix must never drop a component of the original protected name.
	for _, file := range control.Files {
		if _, err := literalPattern(file); err != nil {
			return fmt.Errorf("shirudo: %s catalog file %q: %w", control.ID, file, err)
		}
	}
	return nil
}

type planTarget struct {
	pattern Pattern
	ops     Op
}

// planTargets also returns the resolved files under the homes, whose
// folders the plan checked are no mount roots (PlanStale checks them again).
func planTargets(fsys kernelpolicy.FS, host PlanFiles, homes []string, control kernel.Control) (map[string]planTarget, []ProtectedEntry, error) {
	targets := make(map[string]planTarget)
	var protected []ProtectedEntry
	fileOps, linkOps := credentialFileOps, dirOps
	if control.Access == kernel.AccessWrite {
		fileOps, linkOps = hookFileOps, hookLinkOps
	}
	for _, postfix := range control.Postfixes {
		name, ok := strings.CutPrefix(postfix, "/")
		if !ok || !strings.Contains(name, "/") {
			return nil, nil, fmt.Errorf("invalid catalog postfix %q", postfix)
		}
		pattern, err := literalPattern(name)
		if err != nil {
			return nil, nil, fmt.Errorf("catalog postfix %q: %w", postfix, err)
		}
		if err := addTarget(targets, pattern, fileOps); err != nil {
			return nil, nil, err
		}
	}

	for _, home := range homes {
		files, links, folders, notes := kernelpolicy.DescendantPaths(fsys, []string{home}, control)
		if len(notes) > 0 {
			reason, _, _ := strings.Cut(notes[0], ":")
			return nil, nil, fmt.Errorf("cannot resolve every catalog path: %s", reason)
		}
		for _, group := range []struct {
			names []string
			ops   Op
		}{
			{files, fileOps},
			{links, linkOps},
			{folders, dirOps},
		} {
			for _, file := range group.names {
				if err := addHomeTarget(targets, host, home, file, group.ops); err != nil {
					return nil, nil, err
				}
				protected = append(protected, ProtectedEntry{Home: home, Path: file})
			}
		}
	}
	return targets, protected, nil
}

func addHomeTarget(targets map[string]planTarget, files PlanFiles, home, file string, ops Op) error {
	relative, ok := strings.CutPrefix(file, home+"/")
	if !ok {
		return fmt.Errorf("resolved path leaves its home")
	}
	pattern, err := literalPattern(relative)
	if err != nil {
		return fmt.Errorf("resolved path: %w", err)
	}
	// The kernel names a mount's root "/": a mount inside the home hides
	// the names the pattern needs.
	for name := file; name != home; name = path.Dir(name) {
		root, err := files.MountRoot(name)
		if err != nil {
			return fmt.Errorf("read the mounts of %s: %w", name, err)
		}
		if root {
			return fmt.Errorf("%s is the root of its own mount inside home %s: the shield matches names within one filesystem"+
				" and cannot see that folder's name", name, home)
		}
	}
	if targets[relative].ops&ops == ops {
		return nil
	}
	// Include the home name when it fits to keep the match local to that name.
	if !pattern.Part[Depth-1].Used {
		pattern, err = literalPattern(path.Base(home) + "/" + relative)
		if err != nil {
			return fmt.Errorf("resolved path: %w", err)
		}
	}
	return addTarget(targets, pattern, ops)
}

func addTarget(targets map[string]planTarget, pattern Pattern, ops Op) error {
	name := pattern.String()
	targets[name] = planTarget{pattern: pattern, ops: targets[name].ops | ops}
	if len(targets) > TargetMax {
		return fmt.Errorf("%w: more than %d target patterns", ErrLimit, TargetMax)
	}
	return nil
}

// planFile is one resolved agent file: the pattern its exec must match and
// the identity it must have.
type planFile struct {
	pattern   Pattern
	id        FileID
	path      string
	connector string
}

func planAgents(in PlanInput, files PlanFiles, needHomes bool) ([]Agent, []Anchor, []string, uint32, error) {
	patterns := make(map[Pattern]string)
	homes := make(map[int]string)
	connectors := make(map[string]uint32)
	var planned []planFile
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
					return nil, nil, nil, 0, fmt.Errorf("shirudo: native %s install requires a host filesystem and absolute home", connector)
				}
				real, err := in.FS.EvalSymlinks(home)
				if err != nil || !cleanAbsolute(real) {
					return nil, nil, nil, 0, fmt.Errorf("shirudo: cannot resolve home of native %s install", connector)
				}
				info, err := in.FS.Stat(real)
				if err != nil || !info.IsDir() {
					return nil, nil, nil, 0, fmt.Errorf("shirudo: home of native %s install is not a directory", connector)
				}
				root, err := files.MountRoot(real)
				if err != nil {
					return nil, nil, nil, 0, fmt.Errorf("shirudo: read the mounts of home %s: %w", real, err)
				}
				if root {
					return nil, nil, nil, 0, fmt.Errorf("shirudo: home %s is the root of its own mount (a network, automounted or"+
						" bind-mounted home): the shield matches names within one filesystem and cannot see that home's name,"+
						" so it does not plan for it", real)
				}
				home = real
			}
			homes[install.UID] = home
		}
		for _, exe := range install.Native {
			versioned := home != "" && kernelpolicy.IsVersionedInstallPath(connector, home, exe)
			pattern, err := hostPattern(exe, versioned, files.MountRoot)
			if err != nil {
				return nil, nil, nil, 0, fmt.Errorf("shirudo: native %s install: %w", connector, err)
			}
			id, err := files.Identity(exe)
			if err != nil {
				return nil, nil, nil, 0, fmt.Errorf("shirudo: native %s install: %w", connector, err)
			}
			planned = append(planned, planFile{pattern: pattern, id: id, path: exe, connector: connector})
			for prior, owner := range patterns {
				if owner != connector && anchorsOverlap(prior, pattern) {
					return nil, nil, nil, 0, fmt.Errorf("shirudo: %s and %s native install patterns overlap", owner, connector)
				}
			}
			patterns[pattern] = connector
			if len(patterns) > AgentMax {
				return nil, nil, nil, 0, fmt.Errorf("%w: more than %d native agent patterns", ErrLimit, AgentMax)
			}
		}
		connectors[connector] = 0
	}
	if len(patterns) == 0 {
		return nil, nil, nil, 0, fmt.Errorf("shirudo: no selected native CLI install to anchor")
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

	// One anchor per agent and file: the same file planned for two
	// accounts is one anchor.
	index := make(map[Pattern]int, len(agents))
	for i, agent := range agents {
		index[agent.Exe] = i
	}
	var anchors []Anchor
	for _, file := range planned {
		anchor := Anchor{Agent: index[file.pattern], File: file.id, Path: file.path, Connector: file.connector}
		if !slices.ContainsFunc(anchors, func(a Anchor) bool { return a.Agent == anchor.Agent && a.File == anchor.File }) {
			anchors = append(anchors, anchor)
		}
	}
	slices.SortFunc(anchors, func(a, b Anchor) int {
		if a.Agent != b.Agent {
			return a.Agent - b.Agent
		}
		return strings.Compare(a.Path, b.Path)
	})
	if len(anchors) > AnchorMax {
		return nil, nil, nil, 0, fmt.Errorf("%w: more than %d native agent files", ErrLimit, AnchorMax)
	}

	var targetHomes []string
	if needHomes {
		targetHomes = slices.Sorted(maps.Values(homes))
		targetHomes = slices.Compact(targetHomes)
	}
	return agents, anchors, targetHomes, mask, nil
}

// hostPattern uses as many trailing dentry names as the shield can see: up
// to Depth, and none at or above a mount root (the kernel names it "/").
// Version directories known to the install resolver also match later native
// versions in that same directory; the planned inode still pins the file.
func hostPattern(file string, versioned bool, mountRoot func(string) (bool, error)) (Pattern, error) {
	if !cleanAbsolute(file) {
		return Pattern{}, fmt.Errorf("expected a clean absolute Linux path with literal components")
	}
	var names []string
	for name := file; len(names) < Depth && name != "/"; name = path.Dir(name) {
		root, err := mountRoot(name)
		if err != nil {
			return Pattern{}, fmt.Errorf("read the mounts of %s: %w", name, err)
		}
		if root {
			if len(names) < 2 {
				return Pattern{}, fmt.Errorf("%s is the root of its own mount: the shield sees too few of %s's names", name, file)
			}
			break
		}
		names = append(names, path.Base(name))
	}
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
		if len(part) > ExactMax {
			return Pattern{}, fmt.Errorf("%w: path component exceeds %d bytes", ErrLimit, ExactMax)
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
