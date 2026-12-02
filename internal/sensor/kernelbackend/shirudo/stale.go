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
	"path"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// PlanStale says why the installed build no longer describes this host, one
// reason per file or home, or nothing when it still does. The shield
// anchors agents on the planned files' device and inode together with the
// agent's names, so an agent update or a reinstall (a new inode), or a
// hard link under other names, runs unanchored until the policy is planned,
// built, signed and installed again; and a folder that becomes a mount root
// hides the names the targets and agents match. This is how status and
// verify say so. installs are the native installs the install resolver
// finds now.
func PlanStale(table RuleTable, files PlanFiles, installs []kernelpolicy.Install) []string {
	var reasons []string
	if len(table.Anchors) == 0 {
		reasons = append(reasons, "the rule table names no agent file")
	}
	type plannedAgent struct {
		agent     Pattern
		connector string
	}
	planned := make(map[FileID][]plannedAgent, len(table.Anchors))
	for _, anchor := range table.Anchors {
		want := FileID{Dev: anchor.Dev, Ino: anchor.Ino}
		agent, err := ParsePattern(anchor.Agent)
		if err != nil || anchor.Connector == "" {
			reasons = append(reasons, fmt.Sprintf("the rule table names no agent pattern or connector for agent file %s", anchor.Path))
			continue
		}
		planned[want] = append(planned[want], plannedAgent{agent, anchor.Connector})
		id, err := files.Identity(anchor.Path)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("agent file %s: %v", anchor.Path, err))
		case id != want:
			reasons = append(reasons, fmt.Sprintf("agent file %s was replaced (an update or a reinstall)", anchor.Path))
		default:
			if reason := hostMatchReason(agent, anchor.Path, files); reason != "" {
				reasons = append(reasons, reason)
			}
		}
	}
	for _, install := range installs {
		if !kernelpolicy.IsCLIConnector(install.Connector) {
			continue
		}
		for _, exe := range install.Native {
			id, err := files.Identity(exe)
			if err != nil {
				reasons = append(reasons, fmt.Sprintf("agent file %s: %v", exe, err))
				continue
			}
			// The shield's exec check: the same file under the names of
			// an agent planned for it, of this connector.
			anchored := false
			for _, p := range planned[id] {
				if p.connector == install.Connector && hostMatchReason(p.agent, exe, files) == "" {
					anchored = true
					break
				}
			}
			if !anchored {
				reasons = append(reasons, fmt.Sprintf("agent file %s is not in the shield's policy", exe))
			}
		}
	}
	for _, home := range table.Homes {
		root, err := files.MountRoot(home)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("home %s: %v", home, err))
		case root:
			reasons = append(reasons, fmt.Sprintf("home %s is now the root of its own mount, whose name the shield cannot see", home))
		}
	}
	for _, target := range table.Protected {
		if reason := protectedMountReason(target, files); reason != "" {
			reasons = append(reasons, reason)
		}
	}
	slices.Sort(reasons)
	return slices.Compact(reasons)
}

// hostMatchReason is why the shield would not see agent's names on exe
// here, or "" when it would.
func hostMatchReason(agent Pattern, exe string, files PlanFiles) string {
	ok, err := agent.hostMatch(exe, files.MountRoot)
	switch {
	case err != nil:
		return fmt.Sprintf("agent file %s: %v", exe, err)
	case !ok:
		return fmt.Sprintf("agent file %s does not have the names the shield anchors its agent on (%s): a folder above it"+
			" is now the root of its own mount", exe, agent)
	}
	return ""
}

// protectedMountReason is why a folder between a protected file and its
// home now hides the file's names from the shield, or "".
func protectedMountReason(target ProtectedEntry, files PlanFiles) string {
	if !strings.HasPrefix(target.Path, target.Home+"/") {
		return fmt.Sprintf("the rule table's protected file %s is not under its home %s", target.Path, target.Home)
	}
	for name := target.Path; name != target.Home; name = path.Dir(name) {
		root, err := files.MountRoot(name)
		switch {
		case err != nil:
			return fmt.Sprintf("protected file %s: read the mounts of %s: %v", target.Path, name, err)
		case root:
			return fmt.Sprintf("%s inside home %s is now the root of its own mount, whose name the shield cannot see:"+
				" %s is not covered", name, target.Home, target.Path)
		}
	}
	return ""
}
