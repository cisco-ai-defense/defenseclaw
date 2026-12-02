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
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

// PlanStale says why the installed build no longer describes this host, one
// reason per file or home, or nothing when it still does. The shield
// anchors agents on the planned files' device and inode, so an agent update
// or a reinstall (a new inode) runs unanchored until the policy is planned,
// built, signed and installed again; this is how status and verify say so.
// installs are the native installs the install resolver finds now.
func PlanStale(table RuleTable, files PlanFiles, installs []kernelpolicy.Install) []string {
	var reasons []string
	if len(table.Anchors) == 0 {
		reasons = append(reasons, "the rule table names no agent file")
	}
	planned := make(map[FileID]bool, len(table.Anchors))
	for _, anchor := range table.Anchors {
		want := FileID{Dev: anchor.Dev, Ino: anchor.Ino}
		planned[want] = true
		id, err := files.Identity(anchor.Path)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("agent file %s: %v", anchor.Path, err))
		case id != want:
			reasons = append(reasons, fmt.Sprintf("agent file %s was replaced (an update or a reinstall)", anchor.Path))
		}
	}
	for _, exe := range PlanNative(installs) {
		id, err := files.Identity(exe)
		switch {
		case err != nil:
			reasons = append(reasons, fmt.Sprintf("agent file %s: %v", exe, err))
		case !planned[id]:
			reasons = append(reasons, fmt.Sprintf("agent file %s is not in the shield's policy", exe))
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
	slices.Sort(reasons)
	return slices.Compact(reasons)
}

// PlanNative are the agent files a plan anchors: the native files of CLI
// connectors (BuildPlan with every connector selected).
func PlanNative(installs []kernelpolicy.Install) []string {
	var files []string
	for _, install := range installs {
		if kernelpolicy.IsCLIConnector(install.Connector) {
			files = append(files, install.Native...)
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}
