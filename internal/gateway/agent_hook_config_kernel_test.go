// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	kernel "github.com/defenseclaw/defenseclaw/policies/kernel"
)

// The kernel's opt-in hook-config control protects the same files the hook
// guard knows: its home files are the guard's Linux home files, its
// postfixes the guard's project files. A file added to one list and not the
// other fails here.
func TestKernelHookConfigControlMatchesTheHookGuard(t *testing.T) {
	control, ok := kernel.MustLoad().OptInControl(kernel.ControlAgentHookConfigWrite)
	if !ok {
		t.Fatal("no kernel.agent_hook_config_write control")
	}
	var home []string
	for _, file := range hookpaths.AgentHookConfigHomeFiles {
		if !file.ForOS("linux") { // The kernel controls are Linux only.
			continue
		}
		home = append(home, strings.Join(file.Parts, "/"))
	}
	var project []string
	for _, file := range hookpaths.AgentHookConfigProjectFiles {
		project = append(project, file.Suffix)
	}
	for _, list := range [][]string{home, project, control.Files, control.Postfixes} {
		sort.Strings(list)
	}
	files := append([]string(nil), control.Files...)
	postfixes := append([]string(nil), control.Postfixes...)
	sort.Strings(files)
	sort.Strings(postfixes)
	if !reflect.DeepEqual(files, home) {
		t.Errorf("kernel home files %v\nhook guard home files %v", files, home)
	}
	if !reflect.DeepEqual(postfixes, project) {
		t.Errorf("kernel postfixes %v\nhook guard project files %v", postfixes, project)
	}
	if control.RuleID != agentHookConfigWriteRuleID {
		t.Errorf("rule id %s, want %s", control.RuleID, agentHookConfigWriteRuleID)
	}
}
