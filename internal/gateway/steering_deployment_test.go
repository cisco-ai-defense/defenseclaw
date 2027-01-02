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
	"go/ast"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// Each deployment_mode either steers its blocks or keeps its answers as they
// are, and someone chose which. A mode added to config's own list fails here
// until this table says.
func TestEveryDeploymentModeSaysWhetherItSteers(t *testing.T) {
	steeringTestHome(t)
	steers := map[string]bool{
		"":                   true,
		"unmanaged_byod":     true,
		"ci_cd":              true,
		"sandboxed":          true,
		"server":             true,
		"saas":               true,
		"managed_enterprise": false,
	}
	on := true
	modes := append(validDeploymentModes(t), "")
	for _, mode := range modes {
		want, decided := steers[mode]
		if !decided {
			t.Errorf("deployment_mode %q is new: say in this table whether its blocks carry steering", mode)
			continue
		}
		cfg := steeringTestConfig(&on)
		cfg.DeploymentMode = mode
		// The managed profile that blocks by local rules, as the others do.
		cfg.Enterprise.Profile = managed.ProfileStandalone
		api, ctx := steeringCodexAPI(t, cfg)
		reason := steeringCodexCall(api, ctx, "PreToolUse", steeringDeleteCommand).Reason
		if got := strings.Contains(reason, "Instead:"); got != want || !strings.Contains(reason, "CMD-RM-RF") {
			t.Errorf("deployment_mode %q: the block carries steering %t, want %t: %q", mode, got, want, reason)
		}
	}
	for mode := range steers {
		if !slices.Contains(modes, mode) {
			t.Errorf("config no longer accepts deployment_mode %q; drop it from this table", mode)
		}
	}
}

// validDeploymentModes is config's list of the same name, read from its
// source.
func validDeploymentModes(t *testing.T) []string {
	t.Helper()
	values := map[string]string{}
	var list *ast.CompositeLit
	ast.Inspect(parseGoFile(t, filepath.Join("..", "config", "defaults.go")), func(n ast.Node) bool {
		if spec, ok := n.(*ast.ValueSpec); ok && len(spec.Values) == 1 {
			switch value := spec.Values[0].(type) {
			case *ast.BasicLit:
				values[spec.Names[0].Name], _ = strconv.Unquote(value.Value)
			case *ast.CompositeLit:
				if spec.Names[0].Name == "validDeploymentModes" {
					list = value
				}
			}
		}
		return true
	})
	if list == nil {
		t.Fatal("config has no validDeploymentModes")
	}
	var modes []string
	for _, elt := range list.Elts {
		mode := ""
		ast.Inspect(elt.(*ast.KeyValueExpr).Key, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				mode, _ = strconv.Unquote(n.Value)
			case *ast.Ident:
				if value, ok := values[n.Name]; ok {
					mode = value
				}
			}
			return true
		})
		if mode == "" {
			t.Fatal("cannot read a mode of config's validDeploymentModes")
		}
		modes = append(modes, mode)
	}
	return modes
}
