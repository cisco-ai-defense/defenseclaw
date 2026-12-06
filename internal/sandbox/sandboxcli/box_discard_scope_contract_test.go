// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"testing"
)

func TestBoxDiscardRecoveryRefusalsAreSelectedOnEveryPlatform(t *testing.T) {
	const file = "setup_box_recovery_refusal_test.go"
	unit, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatalf("cross-platform recovery refusal tests are absent: %v", err)
	}
	found := map[string]bool{}
	for _, decl := range unit.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			found[fn.Name.Name] = true
		}
	}
	for _, name := range []string{"TestBoxSetupRecoveryRefusalHasFix", "TestBoxDiscardRecoveryRequiresBoxBackend", "TestBoxDiscardRecoveryKeepsLaterConfigOnEveryPlatform"} {
		if !found[name] {
			t.Errorf("cross-platform recovery refusal test %s is absent", name)
		}
	}
	for _, os := range []string{"linux", "darwin", "windows"} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = os, "amd64", false
		selected, err := ctx.MatchFile(".", file)
		if err != nil || !selected {
			t.Errorf("%s cannot select recovery refusal tests: selected=%t error=%v", os, selected, err)
		}
	}
}
