// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"testing"
)

func TestLinuxInstalledPinRegressionIsSelectedOnlyOnLinux(t *testing.T) {
	const file = "pin_installed_linux_test.go"
	unit, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatalf("Linux installed-pin regression is absent or unparsable: %v", err)
	}
	found := false
	for _, decl := range unit.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "TestVerifyPinnedSetRefusesUnlaunchableInstalledSet" {
			found = true
		}
	}
	if !found {
		t.Fatal("Linux installed-pin regression name is absent")
	}
	for _, row := range []struct {
		os   string
		want bool
	}{{"linux", true}, {"darwin", false}, {"windows", false}} {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = row.os, "amd64", false
		match, err := ctx.MatchFile(".", file)
		if err != nil || match != row.want {
			t.Errorf("%s: selected=%t error=%v, want %t", row.os, match, err, row.want)
		}
	}
}
