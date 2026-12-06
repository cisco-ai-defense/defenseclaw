// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestBoxDoctorDriftFixtureChecksHealthyBaselineFirst(t *testing.T) {
	unit, err := parser.ParseFile(token.NewFileSet(), "doctor_box_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range unit.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "TestBoxDoctorNamesPrivateLaunchPrerequisitesWhenPinStatusFails" {
			continue
		}
		var out bytes.Buffer
		if err := format.Node(&out, token.NewFileSet(), fn); err != nil {
			t.Fatal(err)
		}
		body := out.String()
		baseline := strings.Index(body, "if !pinHealthy")
		drift := strings.Index(body, "tc.drift(")
		if baseline < 0 || drift < 0 || baseline >= drift || !strings.Contains(body[:drift], "openshell.StatusPass") || !strings.Contains(body[drift:], "openshell.StatusFail") {
			t.Fatal("doctor drift fixture must assert a passing pin before changing permissions and a failing pin after")
		}
		return
	}
	t.Fatal("Box doctor private-path and execute-bit drift regression is absent")
}
