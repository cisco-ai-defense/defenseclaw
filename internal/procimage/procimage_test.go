// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package procimage

import (
	"go/build"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"testing"
)

// TestProcimageIsDarwinOnlyCode keeps the proc_info call out of every other
// platform's build: there the package is only its documentation.
func TestProcimageIsDarwinOnlyCode(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		ctx := build.Default
		ctx.GOOS, ctx.CgoEnabled = goos, false
		pkg, err := ctx.ImportDir(".", 0)
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		if !slices.Equal(pkg.GoFiles, []string{"procimage.go"}) {
			t.Fatalf("%s builds %v, want only procimage.go", goos, pkg.GoFiles)
		}
	}
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(".", "procimage.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Decls) != 0 {
		t.Fatalf("procimage.go declares %d items; platform code belongs in a _darwin file", len(f.Decls))
	}
}
