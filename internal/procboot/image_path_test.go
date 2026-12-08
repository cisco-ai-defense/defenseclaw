// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package procboot

import (
	"go/build"
	"slices"
	"testing"
)

// TestProcImageIsDarwinOnlyCode keeps the proc_info call out of every non-darwin
// platform build.
func TestProcImageIsDarwinOnlyCode(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		ctx := build.Default
		ctx.GOOS, ctx.CgoEnabled = goos, false
		pkg, err := ctx.ImportDir(".", 0)
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		if slices.Contains(pkg.GoFiles, "image_path_darwin.go") {
			t.Fatalf("%s unexpectedly built image_path_darwin.go: %v", goos, pkg.GoFiles)
		}
	}
}
