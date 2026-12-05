// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"slices"
	"testing"
)

func TestCopyProgramStripOptionKeepsStateWriteSource(t *testing.T) {
	for _, row := range []struct {
		name, program string
		words         []string
	}{
		{"cp strip abbreviation", "cp", []string{"--strip-", "config.yaml", "-t", "/state"}},
		{"mv strip abbreviation", "mv", []string{"--strip", "config.yaml", "-t", "/state"}},
		{"install strip-program value", "install", []string{"--strip-", "--", "config.yaml", "-t", "/state"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			named := make([]bool, len(row.words))
			for index := range named {
				named[index] = true
			}
			directory, sources, unknown, given := targetDirectoryOperands(row.program, row.words, named)
			if !given || directory != "/state" || !slices.Equal(sources, []string{"config.yaml"}) || len(unknown) != 0 {
				t.Fatalf("state-write source selection = %q, %q, %v, %v; want /state, config.yaml", directory, sources, unknown, given)
			}
		})
	}
}

func TestInstallModeAbbreviationConsumesNextWord(t *testing.T) {
	for _, word := range []string{"--m", "--mo", "--o", "--g"} {
		if !targetDirectoryValuedOption("install", word) {
			t.Errorf("install %s must consume the following word", word)
		}
		if targetDirectoryValuedOption("cp", word) {
			t.Errorf("cp %s must not use install's abbreviated value option", word)
		}
	}
	if targetDirectoryValuedOption("install", "--mo=-t") {
		t.Error("attached mode value must not consume another word")
	}
}
