// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"io/fs"
	"slices"
	"testing"
)

func TestBuiltinPacksEmbedEveryNamedPack(t *testing.T) {
	names := BuiltinPackNames()
	if !slices.Equal(names, []string{"open", "balanced", "strict"}) {
		t.Fatalf("built-in pack names = %v", names)
	}
	names[0] = "changed"
	if BuiltinPackNames()[0] != "open" {
		t.Fatal("BuiltinPackNames returned its backing array")
	}
	packs := BuiltinPacks()
	for _, name := range BuiltinPackNames() {
		raw, err := fs.ReadFile(packs, name+"/pack.yaml")
		if err != nil || len(raw) == 0 {
			t.Fatalf("pack %s: %d bytes, %v", name, len(raw), err)
		}
	}
}
