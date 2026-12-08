// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const v9KernelSource = "config_version: 9\nenterprise:\n  # kernel controls\n  tetragon:\n    mode: enforce # on\n    burn_in: 24h\n  network: {}\n"

// The config_version 10 migration renames enterprise.tetragon to
// enterprise.kernel in place: comments, order and values stay, and the
// record lists the move. config_version 9 -> 10 -> 9 gives back the bytes.
func TestMigrateV10RenamesTetragonToKernel(t *testing.T) {
	out, already, moves, err := migrateV10Document("config.yaml", []byte(v9KernelSource), 9, 10)
	if err != nil || already {
		t.Fatal(already, err)
	}
	want := "config_version: 10\nenterprise:\n  # kernel controls\n  kernel:\n    mode: enforce # on\n    burn_in: 24h\n  network: {}\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	found := false
	for _, m := range moves {
		found = found || (m.From == "enterprise.tetragon" && m.To == "enterprise.kernel")
	}
	if !found {
		t.Fatalf("moves = %+v", moves)
	}
	back, _, _, err := migrateV10Document("config.yaml", out, 10, 9)
	if err != nil || string(back) != v9KernelSource {
		t.Fatalf("down = %q, %v", back, err)
	}
	// Loading the migrated config gives the same kernel block as the old name.
	if err := migrateKernelV10(mustRoot(t, want)); err != nil {
		t.Fatalf("a second run is not a no-op: %v", err)
	}
}

func TestMigrateKernelRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		src      string
		from, to int
		want     string
	}{
		"both names up":   {"config_version: 9\nenterprise:\n  tetragon: {mode: consume}\n  kernel: {mode: enforce}\n", 9, 10, "both set"},
		"both names down": {"config_version: 10\nenterprise:\n  tetragon: {mode: consume}\n  kernel: {mode: enforce}\n", 10, 9, "both set"},
		"opt-in controls": {"config_version: 10\nenterprise:\n  kernel:\n    mode: enforce\n    controls: [kernel.agent_hook_config_write]\n", 10, 9, "controls"},
		"named backend":   {"config_version: 10\nenterprise:\n  kernel: {mode: enforce, backend: shirudo}\n", 10, 9, `backend "shirudo"`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := migrateV10Document("config.yaml", []byte(c.src), c.from, c.to); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// An empty block of either name is no block, as at load: it is dropped and
// the other one moves.
func TestMigrateKernelEmptyBlockIsNoBlock(t *testing.T) {
	for name, c := range map[string]struct {
		src, want string
		from, to  int
		// moved: the record lists enterprise.tetragon -> enterprise.kernel.
		moved bool
	}{
		"empty old name up":   {"config_version: 9\nenterprise:\n  tetragon: {}\n  kernel:\n    mode: enforce\n", "config_version: 10\nenterprise:\n  kernel:\n    mode: enforce\n", 9, 10, false},
		"empty new name up":   {"config_version: 9\nenterprise:\n  tetragon:\n    mode: enforce\n  kernel:\n", "config_version: 10\nenterprise:\n  kernel:\n    mode: enforce\n", 9, 10, true},
		"empty new name down": {"config_version: 10\nenterprise:\n  tetragon:\n    mode: enforce\n  kernel: {}\n", "config_version: 9\nenterprise:\n  tetragon:\n    mode: enforce\n", 10, 9, false},
	} {
		t.Run(name, func(t *testing.T) {
			out, _, moves, err := migrateV10Document("config.yaml", []byte(c.src), c.from, c.to)
			if err != nil || string(out) != c.want {
				t.Fatalf("got %q, %v\nwant %q", out, err, c.want)
			}
			moved := false
			for _, m := range moves {
				moved = moved || (m.From == "enterprise.tetragon" && m.To == "enterprise.kernel")
			}
			if moved != c.moved {
				t.Fatalf("moved = %v, want %v (moves %+v)", moved, c.moved, moves)
			}
		})
	}
}

// Down to config_version 9: backend auto (the only backend a 1.0.11 helper
// runs) and an empty controls list are dropped; nothing else changes.
func TestMigrateKernelV9DownDropsAutoBackend(t *testing.T) {
	src := "config_version: 10\nenterprise:\n  kernel:\n    mode: consume\n    backend: auto\n    controls: []\n    burn_in: 48h\n"
	out, _, _, err := migrateV10Document("config.yaml", []byte(src), 10, 9)
	if err != nil {
		t.Fatal(err)
	}
	want := "config_version: 9\nenterprise:\n  tetragon:\n    mode: consume\n    burn_in: 48h\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func mustRoot(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	return v8DocumentRoot(&doc)
}
