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
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// errKernelBothSet is the refusal of a config that writes enterprise.kernel
// and its old name enterprise.tetragon: the old name is an alias, never a
// second source to merge (load and the config_version 10 migration).
var errKernelBothSet = errors.New("config: enterprise.kernel and enterprise.tetragon are both set; enterprise.tetragon is the old name of enterprise.kernel (accepted until 1.2.0): move its keys into enterprise.kernel and remove it")

// migrateKernelV10 renames enterprise.tetragon to enterprise.kernel in place
// (the key node only, so its comments, order and values stay). Every
// enterprise.tetragon key has the same name under enterprise.kernel.
// A document that has both is refused; one with only enterprise.kernel, or
// neither, is left as it is.
func migrateKernelV10(root *yaml.Node) error {
	enterprise := v8YAMLMapValue(root, "enterprise")
	if enterprise == nil || enterprise.Kind != yaml.MappingNode {
		return nil
	}
	old, current := mapKeyIndex(enterprise, "tetragon"), mapKeyIndex(enterprise, "kernel")
	if old < 0 {
		return nil
	}
	if current >= 0 {
		// As load does, an empty block of either name is no block.
		switch {
		case emptyYAMLValue(enterprise.Content[old+1]):
			removeMapPair(enterprise, old)
			return nil
		case !emptyYAMLValue(enterprise.Content[current+1]):
			return errKernelBothSet
		}
		removeMapPair(enterprise, current)
		old = mapKeyIndex(enterprise, "tetragon")
	}
	enterprise.Content[old].Value = "kernel"
	return nil
}

// removeMapPair removes the key at index at of a mapping and its value.
func removeMapPair(mapping *yaml.Node, at int) {
	mapping.Content = append(mapping.Content[:at], mapping.Content[at+2:]...)
}

// migrateKernelV9Down renames enterprise.kernel back to enterprise.tetragon
// for a config_version 9 build, which knows only that name. It refuses what
// config_version 9 cannot hold: a backend other than auto, and opt-in
// controls. backend: auto is the only backend such a build runs, so that one
// key is dropped (with its comments), as is an empty controls list. A
// document that has both names with content is refused.
func migrateKernelV9Down(root *yaml.Node) error {
	enterprise := v8YAMLMapValue(root, "enterprise")
	if enterprise == nil || enterprise.Kind != yaml.MappingNode {
		return nil
	}
	at := mapKeyIndex(enterprise, "kernel")
	if at < 0 {
		return nil
	}
	if old := mapKeyIndex(enterprise, "tetragon"); old >= 0 {
		switch {
		case emptyYAMLValue(enterprise.Content[at+1]):
			removeMapPair(enterprise, at)
			return nil
		case !emptyYAMLValue(enterprise.Content[old+1]):
			return errKernelBothSet
		}
		removeMapPair(enterprise, old)
		at = mapKeyIndex(enterprise, "kernel")
	}
	block := enterprise.Content[at+1]
	if block.Kind == yaml.MappingNode {
		if i := mapKeyIndex(block, "controls"); i >= 0 && !emptyYAMLValue(block.Content[i+1]) {
			return fmt.Errorf("config: enterprise.kernel.controls (opt-in kernel controls) cannot be written as config_version 9: " +
				"remove it, apply the change, then migrate")
		}
		if i := mapKeyIndex(block, "backend"); i >= 0 {
			if block.Content[i+1].Kind != yaml.ScalarNode {
				return fmt.Errorf("config: enterprise.kernel.backend is not a plain value; write auto or remove it, then migrate")
			}
			value := strings.TrimSpace(block.Content[i+1].Value)
			if value != "" && value != "auto" {
				return fmt.Errorf("config: enterprise.kernel.backend %q cannot be written as config_version 9, which runs only auto: "+
					"set it to auto or remove it, then migrate", value)
			}
			block.Content = append(block.Content[:i], block.Content[i+2:]...)
		}
		if i := mapKeyIndex(block, "controls"); i >= 0 {
			block.Content = append(block.Content[:i], block.Content[i+2:]...)
		}
	}
	enterprise.Content[at].Value = "tetragon"
	return nil
}

// emptyYAMLValue reports whether a node holds nothing: null, an empty
// scalar, or an empty sequence or mapping.
func emptyYAMLValue(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Tag == "!!null" || n.Value == ""
	case yaml.SequenceNode, yaml.MappingNode:
		return len(n.Content) == 0
	}
	return false
}

// kernelV10Moves lists, before migrateKernelV10 runs, the key it moves. It
// decides as migrateKernelV10 does: an empty enterprise.kernel beside a
// non-empty enterprise.tetragon is no block, so the old block still moves; an
// empty enterprise.tetragon is dropped, not moved; two non-empty blocks are
// refused, so nothing moves.
func kernelV10Moves(root *yaml.Node) []MigrationMove {
	enterprise := v8YAMLMapValue(root, "enterprise")
	if enterprise == nil || enterprise.Kind != yaml.MappingNode {
		return nil
	}
	old, current := mapKeyIndex(enterprise, "tetragon"), mapKeyIndex(enterprise, "kernel")
	if old < 0 {
		return nil
	}
	if current >= 0 && (emptyYAMLValue(enterprise.Content[old+1]) || !emptyYAMLValue(enterprise.Content[current+1])) {
		return nil
	}
	return []MigrationMove{{Source: "config", From: "enterprise.tetragon", To: "enterprise.kernel"}}
}
