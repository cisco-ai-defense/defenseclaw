// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package configcatalog

import (
	"strings"
	"testing"
	"time"
)

func TestFlattenSchemaRejectsCyclicRef(t *testing.T) {
	root := schemaNode{
		"properties": map[string]any{"loop": map[string]any{"$ref": "#/$defs/loop"}},
		"$defs":      map[string]any{"loop": map[string]any{"$ref": "#/$defs/loop"}},
	}
	done := make(chan error, 1)
	go func() {
		_, err := flattenSchema(root)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "cyclic $ref") {
			t.Fatalf("cyclic reference returned %v, want a cycle error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cyclic reference did not return")
	}
}

func TestFlattenSchemaBoundsRecursiveAllOf(t *testing.T) {
	root := schemaNode{
		"properties": map[string]any{"loop": map[string]any{"$ref": "#/$defs/loop"}},
		"$defs": map[string]any{"loop": map[string]any{
			"allOf": []any{map[string]any{"$ref": "#/$defs/loop"}},
		}},
	}
	done := make(chan error, 1)
	go func() {
		_, err := flattenSchema(root)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "reference depth") {
			t.Fatalf("recursive allOf returned %v, want a depth error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recursive allOf did not return")
	}
}
