// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// The reader's field rules the conflict check and the bridge share: a code
// body is a command unless its object names a file target, and an envelope
// string is a command text, an envelope array an argv.
func TestGAP2336ReaderArgumentFields(t *testing.T) {
	for _, row := range []struct {
		key   string
		keys  []string
		field string
		known bool
	}{
		{"code", []string{"code"}, "command", true},
		{"Code", []string{"Code", "timeout"}, "command", true},
		{"code", []string{"code", "filePath"}, "", false},
		{"code", []string{"code", "path"}, "", false},
		{"code", []string{"code", "url"}, "", false},
		{"script", []string{"script", "path"}, "command", true},
		{"note", []string{"note"}, "", false},
	} {
		field, known := actionfacts.ReadArgumentFieldIn(row.key, row.keys)
		if field != row.field || known != row.known {
			t.Errorf("ReadArgumentFieldIn(%q, %v) = %q,%t; want %q,%t", row.key, row.keys, field, known, row.field, row.known)
		}
	}
	for _, row := range []struct {
		field string
		value any
		want  string
	}{
		{"args", "true", "command"},
		{"args", []any{"true"}, "argv"},
		{"args", map[string]any{"a": 1}, "args"},
		{"args", `{"command":"x"}`, "args"},
		{"nested", "x", "command"},
		{"nested", []any{"x"}, "argv"},
		{"command", "x", "command"},
		{"path", "x", "path"},
	} {
		if got := actionfacts.ArgumentValueField(row.field, row.value); got != row.want {
			t.Errorf("ArgumentValueField(%q, %#v) = %q, want %q", row.field, row.value, got, row.want)
		}
	}
}
