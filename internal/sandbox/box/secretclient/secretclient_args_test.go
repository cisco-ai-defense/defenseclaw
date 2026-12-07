// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package secretclient

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// TestBoxSecretClientRefusesBadArgsOnEveryPlatform runs where the fixture
// tests in secretclient_test.go do not (Windows): malformed arguments and an
// absent credential write nothing to stdout.
func TestBoxSecretClientRefusesBadArgsOnEveryPlatform(t *testing.T) {
	const id = "bx-0123456789ab"
	file := filepath.Join(t.TempDir(), id, "private", "helper.cred")
	args := func(file, id, port, name string) []string {
		return []string{"--credential-file", file, "--id", id, "--port", port, "--name", name}
	}
	for _, row := range []struct {
		name string
		args []string
		code int
	}{
		{"unknown flag", []string{"--unknown"}, 2},
		{"relative file", args(filepath.Join("rel", id, "private", "helper.cred"), id, "1234", "API_KEY"), 2},
		{"bad port", args(file, id, "0", "API_KEY"), 2},
		{"bad id", args(file, "bx-XYZ", "1234", "API_KEY"), 2},
		{"id not in path", args(file, "bx-0123456789ac", "1234", "API_KEY"), 2},
		{"bad name", args(file, id, "1234", "not a name"), 2},
		{"absent credential", args(file, id, "1234", "API_KEY"), 1},
	} {
		var out, errs bytes.Buffer
		if code := Run(row.args, &out, &errs); code != row.code || out.Len() != 0 || errs.Len() == 0 {
			t.Fatalf("%s: result=%d stdout bytes=%d stderr bytes=%d, want %d with no stdout", row.name, code, out.Len(), errs.Len(), row.code)
		}
	}
	var out, errs bytes.Buffer
	if code := Run([]string{"-h"}, &out, &errs); code != 0 || !strings.HasPrefix(out.String(), "usage:") || errs.Len() != 0 {
		t.Fatalf("help: result=%d", code)
	}
	if !IsInvocation([]string{"sandbox", "secret"}) || IsInvocation([]string{"sandbox"}) {
		t.Fatal("internal command dispatch changed")
	}
}
