// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A managed config_version 9 file with enterprise.kernel is refused before
// a rollback to a release older than 1.0.12, with the old name to write.
func TestFloorCheckNamesEnterpriseKernel(t *testing.T) {
	var doc any
	if err := yaml.Unmarshal([]byte("config_version: 9\nenterprise:\n  kernel:\n    mode: enforce\n"), &doc); err != nil {
		t.Fatal(err)
	}
	set := setConfigKeys(doc, []string{"enterprise.kernel"})
	if len(set) != 1 || set[0] != "enterprise.kernel" {
		t.Fatalf("set = %v", set)
	}
	if hint := newerConfigHint(set); !strings.Contains(hint, "rename the block back to enterprise.tetragon") {
		t.Fatalf("hint = %q", hint)
	}
	if hint := newerConfigHint([]string{"enterprise.sandbox"}); hint != "" {
		t.Fatalf("hint for another key = %q", hint)
	}
	found := false
	for _, key := range newerConfigKeys {
		found = found || (key.path == "enterprise.kernel" && key.since == [3]int{1, 0, 12})
	}
	if !found {
		t.Fatal("newerConfigKeys has no enterprise.kernel row")
	}
}
