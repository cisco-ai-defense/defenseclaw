// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckedInCatalogsAreCurrent is make check-catalogs as a test.
func TestCheckedInCatalogsAreCurrent(t *testing.T) {
	if err := run(options{root: "../..", check: true}); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseBuildWritesElsewhereAndStampsVersion(t *testing.T) {
	out := t.TempDir()
	if err := run(options{root: "../..", out: out, productVersion: "9.9.9"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{settingsName, rulesName} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(data, []byte(`"product_version": "9.9.9"`)) {
			t.Errorf("%s is not stamped with the product version", name)
		}
		committed, err := os.ReadFile(filepath.Join("../..", catalogDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(committed, data) {
			t.Errorf("%s: the release build equals the committed catalog", name)
		}
	}
}

func TestCheckRefusesOtherModes(t *testing.T) {
	err := run(options{root: "../..", check: true, productVersion: "1.0.0"})
	if err == nil || !strings.Contains(err.Error(), "--check") {
		t.Fatalf("run(check, product-version) = %v", err)
	}
}
