// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

func TestRecordReleaseRequiresReleasedSchema(t *testing.T) {
	err := run(options{root: "../..", recordRelease: "1.0.11"})
	if err == nil || !strings.Contains(err.Error(), "requires --schema") {
		t.Fatalf("run without released schema = %v", err)
	}
}

func TestProductVersionMustFollowRecordedHistory(t *testing.T) {
	latest, next := nextHistoryPatch(t)
	for _, version := range []string{latest, "1.0.0", "not-a-version"} {
		t.Run(version, func(t *testing.T) {
			out := t.TempDir()
			err := run(options{root: "../..", productVersion: version, out: out})
			if err == nil || !strings.Contains(err.Error(), "product version") {
				t.Fatalf("run with product version %q = %v, want version error", version, err)
			}
			if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
				t.Fatalf("invalid product version wrote catalog output: entries=%d err=%v", len(entries), err)
			}
		})
	}
	if err := run(options{root: "../..", productVersion: next, out: t.TempDir()}); err != nil {
		t.Fatalf("run with next release product version: %v", err)
	}
}

func TestRecordedVersionRequiresExplicitDryRunMode(t *testing.T) {
	latest, _ := nextHistoryPatch(t)
	if err := run(options{root: "../..", productVersion: latest, allowRecordedVersion: true, out: t.TempDir()}); err != nil {
		t.Fatalf("rebuild recorded release for dry run: %v", err)
	}
	if err := run(options{root: "../..", productVersion: latest, allowRecordedVersion: true, expectBaseline: latest, out: t.TempDir()}); err == nil {
		t.Fatal("dry-run version bypass accepted the publish baseline gate")
	}
}

func TestProductVersionRequiresExpectedHistoryBaseline(t *testing.T) {
	latest, next := nextHistoryPatch(t)
	out := t.TempDir()
	if err := run(options{root: "../..", productVersion: next, expectBaseline: "0.0.0", out: out}); err == nil || !strings.Contains(err.Error(), "does not match previous release") {
		t.Fatalf("run with wrong expected baseline = %v", err)
	}
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
		t.Fatalf("wrong baseline wrote catalogs: entries=%d err=%v", len(entries), err)
	}
	if err := run(options{root: "../..", productVersion: next, expectBaseline: latest, out: out}); err != nil {
		t.Fatalf("run with correct expected baseline = %v", err)
	}
}

func nextHistoryPatch(t *testing.T) (string, string) {
	t.Helper()
	history, err := readHistory(filepath.Join("../..", catalogDir, historyName))
	if err != nil {
		t.Fatal(err)
	}
	latest := history.Latest()
	parts := strings.Split(latest, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid latest history version %q", latest)
	}
	patch, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	return latest, parts[0] + "." + parts[1] + "." + strconv.Itoa(patch+1)
}

func TestReadHistoryRequiresTrackedFile(t *testing.T) {
	_, err := readHistory(filepath.Join(t.TempDir(), historyName))
	if err == nil || !strings.Contains(err.Error(), "settings history") {
		t.Fatalf("read missing settings history = %v, want a history error", err)
	}
}

func TestPublishedCatalogsContainNoInternalMarkers(t *testing.T) {
	marker := regexp.MustCompile(`(?i)internal/|GAP-[0-9]+|TST-[0-9]+|codex:|claude:`)
	for _, name := range []string{settingsName, rulesName} {
		data, err := os.ReadFile(filepath.Join("../..", catalogDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if hit := marker.Find(data); hit != nil {
			t.Errorf("%s contains an internal marker %q", name, hit)
		}
		if name == rulesName && bytes.ContainsRune(data, '`') {
			t.Errorf("%s contains Markdown inline code", name)
		}
	}
	data, err := os.ReadFile(filepath.Join("../..", catalogDir, settingsName))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Settings []struct {
			Path string `json:"path"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, setting := range doc.Settings {
		if strings.Contains(strings.ToLower(setting.Path), "secure_client") {
			t.Errorf("Secure Client-only path appears in OSS settings catalog: %s", setting.Path)
		}
	}
}

func TestRecordReleaseLeavesHistoryOnCatalogBuildFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/catalog\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile(filepath.Join("../..", schemaPath))
	if err != nil {
		t.Fatal(err)
	}
	targetSchema := filepath.Join(root, schemaPath)
	if err := os.MkdirAll(filepath.Dir(targetSchema), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetSchema, schema, 0o600); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(filepath.Join("../..", catalogDir, historyName))
	if err != nil {
		t.Fatal(err)
	}
	targetHistory := filepath.Join(root, catalogDir, historyName)
	if err := os.MkdirAll(filepath.Dir(targetHistory), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetHistory, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(options{root: root, recordRelease: "9.9.9", recordSchema: targetSchema}); err == nil {
		t.Fatal("expected missing rules sources to reject catalog build")
	}
	after, err := os.ReadFile(targetHistory)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("history changed before both catalogs built")
	}
}

func TestRecordReleaseLeavesHistoryOnCatalogWriteFailure(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"go.mod", schemaPath, filepath.Join(catalogDir, historyName)} {
		data, err := os.ReadFile(filepath.Join("../..", name))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"policies/guardrail", "policies/guardrail-use-cases"} {
		source := filepath.Join("../..", dir)
		if err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel("../..", path)
			if err != nil {
				return err
			}
			out := filepath.Join(root, rel)
			if entry.IsDir() {
				return os.MkdirAll(out, 0o700)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(out, data, 0o600)
		}); err != nil {
			t.Fatal(err)
		}
	}
	historyPath := filepath.Join(root, catalogDir, historyName)
	before, err := os.ReadFile(historyPath)
	if err != nil {
		t.Fatal(err)
	}
	blockedOut := filepath.Join(root, "blocked-output")
	if err := os.WriteFile(blockedOut, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(options{root: root, recordRelease: "9.9.9", recordSchema: filepath.Join(root, schemaPath), out: blockedOut}); err == nil {
		t.Fatal("expected catalog output path to be refused")
	}
	after, err := os.ReadFile(historyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("history changed before catalogs were written")
	}
}
