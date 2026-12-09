// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Command generate-config-catalogs writes the settings catalog (every
// config.yaml key of the configuration schema) and the rules catalog (every
// rule of the shipped rule packs) that a management console ingests for one
// DefenseClaw release, under schemas/config/catalog/.
//
//	go run ./cmd/generate-config-catalogs            # write both catalogs
//	go run ./cmd/generate-config-catalogs --check    # fail when either is stale
//	go run ./cmd/generate-config-catalogs --record-release 1.0.11 --schema RELEASE_SCHEMA.json
//	    # after a release: record the keys its schema introduced
//	go run ./cmd/generate-config-catalogs --product-version 1.0.12 --out DIR
//	    # release artifacts: stamp the version, give it to unreleased keys
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/configcatalog"
	"golang.org/x/mod/semver"
)

const (
	schemaPath   = "schemas/config/v8/defenseclaw-config.schema.json"
	catalogDir   = "schemas/config/catalog"
	settingsName = "settings-catalog.json"
	rulesName    = "rules-catalog.json"
	historyName  = "settings-history.json"
)

func main() {
	var opts options
	flag.StringVar(&opts.root, "root", ".", "repository root")
	flag.BoolVar(&opts.check, "check", false, "fail if a checked-in catalog is stale")
	flag.StringVar(&opts.recordRelease, "record-release", "", "record the keys and enum values of this release's schema in the settings history")
	flag.StringVar(&opts.recordSchema, "schema", "", "with --record-release: the schema file shipped in the named release (required)")
	flag.StringVar(&opts.productVersion, "product-version", "", "stamp a release build with this version")
	flag.StringVar(&opts.expectBaseline, "expect-baseline", "", "require settings history to end at this previous release")
	flag.BoolVar(&opts.allowRecordedVersion, "allow-recorded-version", false, "allow an already recorded release version for a nonpublishing dry run")
	flag.StringVar(&opts.out, "out", "", "write the catalogs to this directory instead of "+catalogDir)
	flag.Parse()
	if err := run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "config catalog generation failed: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	root, recordRelease, recordSchema, productVersion, expectBaseline, out string
	check                                                                  bool
	allowRecordedVersion                                                   bool
}

func run(opts options) error {
	root, err := filepath.Abs(opts.root)
	if err != nil {
		return fmt.Errorf("resolve repository root: %w", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return fmt.Errorf("repository root %q: %w", root, err)
	}
	if opts.check && (opts.recordRelease != "" || opts.out != "" || opts.productVersion != "" || opts.expectBaseline != "" || opts.allowRecordedVersion) {
		return errors.New("--check takes no other mode flag")
	}
	if opts.allowRecordedVersion && (opts.expectBaseline != "" || opts.recordRelease != "" || opts.productVersion == "") {
		return errors.New("--allow-recorded-version requires --product-version without --expect-baseline or --record-release")
	}
	if opts.expectBaseline != "" && opts.productVersion == "" {
		return errors.New("--expect-baseline requires --product-version")
	}
	historyPath := filepath.Join(root, catalogDir, historyName)
	history, err := readHistory(historyPath)
	if err != nil {
		return err
	}
	if opts.expectBaseline != "" && history.Latest() != opts.expectBaseline {
		return fmt.Errorf("settings history baseline %q does not match previous release %q", history.Latest(), opts.expectBaseline)
	}
	if opts.productVersion != "" {
		version := "v" + opts.productVersion
		if !semver.IsValid(version) {
			return fmt.Errorf("product version %q is not a semantic version", opts.productVersion)
		}
		if latest := history.Latest(); latest != "" && semver.Compare(version, "v"+latest) <= 0 && !opts.allowRecordedVersion {
			return fmt.Errorf("product version %q must be newer than recorded history baseline %q", opts.productVersion, latest)
		}
	}
	var historyRendered []byte
	if opts.recordRelease != "" {
		schemaFile := opts.recordSchema
		if schemaFile == "" {
			return errors.New("--record-release requires --schema from the named release")
		}
		schema, err := os.ReadFile(schemaFile)
		if err != nil {
			return fmt.Errorf("read schema: %w", err)
		}
		if err := history.RecordRelease(opts.recordRelease, schema); err != nil {
			return err
		}
		historyRendered, err = configcatalog.Render(history)
		if err != nil {
			return err
		}
	}

	schema, err := os.ReadFile(filepath.Join(root, schemaPath))
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	settings, err := configcatalog.BuildSettings(configcatalog.SettingsInput{
		Schema: schema, SchemaPath: schemaPath, History: history, ProductVersion: opts.productVersion,
	})
	if err != nil {
		return err
	}
	rules, err := configcatalog.BuildRules(configcatalog.RulesInput{Root: root, ProductVersion: opts.productVersion})
	if err != nil {
		return err
	}
	outputs := map[string]any{settingsName: settings, rulesName: rules}

	dir := filepath.Join(root, catalogDir)
	if opts.out != "" {
		dir = opts.out
	}
	for _, name := range []string{settingsName, rulesName} {
		rendered, err := configcatalog.Render(outputs[name])
		if err != nil {
			return fmt.Errorf("render %s: %w", name, err)
		}
		path := filepath.Join(dir, name)
		if opts.check {
			current, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", name, err)
			}
			if !bytes.Equal(current, rendered) {
				return fmt.Errorf("%s/%s is stale; run make catalogs", catalogDir, name)
			}
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, rendered, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	if historyRendered != nil {
		if err := os.WriteFile(historyPath, historyRendered, 0o644); err != nil {
			return fmt.Errorf("write settings history: %w", err)
		}
	}
	return nil
}

func readHistory(path string) (*configcatalog.History, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read settings history: %w", err)
	}
	return configcatalog.ParseHistory(data)
}
