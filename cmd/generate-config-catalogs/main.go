// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Command generate-config-catalogs writes the settings catalog (every
// config.yaml key of the configuration schema) and the rules catalog (every
// rule of the shipped rule packs) that a management console ingests for one
// DefenseClaw release, under schemas/config/catalog/.
//
//	go run ./cmd/generate-config-catalogs            # write both catalogs
//	go run ./cmd/generate-config-catalogs --check    # fail when either is stale
//	go run ./cmd/generate-config-catalogs --record-release 1.0.11
//	    # after a release: record the keys its schema introduced
//	go run ./cmd/generate-config-catalogs --product-version 1.0.11 --out DIR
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
	flag.StringVar(&opts.recordRelease, "record-release", "", "record the keys of this release's schema in the settings history")
	flag.StringVar(&opts.recordSchema, "schema", "", "with --record-release: the release's schema file (default: the checked-in schema)")
	flag.StringVar(&opts.productVersion, "product-version", "", "stamp a release build with this version")
	flag.StringVar(&opts.out, "out", "", "write the catalogs to this directory instead of "+catalogDir)
	flag.Parse()
	if err := run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "config catalog generation failed: %v\n", err)
		os.Exit(1)
	}
}

type options struct {
	root, recordRelease, recordSchema, productVersion, out string
	check                                                  bool
}

func run(opts options) error {
	root, err := filepath.Abs(opts.root)
	if err != nil {
		return fmt.Errorf("resolve repository root: %w", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return fmt.Errorf("repository root %q: %w", root, err)
	}
	if opts.check && (opts.recordRelease != "" || opts.out != "" || opts.productVersion != "") {
		return errors.New("--check takes no other mode flag")
	}
	historyPath := filepath.Join(root, catalogDir, historyName)
	history, err := readHistory(historyPath)
	if err != nil {
		return err
	}
	if opts.recordRelease != "" {
		schemaFile := opts.recordSchema
		if schemaFile == "" {
			schemaFile = filepath.Join(root, schemaPath)
		}
		schema, err := os.ReadFile(schemaFile)
		if err != nil {
			return fmt.Errorf("read schema: %w", err)
		}
		if err := history.RecordRelease(opts.recordRelease, schema); err != nil {
			return err
		}
		rendered, err := configcatalog.Render(history)
		if err != nil {
			return err
		}
		if err := os.WriteFile(historyPath, rendered, 0o644); err != nil {
			return fmt.Errorf("write settings history: %w", err)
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
	return nil
}

func readHistory(path string) (*configcatalog.History, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &configcatalog.History{Introduced: map[string]string{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read settings history: %w", err)
	}
	return configcatalog.ParseHistory(data)
}
