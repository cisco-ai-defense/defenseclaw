// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

const v9SandboxSource = `config_version: 9
# the sandbox settings
openshell:
  enabled: true # on
  binary: /opt/os/openshell
  gateway:
    name: team
  ingress_port: 19101
  egress_port: 19102
  pack: strict
  keep_headless: true
  upstream_telemetry: true
  token_delivery: env
  egress:
    block: [paste.example]
  admin:
    min_profile: balanced
guardrail:
  mode: observe
`

const v10SandboxGolden = `config_version: 10
# the sandbox settings
sandbox:
  enabled: true # on
  backend: openshell
  ingress_port: 19101
  pack: strict
  egress:
    block: [paste.example]
  admin:
    min_profile: balanced
  openshell:
    binary: /opt/os/openshell
    gateway:
      name: team
    egress_port: 19102
    keep_headless: true
    upstream_telemetry: true
    token_delivery: env
guardrail:
  mode: observe
`

func writeV10Fixture(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMigrateV10Golden(t *testing.T) {
	path := writeV10Fixture(t, v9SandboxSource)
	result, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != v10SandboxGolden {
		t.Fatalf("migrated config.yaml:\n%s\nwant:\n%s", got, v10SandboxGolden)
	}
	if !bytes.Equal(result.Migrated, got) || result.Already {
		t.Fatalf("result does not describe the write: already=%v", result.Already)
	}
	backup, err := os.ReadFile(path + ConfigV9BackupSuffix)
	if err != nil || string(backup) != v9SandboxSource {
		t.Fatalf("config.yaml.v9.bak = %q, %v; want the config_version 9 source", backup, err)
	}
	raw, err := os.ReadFile(MigrationV10RecordPath(path))
	if err != nil {
		t.Fatal(err)
	}
	var record MigrationRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.FromVersion != 9 || record.ToVersion != 10 || record.Pending || record.Actor != "migration" {
		t.Fatalf("record = %+v", record)
	}
	moved := map[string]string{}
	for _, m := range record.Moved {
		if m.Value != nil {
			t.Fatalf("a move records its value: %+v", m)
		}
		moved[m.From] = m.To
	}
	for from, to := range map[string]string{
		"openshell.enabled": "sandbox.enabled", "openshell.binary": "sandbox.openshell.binary",
		"openshell.gateway": "sandbox.openshell.gateway", "openshell.admin": "sandbox.admin",
		"openshell.upstream_telemetry": "sandbox.openshell.upstream_telemetry",
	} {
		if moved[from] != to {
			t.Errorf("moved[%s] = %q, want %q", from, moved[from], to)
		}
	}
	if len(moved) != 11 {
		t.Errorf("moved %d keys, want 11 (every child of openshell:): %v", len(moved), moved)
	}
	if record.SourceSHA256 == record.ResultSHA256 || !strings.Contains(strings.Join(result.Written, " "), MigrationV10RecordFile) {
		t.Fatalf("record digests or written list wrong: %+v %v", record, result.Written)
	}

	// Again: nothing to do, nothing written, the stored record returned.
	again, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path})
	if err != nil || !again.Already || len(again.Written) != 0 || again.Record.SourceSHA256 != record.SourceSHA256 {
		t.Fatalf("re-apply = %+v, %v", again, err)
	}
}

func TestMigrateV10LoadEqualsTheInMemoryMapping(t *testing.T) {
	// One folder, so the pack_dir default (under the data_dir) is the same.
	dir := t.TempDir()
	v9, v10 := filepath.Join(dir, "v9.yaml"), filepath.Join(dir, "v10.yaml")
	for path, src := range map[string]string{v9: v9SandboxSource, v10: v10SandboxGolden} {
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mapped, err := LoadFromFile(v9)
	if err != nil {
		t.Fatal(err)
	}
	migrated, err := LoadFromFile(v10)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mapped.Sandbox, migrated.Sandbox) {
		t.Fatalf("v9 mapped in memory:\n%+v\nv10 migrated:\n%+v", mapped.Sandbox, migrated.Sandbox)
	}
	if migrated.ConfigVersion != ConfigVersionV10 {
		t.Fatalf("ConfigVersion = %d", migrated.ConfigVersion)
	}
}

func TestMigrateV10EnterpriseBlockAndNoBackendWithoutEnabled(t *testing.T) {
	src := "config_version: 9\nopenshell:\n  pack: open\nenterprise:\n  openshell:\n    driver: vm\n"
	out, already, moves, err := migrateV10Document("config.yaml", []byte(src), 9, 10)
	if err != nil || already {
		t.Fatal(already, err)
	}
	want := "config_version: 10\nsandbox:\n  pack: open\nenterprise:\n  sandbox:\n    openshell:\n      driver: vm\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	if len(moves) != 2 || moves[1].From != "enterprise.openshell" || moves[1].To != "enterprise.sandbox.openshell" {
		t.Fatalf("moves = %+v", moves)
	}
}

func TestMigrateV10KeepsBOMAndCRLF(t *testing.T) {
	src := "\xef\xbb\xbfconfig_version: 9\r\nopenshell:\r\n  enabled: false\r\n  binary: openshell\r\n"
	out, _, _, err := migrateV10Document("config.yaml", []byte(src), 9, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := "\xef\xbb\xbfconfig_version: 10\r\nsandbox:\r\n  enabled: false\r\n  backend: openshell\r\n  openshell:\r\n    binary: openshell\r\n"
	if string(out) != want {
		t.Fatalf("got %q\nwant %q", out, want)
	}
}

func TestMigrateV10Refusals(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"both blocks":      {"config_version: 9\nopenshell: {pack: open}\nsandbox: {pack: strict}\n", "keep only sandbox"},
		"config_version 8": {"config_version: 8\nopenshell: {pack: open}\n", "--to 9` first"},
		"no version":       {"openshell: {pack: open}\n", "no integer config_version"},
		"newer":            {"config_version: 11\n", "reads config_version 9, not 11"},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeV10Fixture(t, c.src)
			_, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if got, _ := os.ReadFile(path); string(got) != c.src {
				t.Fatalf("a refused migration changed config.yaml: %q", got)
			}
		})
	}
}

func TestMigrateV10DryRunAndStaleSourceWriteNothing(t *testing.T) {
	path := writeV10Fixture(t, v9SandboxSource)
	result, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path, DryRun: true})
	if err != nil || string(result.Migrated) != v10SandboxGolden || len(result.Written) != 0 {
		t.Fatalf("dry run = %+v, %v", result, err)
	}
	stale := strings.Replace(v9SandboxSource, "pack: strict", "pack: open", 1)
	if _, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path, Source: []byte(stale)}); err == nil ||
		!strings.Contains(err.Error(), "changed while the config_version 10 migration ran") {
		t.Fatalf("a stale source committed: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != v9SandboxSource {
		t.Fatal("config.yaml changed")
	}
	for _, name := range []string{"config.yaml" + ConfigV9BackupSuffix, MigrationV10RecordFile} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a run that wrote nothing: %v", name, err)
		}
	}
}

func TestMigrateV10KeepsAnEarlierBackupAndRecord(t *testing.T) {
	path := writeV10Fixture(t, v9SandboxSource)
	dir := filepath.Dir(path)
	if err := os.WriteFile(path+ConfigV9BackupSuffix, []byte("config_version: 9\n# older\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(MigrationV10RecordPath(path), []byte(`{"source_sha256":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path + ConfigV9BackupSuffix); string(got) != v9SandboxSource {
		t.Fatalf("backup = %q, want this run's source", got)
	}
	entries, _ := os.ReadDir(dir)
	var kept []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "config.yaml"+ConfigV9BackupSuffix+".") || strings.HasPrefix(e.Name(), "migration-v10.") && e.Name() != MigrationV10RecordFile {
			kept = append(kept, e.Name())
		}
	}
	if len(kept) != 2 {
		t.Fatalf("earlier backup and record not kept as siblings: %v", kept)
	}
}

func TestMigrateV10ConcurrentRunsCommitOnce(t *testing.T) {
	path := writeV10Fixture(t, v9SandboxSource)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path, Source: []byte(v9SandboxSource)})
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !strings.Contains(err.Error(), "changed while") {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d runs committed from the same source, want exactly 1", ok)
	}
	if got, _ := os.ReadFile(path); string(got) != v10SandboxGolden {
		t.Fatalf("config.yaml = %q", got)
	}
}

func TestMigrateV10ToV9KeepsEveryValue(t *testing.T) {
	path := writeV10Fixture(t, v10SandboxGolden)
	result, err := MigrateV10ToV9(context.Background(), MigrateV10Input{ConfigPath: path})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	var down, want map[string]any
	if err := yaml.Unmarshal(got, &down); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(v9SandboxSource), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(down, want) {
		t.Fatalf("down-migrated:\n%s\nwant the values of the config_version 9 source", got)
	}
	if !strings.Contains(string(got), "# the sandbox settings") || !strings.Contains(string(got), "# on") {
		t.Fatalf("comments lost:\n%s", got)
	}
	if b, _ := os.ReadFile(path + ConfigV10BackupSuffix); !strings.HasPrefix(string(b), "config_version: 10\n") {
		t.Fatalf("config.yaml.v10.bak = %q", b)
	}
	if _, err := os.Stat(MigrationV10RecordPath(path)); !os.IsNotExist(err) || result.Already {
		t.Fatalf("the reverse run wrote a record or reported nothing: %v %v", err, result.Already)
	}
	// The result loads as config_version 9, as a release that reads up to 9 would.
	cfg, err := LoadFromFile(path)
	if err != nil || cfg.ConfigVersion != ConfigVersionV9 || cfg.Sandbox.OpenShell.Binary != "/opt/os/openshell" {
		t.Fatalf("down-migrated file: %v %+v", err, cfg)
	}
	if err := rejectV10RemovedKeysBytes(got); err != nil {
		t.Fatal(err)
	}
	// And back up again: the same document as the first migration made.
	if _, err := MigrateV10(context.Background(), MigrateV10Input{ConfigPath: path}); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(path)
	var upAgain, first map[string]any
	_ = yaml.Unmarshal(again, &upAgain)
	_ = yaml.Unmarshal([]byte(v10SandboxGolden), &first)
	if !reflect.DeepEqual(upAgain, first) {
		t.Fatalf("round trip changed values:\n%s", again)
	}
}

func TestMigrateV10ToV9MovesTheEnterpriseBlockBack(t *testing.T) {
	src := "config_version: 10\nsandbox:\n  pack: open\nenterprise:\n  sandbox:\n    openshell:\n      driver: vm\n"
	out, _, _, err := migrateV10Document("config.yaml", []byte(src), 10, 9)
	if err != nil {
		t.Fatal(err)
	}
	want := "config_version: 9\nopenshell:\n  pack: open\nenterprise:\n  openshell:\n    driver: vm\n"
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func rejectV10RemovedKeysBytes(raw []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return err
	}
	return rejectV10RemovedKeys("config.yaml", v8DocumentRoot(&doc))
}

// A config_version 8 or 9 file with a config_version 10 sandbox block is
// refused with one message that names the block, the block that version
// keeps it in and `defenseclaw config migrate`; the Python loader returns the
// same text (testdata/sandbox_block_messages.json pins both).
func TestSandboxBlockBeforeV10IsRefusedWithOneMessage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "sandbox_block_messages.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pinned struct {
		Cases []struct {
			Version    int    `json:"version"`
			Enterprise bool   `json:"enterprise"`
			Message    string `json:"message"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &pinned); err != nil || len(pinned.Cases) == 0 {
		t.Fatalf("testdata/sandbox_block_messages.json: %v", err)
	}
	for _, c := range pinned.Cases {
		if got := SandboxBlockBeforeV10Message(c.Version, c.Enterprise); got != c.Message {
			t.Errorf("SandboxBlockBeforeV10Message(%d, %v) = %q, want %q", c.Version, c.Enterprise, got, c.Message)
		}
	}
	for _, c := range []struct {
		src, path  string
		enterprise bool
		version    int
	}{
		{"config_version: 9\nsandbox:\n  enabled: true\n", "$.sandbox", false, 9},
		{"config_version: 9\nopenshell:\n  enabled: false\nsandbox:\n  enabled: true\n", "$.sandbox", false, 9},
		{"config_version: 9\nsandbox:\n  backend: openshell\n", "$.sandbox", false, 9},
		{"config_version: 9\nenterprise:\n  sandbox:\n    openshell:\n      driver: vm\n", "$.enterprise.sandbox", true, 9},
		// config_version 8 keeps the sandbox settings under openshell: too.
		{"config_version: 8\nsandbox:\n  enabled: true\n", "$.sandbox", false, 8},
		{"config_version: 8\nenterprise:\n  sandbox:\n    openshell:\n      driver: vm\n", "$.enterprise.sandbox", true, 8},
	} {
		want := SandboxBlockBeforeV10Message(c.version, c.enterprise)
		for _, msg := range []string{fmt.Sprintf("config_version %d files keep the sandbox settings under `", c.version), "`defenseclaw config migrate`"} {
			if !strings.Contains(want, msg) {
				t.Fatalf("the message %q does not say %q", want, msg)
			}
		}
		err := ValidateV8SchemaBytes("config.yaml", []byte(c.src))
		var refused *V8YAMLError
		if !errors.As(err, &refused) || refused.Path != c.path || refused.Summary != want || refused.ConfigVersion != c.version {
			t.Errorf("%q: schema err = %#v, want %s refused with %q", c.src, err, c.path, want)
		}
		if c.enterprise {
			continue // a per-user file refuses the enterprise block itself first
		}
		// The gateway's loader (gateway start, config validate).
		path := writeV10Fixture(t, c.src)
		if _, err := LoadRuntimeV8File(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: load err = %v, want %q", c.src, err, want)
		}
	}
	// config_version 10 reads sandbox:, and a version 9 openshell: block loads.
	for _, src := range []string{"config_version: 10\nsandbox:\n  enabled: true\n", "config_version: 9\nopenshell:\n  enabled: true\n"} {
		if err := ValidateV8SchemaBytes("config.yaml", []byte(src)); err != nil {
			t.Errorf("%q: %v", src, err)
		}
	}
}

func TestMigrateV10ToV9RefusesWhatV9CannotHold(t *testing.T) {
	src := "config_version: 10\nsandbox:\n  backend: box\n  pack: open\n"
	path := writeV10Fixture(t, src)
	if _, err := MigrateV10ToV9(context.Background(), MigrateV10Input{ConfigPath: path}); err == nil ||
		!strings.Contains(err.Error(), "sandbox.backend") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != src {
		t.Fatal("a refused reverse migration changed config.yaml")
	}
}

func TestV10RefusesTheV9Blocks(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "sandbox_block_messages.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pinned struct {
		Cases []struct {
			Enterprise bool   `json:"enterprise"`
			Path       string `json:"path"`
			Summary    string `json:"summary"`
			Action     string `json:"action"`
		} `json:"v10_cases"`
	}
	if err := json.Unmarshal(raw, &pinned); err != nil || len(pinned.Cases) != 2 {
		t.Fatalf("testdata/sandbox_block_messages.json v10_cases: %v", err)
	}
	sources := map[bool]string{
		false: "config_version: 10\nopenshell:\n  pack: open\n",
		true:  "config_version: 10\nenterprise:\n  openshell:\n    driver: vm\n",
	}
	for _, c := range pinned.Cases {
		if V10RetiredKeySummary != c.Summary || SandboxBlockInV10Action(c.Enterprise) != c.Action {
			t.Errorf("enterprise=%v: refusal %q; %q, want %q; %q", c.Enterprise, V10RetiredKeySummary,
				SandboxBlockInV10Action(c.Enterprise), c.Summary, c.Action)
		}
		src := sources[c.Enterprise]
		path := writeV10Fixture(t, src)
		_, err := LoadFromFile(path)
		if err == nil || !strings.Contains(err.Error(), c.Path) || !strings.Contains(err.Error(), c.Action) {
			t.Errorf("%q: err = %v, want a refusal naming %s: %s", src, err, c.Path, c.Action)
		}
		var refused *V8YAMLError
		err = ValidateV8SchemaBytes("config.yaml", []byte(src))
		if !errors.As(err, &refused) || refused.Path != c.Path || refused.Summary != c.Summary || refused.Action != c.Action {
			t.Errorf("%q: schema err = %#v, want %s refused with %q; %q", src, err, c.Path, c.Summary, c.Action)
		}
		if c.Enterprise {
			continue // a per-user file refuses the enterprise block itself first
		}
		// The gateway's loader (gateway start, config validate).
		if _, err := LoadRuntimeV8File(path); err == nil || !strings.Contains(err.Error(), c.Action) {
			t.Errorf("%q: runtime load err = %v, want %q", src, err, c.Action)
		}
	}
	if err := rejectV10RemovedKeysBytes([]byte("config_version: 9\nopenshell: {}\n")); err != nil {
		t.Fatalf("a config_version 9 openshell: block refused: %v", err)
	}
}

func TestSourceConfigVersion(t *testing.T) {
	if SourceConfigVersion([]byte("config_version: 10\n")) != 10 || SourceConfigVersion([]byte(":::")) != 0 {
		t.Fatal("SourceConfigVersion")
	}
}
