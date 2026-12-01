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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

// The config_version 9 -> 10 migration moves keys only: openshell: becomes
// sandbox: (the keys every sandbox backend reads directly, the OpenShell-only
// keys under sandbox.openshell) and enterprise.openshell becomes
// enterprise.sandbox.openshell. It is the one implementation:
// `defenseclaw-gateway config migrate --to 10` and the Python
// CONFIG_MIGRATIONS[9] step call it, and the loader maps a config_version 9
// file the same way in memory (MapLegacySandboxSource) without writing it.
// MigrateV10ToV9 is its inverse, for a downgrade to a release that reads
// config_version 9 (`config migrate --to 9` on a config_version 10 file).
const (
	// MigrationV10RecordFile is the evidence record of the migration.
	MigrationV10RecordFile = "migration-v10.json"
	// ConfigV9BackupSuffix is appended to config.yaml for the
	// config_version 9 bytes the migration replaced.
	ConfigV9BackupSuffix = ".v9.bak"
	// ConfigV10BackupSuffix is appended to config.yaml for the
	// config_version 10 bytes MigrateV10ToV9 replaced.
	ConfigV10BackupSuffix = ".v10.bak"
)

// MigrationV10RecordPath is migration-v10.json next to configPath.
func MigrationV10RecordPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), MigrationV10RecordFile)
}

// MigrateV10Input names the migration inputs.
type MigrateV10Input struct {
	// ConfigPath is config.yaml.
	ConfigPath string
	// Source is its bytes; when nil they are read from ConfigPath.
	Source []byte
	// Managed is true on StandaloneEnterprise() hosts (the record's actor).
	Managed bool
	// DryRun computes the result without writing anything.
	DryRun bool
}

// MigrateV10Result is what a migration did.
type MigrateV10Result struct {
	// Migrated is the migrated document (the source when Already).
	Migrated []byte
	// Already is true when the source was at the target version.
	Already bool
	// Record is the evidence; MigrateV10 writes it to MigrationV10RecordFile.
	Record MigrationRecord
	// Written lists the files written (empty for DryRun and Already).
	Written []string
}

// v10Steps move a config_version 9 root mapping to config_version 10, in
// order. Each changes the mapping in place and keeps node comments. The
// kernel step (enterprise.tetragon -> enterprise.kernel) joins this list.
var v10Steps = []func(root *yaml.Node) error{migrateSandboxV10}

// v9DownSteps move a config_version 10 root mapping back to config_version 9,
// in order: the inverse of v10Steps.
var v9DownSteps = []func(root *yaml.Node) error{migrateSandboxV9Down}

// migrateSandboxV10 moves openshell: to sandbox: and enterprise.openshell to
// enterprise.sandbox.openshell (MapLegacySandboxNode), and records the
// backend the file ran, sandbox.backend: openshell, when it set
// openshell.enabled, true or false. A document with both blocks is refused.
func migrateSandboxV10(root *yaml.Node) error {
	legacy := v8YAMLMapValue(root, LegacySandboxKey)
	enabled := legacy != nil && legacy.Kind == yaml.MappingNode && mapKeyIndex(legacy, "enabled") >= 0
	if _, err := MapLegacySandboxNode(root); err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	sandbox := v8YAMLMapValue(root, SandboxKey)
	if sandbox == nil || sandbox.Kind != yaml.MappingNode || mapKeyIndex(sandbox, "backend") >= 0 {
		return nil
	}
	at := mapKeyIndex(sandbox, "enabled") + 2
	key := sandbox.Content[at-2]
	nodes := []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "backend", Line: key.Line, Column: key.Column},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "openshell", Line: key.Line, Column: key.Column},
	}
	sandbox.Content = append(sandbox.Content[:at], append(nodes, sandbox.Content[at:]...)...)
	return nil
}

// migrateSandboxV9Down is MapSandboxNodeToV9: it refuses a value
// config_version 9 cannot hold, such as a backend other than openshell.
func migrateSandboxV9Down(root *yaml.Node) error {
	_, err := MapSandboxNodeToV9(root)
	return err
}

// sandboxV10Moves lists, before migrateSandboxV10 runs, every key it moves.
// No values: a sandbox key can hold a path or a host the record need not
// repeat.
func sandboxV10Moves(root *yaml.Node) []MigrationMove {
	var moves []MigrationMove
	if legacy := v8YAMLMapValue(root, LegacySandboxKey); legacy != nil && legacy.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(legacy.Content); i += 2 {
			from := LegacySandboxKey + "." + legacy.Content[i].Value
			to, _ := SandboxKeyV10(from)
			moves = append(moves, MigrationMove{Source: "config", From: from, To: to})
		}
	}
	if v8YAMLMapValue(v8YAMLMapValue(root, "enterprise"), "openshell") != nil {
		moves = append(moves, MigrationMove{Source: "config", From: LegacyEnterpriseOpenShellKey, To: EnterpriseSandboxOpenShellKey})
	}
	return moves
}

// MigrateV10 migrates a config_version 9 config.yaml to config_version 10.
// A source already at 10 is returned unchanged with nothing written; a
// config_version 8 source is refused (MigrateV9 first). A committing run
// takes the config lock, keeps the config_version 9 bytes in
// config.yaml.v9.bak (an older backup is kept as a timestamped sibling),
// writes migration-v10.json and then config.yaml, all or nothing for
// config.yaml. Comments, key order, a UTF-8 BOM and CRLF line ends are kept.
func MigrateV10(ctx context.Context, in MigrateV10Input) (*MigrateV10Result, error) {
	return migrateBetween(ctx, in, ConfigVersionV9, ConfigVersionV10)
}

// MigrateV10ToV9 migrates a config_version 10 config.yaml back to
// config_version 9 for a release that reads up to 9, keeping every value:
// the inverse key moves of MigrateV10. A value config_version 9 has no place
// for is refused and nothing is written. A source already at 9 is returned
// unchanged. A committing run keeps the config_version 10 bytes in
// config.yaml.v10.bak; it writes no record (migration-v10.json stays, and
// the next MigrateV10 keeps it as a timestamped sibling).
func MigrateV10ToV9(ctx context.Context, in MigrateV10Input) (*MigrateV10Result, error) {
	return migrateBetween(ctx, in, ConfigVersionV10, ConfigVersionV9)
}

func migrateBetween(ctx context.Context, in MigrateV10Input, from, to int) (*MigrateV10Result, error) {
	path := strings.TrimSpace(in.ConfigPath)
	if path == "" {
		path = ConfigPath()
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config: resolve %s: %w", path, err)
	}
	source := in.Source
	if source == nil {
		if source, err = os.ReadFile(abs); err != nil {
			return nil, fmt.Errorf("config: read %s: %w", abs, err)
		}
	}
	record := MigrationRecord{
		SchemaVersion: MigrationRecordSchemaVersion,
		FromVersion:   from,
		ToVersion:     to,
		MigratedAt:    time.Now().UTC().Format(time.RFC3339),
		Actor:         "migration",
		SourceSHA256:  cfgtxn.SHA256Hex(source),
		Moved:         []MigrationMove{},
		Conflicts:     []MigrationConflict{},
	}
	if in.Managed {
		record.Actor = "lifecycle"
	}
	migrated, already, moves, err := migrateV10Document(abs, source, from, to)
	if err != nil {
		return nil, err
	}
	result := &MigrateV10Result{Migrated: migrated, Already: already}
	if already {
		record.FromVersion = to
		record.ResultSHA256 = record.SourceSHA256
		result.Record = record
		if stored, ok := readMigrationV10Record(abs); ok && to == ConfigVersionV10 {
			result.Record = stored
		}
		return result, nil
	}
	record.Moved = append(record.Moved, moves...)
	record.ResultSHA256 = cfgtxn.SHA256Hex(migrated)
	result.Record = record
	if err := ValidateCandidate(abs, migrated); err != nil {
		return nil, fmt.Errorf("config: the migrated config_version %d document does not validate: %w", to, err)
	}
	if in.DryRun {
		return result, nil
	}
	result.Written, err = commitV10Migration(ctx, abs, source, migrated, &result.Record)
	return result, err
}

// migrateV10Document is the pure transform of source from config_version
// from to config_version to.
func migrateV10Document(path string, source []byte, from, to int) ([]byte, bool, []MigrationMove, error) {
	body, bom := bytes.CutPrefix(source, []byte("\xef\xbb\xbf"))
	crlf := bytes.Contains(body, []byte("\r\n"))
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, false, nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	root := v8DocumentRoot(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, false, nil, fmt.Errorf("config: %s root must be a mapping", path)
	}
	versionNode := v8YAMLMapValue(root, "config_version")
	var version int
	if versionNode == nil || versionNode.Decode(&version) != nil {
		return nil, false, nil, fmt.Errorf("config: %s has no integer config_version", path)
	}
	switch {
	case version == to:
		return source, true, nil, nil
	case version == ObservabilityV8ConfigVersion && to == ConfigVersionV10:
		return nil, false, nil, fmt.Errorf("config: %s is config_version 8; run `defenseclaw-gateway config migrate --to 9` first, "+
			"or `defenseclaw migrate`, which runs both steps", path)
	case version != from:
		return nil, false, nil, fmt.Errorf("config: the config_version %d migration reads config_version %d, not %d", to, from, version)
	}
	if v9SecureClientDocument(root) {
		return nil, false, nil, fmt.Errorf("config: %s is a Secure Client config, which stays on config_version 8", path)
	}
	var moves []MigrationMove
	steps := v10Steps
	if to == ConfigVersionV9 {
		steps = v9DownSteps
	} else {
		moves = sandboxV10Moves(root)
	}
	for _, step := range steps {
		if err := step(root); err != nil {
			return nil, false, nil, err
		}
	}
	versionNode.Value = fmt.Sprint(to)
	versionNode.Tag = "!!int"
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, false, nil, fmt.Errorf("config: encode the migrated config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, false, nil, fmt.Errorf("config: encode the migrated config: %w", err)
	}
	migrated := out.Bytes()
	if crlf {
		migrated = bytes.ReplaceAll(migrated, []byte("\n"), []byte("\r\n"))
	}
	if bom {
		migrated = append([]byte("\xef\xbb\xbf"), migrated...)
	}
	return migrated, false, moves, nil
}

// commitV10Migration writes the backup, the record (MigrateV10 only) and
// config.yaml under the config lock, checking that config.yaml still holds
// source.
func commitV10Migration(ctx context.Context, path string, source, migrated []byte, record *MigrationRecord) (written []string, err error) {
	txn, err := cfgtxn.Begin(ctx, path, 0)
	if err != nil {
		return nil, err
	}
	defer txn.Close()
	current, mode, exists, err := txn.Read()
	if err != nil {
		return nil, err
	}
	if !exists || !bytes.Equal(current, source) {
		return nil, fmt.Errorf("config: config.yaml changed while the config_version %d migration ran; run it again", record.ToVersion)
	}
	suffix := ConfigV9BackupSuffix
	if record.ToVersion == ConfigVersionV9 {
		suffix = ConfigV10BackupSuffix
	}
	backup := path + suffix
	earlier, err := os.ReadFile(backup)
	switch {
	case err == nil && bytes.Equal(earlier, source):
	case err == nil:
		kept := freeSiblingPath(backup + "." + migrationStamp())
		if err := cfgtxn.WriteFileDurable(kept, earlier, 0o600); err != nil {
			return written, err
		}
		written = append(written, kept)
		record.Notes = append(record.Notes, fmt.Sprintf("previous backup %s saved as %s", backup, kept))
		fallthrough
	case errors.Is(err, fs.ErrNotExist):
		if err := cfgtxn.WriteFileDurable(backup, source, mode); err != nil {
			return written, err
		}
		written = append(written, backup)
	default:
		return written, fmt.Errorf("config: read %s: %w", backup, err)
	}
	if record.ToVersion == ConfigVersionV10 {
		// The record exists before the config that it describes; an earlier
		// one is kept next to it.
		recordPath := MigrationV10RecordPath(path)
		if earlier, err := os.ReadFile(recordPath); err == nil {
			kept := freeSiblingPath(strings.TrimSuffix(recordPath, ".json") + "." + migrationStamp() + ".json")
			if err := cfgtxn.WriteFileDurable(kept, earlier, 0o600); err != nil {
				return written, err
			}
			written = append(written, kept)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return written, fmt.Errorf("config: read %s: %w", recordPath, err)
		}
		if err := writeMigrationRecord(recordPath, *record); err != nil {
			return written, err
		}
		written = append(written, recordPath)
	}
	reason := fmt.Sprintf("config_version %d migration", record.ToVersion)
	if _, err := commitV9Config(txn, current, migrated, exists, mode, cfgtxn.Writer{Actor: record.Actor, Reason: reason}); err != nil {
		return written, err
	}
	return append(written, path), nil
}

// readMigrationV10Record is migration-v10.json next to configPath.
func readMigrationV10Record(configPath string) (MigrationRecord, bool) {
	var record MigrationRecord
	raw, err := os.ReadFile(MigrationV10RecordPath(configPath))
	if err != nil || json.Unmarshal(raw, &record) != nil {
		return MigrationRecord{}, false
	}
	return record, record.SourceSHA256 != "" && record.ToVersion == ConfigVersionV10
}

// SourceConfigVersion is the config_version raw declares, or 0 when it does
// not parse or declares none.
func SourceConfigVersion(raw []byte) int {
	var doc struct {
		ConfigVersion int `yaml:"config_version"`
	}
	if decodeSourceYAML(raw, &doc) != nil {
		return 0
	}
	return doc.ConfigVersion
}

// NeedsMigrationV10 reports whether raw is a config_version 9 document
// (`defenseclaw migrate` moves it to 10; the loader reads it as it is).
func NeedsMigrationV10(raw []byte) bool {
	return SourceConfigVersion(raw) == ConfigVersionV9
}
