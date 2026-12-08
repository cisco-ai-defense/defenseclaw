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

// Package boxsetup publishes a pinned Box installation and its config in one
// recoverable transaction. Its journal is deliberately separate from the
// migration record: the latter describes a successful version migration.
package boxsetup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const (
	journalName     = ".box-setup-recovery.json"
	needsSetupName  = ".box-setup-needs-install"
	journalVersion  = 4
	maxJournalBytes = 32 << 20
)

// Input names an already verified private stage directory and the config to
// update. StageDir must be a direct child of DataDir/sandbox.
type Input struct {
	ConfigPath string
	DataDir    string
	StageDir   string
	BinaryPath string
	// StagePins are the release's expected SHA-256 hashes, supplied by the
	// pinned installer. Apply rechecks every member before publication.
	StagePins map[string]string
	// afterPhase is a test fault hook. A panic models process loss: Apply's
	// normal error rollback is skipped, then Recover runs in the next process.
	afterPhase func(string) error
	// afterRecoveryStep is a test fault hook. A panic models process loss
	// between durable rollback steps so the next Recover must resume.
	afterRecoveryStep func(string)
	// beforeRecoveryDelete is a test fault hook for a process loss inside
	// recursive deletion of a doomed binary set.
	beforeRecoveryDelete func(string)
	// linkJournal is a test seam for a filesystem that cannot hard-link.
	linkJournal func(string, string) error
	// syncDiscardDir is a test fault hook for a failed directory flush after
	// an archive has already been published.
	syncDiscardDir func(string) error
	// beforeArchiveCopy is a test fault hook after a private partial file is
	// opened, before its contents are published under an archive name.
	beforeArchiveCopy func(*os.File) error
}

type fileState struct {
	Exists bool        `json:"exists"`
	Mode   os.FileMode `json:"mode"`
	Bytes  []byte      `json:"bytes"`
}

type fileFingerprint struct {
	Exists bool        `json:"exists"`
	Mode   os.FileMode `json:"mode"`
	SHA256 string      `json:"sha256"`
}

type generationExpectation struct {
	Counter     uint64 `json:"counter"`
	PreviousSHA string `json:"previous_sha256"`
	Reset       bool   `json:"reset"`
}

type journal struct {
	Version           int                   `json:"version"`
	ConfigPath        string                `json:"config_path"`
	ConfigSHA256      string                `json:"config_sha256"`
	Config            fileState             `json:"config"`
	Backup            fileState             `json:"backup"`
	Record            fileState             `json:"record"`
	Generation        fileState             `json:"generation"`
	Candidate         fileFingerprint       `json:"candidate"`
	BackupAfter       fileFingerprint       `json:"backup_after"`
	RecordAfter       fileFingerprint       `json:"record_after"`
	GenerationAfter   generationExpectation `json:"generation_after"`
	StageBinarySHA256 string                `json:"stage_binary_sha256"`
	StageManifest     []binaryManifestEntry `json:"stage_manifest"`
	PriorBinarySHA256 string                `json:"prior_binary_sha256"`
	HadBinary         bool                  `json:"had_binary"`
	StageDir          string                `json:"stage_dir"`
	DiscardDir        string                `json:"discard_dir"`
	Extra             []string              `json:"extra"`
}

func paths(in Input) (configPath, sandboxDir, journalPath, binaryDir string, err error) {
	configPath, err = filepath.Abs(in.ConfigPath)
	if err != nil {
		return
	}
	sandboxDir, err = filepath.Abs(filepath.Join(in.DataDir, "sandbox"))
	if err != nil {
		return
	}
	journalPath = filepath.Join(sandboxDir, journalName)
	binaryDir = filepath.Join(sandboxDir, "box-bin")
	return
}

func regular(path string) (fileState, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fileState{}, nil
	}
	if err != nil {
		return fileState{}, err
	}
	if !info.Mode().IsRegular() {
		return fileState{}, fmt.Errorf("box setup: %s must be a regular file", path)
	}
	raw, err := os.ReadFile(path)
	return fileState{Exists: true, Mode: info.Mode().Perm(), Bytes: raw}, err
}

func restore(path string, prior fileState) error {
	if prior.Exists {
		return cfgtxn.WriteFileDurable(path, prior.Bytes, prior.Mode)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return cfgtxn.SyncDir(filepath.Dir(path))
}

func writeJournal(path string, state journal) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if len(raw)+1 > maxJournalBytes {
		return fmt.Errorf("box setup: recovery journal exceeds %d-byte read limit", maxJournalBytes)
	}
	return cfgtxn.WriteFileDurablePublished(path, append(raw, '\n'), 0o600, safefile.ProtectFile)
}

func exactJSONKeys(fields map[string]json.RawMessage, names ...string) bool {
	if len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return false
		}
	}
	return true
}

func exactJSONObject(raw []byte, names ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	fields := make(map[string]json.RawMessage, len(names))
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errors.New("expected a JSON object key")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, errors.New("duplicate JSON object key")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return nil, errors.New("incomplete JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("JSON object has trailing data")
	}
	if !exactJSONKeys(fields, names...) {
		return nil, errors.New("noncanonical or missing JSON object keys")
	}
	return fields, nil
}

func readJournal(path, configPath, sandboxDir string) (journal, bool, error) {
	if err := safefile.ValidatePrivateFile(path); errors.Is(err, fs.ErrNotExist) {
		return journal{}, false, nil
	} else if err != nil {
		return journal{}, false, fmt.Errorf("box setup: recovery journal is not private: %w", err)
	}
	raw, err := safefile.ReadRegularFileBounded(path, maxJournalBytes)
	if err != nil {
		return journal{}, false, fmt.Errorf("box setup: read recovery journal: %w", err)
	}
	var j journal
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&j); err != nil {
		return journal{}, false, fmt.Errorf("box setup: unreadable recovery journal: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return journal{}, false, errors.New("box setup: recovery journal has trailing data")
	}
	// Unmarshalling into a struct alone turns omitted file and binary fields
	// into zero values. Those zeros authorize deletion during restore, so a
	// journal must contain the complete schema written by Apply.
	journalFields := []string{"version", "config_path", "config_sha256", "config", "backup", "record", "generation",
		"candidate", "backup_after", "record_after", "generation_after", "stage_binary_sha256", "stage_manifest", "prior_binary_sha256",
		"had_binary", "stage_dir", "discard_dir", "extra"}
	fields, err := exactJSONObject(raw, journalFields...)
	if err != nil {
		return journal{}, false, fmt.Errorf("box setup: recovery journal has invalid keys: %w", err)
	}
	for _, name := range journalFields {
		if name != "extra" && bytes.Equal(bytes.TrimSpace(fields[name]), []byte("null")) {
			return journal{}, false, errors.New("box setup: recovery journal is missing required state")
		}
	}
	for _, name := range []string{"config", "backup", "record", "generation"} {
		saved, err := exactJSONObject(fields[name], "exists", "mode", "bytes")
		if err != nil {
			return journal{}, false, fmt.Errorf("box setup: recovery journal has invalid file state: %w", err)
		}
		var exists bool
		if bytes.Equal(bytes.TrimSpace(saved["exists"]), []byte("null")) || json.Unmarshal(saved["exists"], &exists) != nil {
			return journal{}, false, errors.New("box setup: recovery journal has invalid file existence state")
		}
		var mode uint32
		if bytes.Equal(bytes.TrimSpace(saved["mode"]), []byte("null")) ||
			json.Unmarshal(saved["mode"], &mode) != nil || mode&^0o777 != 0 {
			return journal{}, false, errors.New("box setup: recovery journal has invalid file mode")
		}
		if exists {
			var content []byte
			encoded := bytes.TrimSpace(saved["bytes"])
			if len(encoded) == 0 || encoded[0] != '"' || json.Unmarshal(encoded, &content) != nil {
				return journal{}, false, errors.New("box setup: recovery journal has invalid file bytes")
			}
		} else if mode != 0 || !bytes.Equal(bytes.TrimSpace(saved["bytes"]), []byte("null")) {
			return journal{}, false, errors.New("box setup: recovery journal has invalid absent file state")
		}
	}
	for _, item := range []struct {
		name string
		keys []string
	}{
		{"candidate", []string{"exists", "mode", "sha256"}},
		{"backup_after", []string{"exists", "mode", "sha256"}},
		{"record_after", []string{"exists", "mode", "sha256"}},
		{"generation_after", []string{"counter", "previous_sha256", "reset"}},
	} {
		nested, err := exactJSONObject(fields[item.name], item.keys...)
		if err != nil {
			return journal{}, false, fmt.Errorf("box setup: recovery journal has invalid candidate state: %w", err)
		}
		for _, value := range nested {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return journal{}, false, errors.New("box setup: recovery journal has null candidate state")
			}
		}
	}
	var hadBinary bool
	if bytes.Equal(bytes.TrimSpace(fields["had_binary"]), []byte("null")) || json.Unmarshal(fields["had_binary"], &hadBinary) != nil {
		return journal{}, false, errors.New("box setup: recovery journal has invalid prior binary state")
	}
	if j.Version != journalVersion || j.ConfigPath != configPath || !j.Config.Exists ||
		len(j.Config.Bytes) == 0 || j.ConfigSHA256 != cfgtxn.SHA256Hex(j.Config.Bytes) {
		return journal{}, false, errors.New("box setup: recovery journal has incomplete or foreign config state")
	}
	if !validSHA256Hex(j.StageBinarySHA256) ||
		j.HadBinary && !validSHA256Hex(j.PriorBinarySHA256) ||
		!j.HadBinary && j.PriorBinarySHA256 != "" {
		return journal{}, false, errors.New("box setup: recovery journal has invalid binary set identity")
	}
	if !validManifest(j.StageManifest, j.StageBinarySHA256) {
		return journal{}, false, errors.New("box setup: recovery journal has invalid stage manifest")
	}
	var manifestRaw []json.RawMessage
	if err := json.Unmarshal(fields["stage_manifest"], &manifestRaw); err != nil || len(manifestRaw) != len(j.StageManifest) {
		return journal{}, false, errors.New("box setup: recovery journal has invalid stage manifest entries")
	}
	for _, entry := range manifestRaw {
		values, err := exactJSONObject(entry, "name", "mode", "size", "sha256")
		if err != nil {
			return journal{}, false, fmt.Errorf("box setup: recovery journal has invalid stage manifest entry: %w", err)
		}
		for _, value := range values {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return journal{}, false, errors.New("box setup: recovery journal has null stage manifest entry")
			}
		}
	}
	if !validFingerprint(j.Candidate) || !j.Candidate.Exists ||
		j.Candidate.Mode != j.Config.Mode || !validFingerprint(j.BackupAfter) ||
		!validFingerprint(j.RecordAfter) || j.GenerationAfter.Counter == 0 {
		return journal{}, false, errors.New("box setup: recovery journal has invalid candidate state")
	}
	if j.StageDir == "" || filepath.Clean(j.StageDir) != j.StageDir ||
		filepath.Dir(j.StageDir) != sandboxDir || !strings.HasPrefix(filepath.Base(j.StageDir), ".box-stage-") {
		return journal{}, false, errors.New("box setup: recovery journal names an invalid stage directory")
	}
	if filepath.Clean(j.DiscardDir) != j.DiscardDir || filepath.Dir(j.DiscardDir) != sandboxDir ||
		!validDiscardName(filepath.Base(j.DiscardDir)) || j.DiscardDir == j.StageDir {
		return journal{}, false, errors.New("box setup: recovery journal names an invalid discard directory")
	}
	backupPath := configPath + config.ConfigV9BackupSuffix
	recordPath := config.MigrationV10RecordPath(configPath)
	recordStem := strings.TrimSuffix(recordPath, ".json")
	seenExtra := make(map[string]bool, len(j.Extra))
	for _, extra := range j.Extra {
		backupSibling := strings.HasPrefix(extra, backupPath+".")
		recordSibling := strings.HasPrefix(extra, recordStem+".") && strings.HasSuffix(extra, ".json")
		if seenExtra[extra] || extra == backupPath || extra == recordPath ||
			filepath.Clean(extra) != extra || filepath.Dir(extra) != filepath.Dir(configPath) ||
			(!backupSibling && !recordSibling) {
			return journal{}, false, errors.New("box setup: recovery journal names an invalid side record")
		}
		seenExtra[extra] = true
	}
	return j, true, nil
}

func privateSetupRoot(sandboxDir string) error {
	for cur := sandboxDir; ; cur = filepath.Dir(cur) {
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("box setup: path contains a symbolic link: %s", cur)
		}
		if parent := filepath.Dir(cur); parent == cur {
			break
		}
	}
	for _, path := range []string{filepath.Dir(sandboxDir), sandboxDir} {
		if err := safefile.ValidatePrivateDirectory(path); err != nil {
			return fmt.Errorf("box setup: recovery directory is not private: %w", err)
		}
	}
	return nil
}

// Recover restores an interrupted setup before a new setup or launch. A
// missing or damaged journal never authorizes continuing with the new state.
func Recover(ctx context.Context, in Input) (bool, error) {
	configPath, sandboxDir, journalPath, binaryDir, err := paths(in)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(sandboxDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("box setup: sandbox directory is not a private directory")
	}
	if _, err := os.Lstat(journalPath); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := privateSetupRoot(sandboxDir); err != nil {
		return false, err
	}
	if err := safefile.ValidatePrivateFile(journalPath); err != nil {
		return false, fmt.Errorf("box setup: recovery journal is not private: %w", err)
	}
	txn, err := cfgtxn.Begin(ctx, configPath, 0)
	if err != nil {
		return false, err
	}
	defer txn.Close()
	// Another setup may have recovered the journal while we waited for the
	// writer lock. Do not report that this call performed recovery then.
	if _, err := os.Lstat(journalPath); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := recoverLocked(txn, configPath, sandboxDir, journalPath, binaryDir, in.afterRecoveryStep, in.beforeRecoveryDelete); err != nil {
		return false, err
	}
	return true, nil
}

// RetryableRecoveryError identifies a request or writer-lock interruption.
// These errors do not establish a conflict with the journaled state.
func RetryableRecoveryError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, cfgtxn.ErrLockBusy)
}

// DiscardRecovery explicitly abandons an interrupted Box setup after the
// owner has reviewed the current config. It preserves the config, binaries,
// backups, migration record and a private copy of the journal; a fresh setup
// must reconcile them. Unlike Recover it accepts a malformed journal, whose
// contents are never trusted.
func DiscardRecovery(ctx context.Context, in Input) (string, error) {
	configPath, sandboxDir, journalPath, _, err := paths(in)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(sandboxDir); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if err := privateSetupRoot(sandboxDir); err != nil {
		return "", err
	}
	txn, err := cfgtxn.Begin(ctx, configPath, 0)
	if err != nil {
		return "", err
	}
	defer txn.Close()
	if err := safefile.ValidatePrivateFile(journalPath); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	source, _, exists, err := txn.Read()
	if err != nil {
		return "", err
	}
	if !exists {
		return "", errors.New("box setup: current config is missing")
	}
	if _, _, err := candidateForBox(ctx, configPath, "", source); err != nil {
		return "", fmt.Errorf("box setup: current config needs repair before discarding recovery: %w", err)
	}
	markerPath := filepath.Join(sandboxDir, needsSetupName)
	if err := cfgtxn.WriteFileDurablePublished(markerPath,
		[]byte("Box setup must be installed again.\n"), 0o600, safefile.ProtectFile); err != nil {
		return "", err
	}
	// A partially completed recovery may already have restored the old
	// backup while the original v9 source survives only in this journal.
	// Persist a private hard link before removing the active journal name.
	// Link refuses an existing destination, including a concurrent creation.
	archivePath := sibling(strings.TrimSuffix(journalPath, ".json") + ".discarded.json")
	link := os.Link
	if in.linkJournal != nil {
		link = in.linkJournal
	}
	if err := link(journalPath, archivePath); err != nil {
		// Some private homes cannot hard-link. Copy through a no-follow,
		// bounded read and exclusive 0600 creation instead. The journal
		// remains until the archive's file and directory have been synced.
		if copyErr := copyJournalArchive(journalPath, archivePath, in.beforeArchiveCopy); copyErr != nil {
			return "", fmt.Errorf("box setup: no journal archive was kept: hard link failed (%v); private copy failed: %w", err, copyErr)
		}
	}
	syncDir := cfgtxn.SyncDir
	if in.syncDiscardDir != nil {
		syncDir = in.syncDiscardDir
	}
	if err := syncDir(sandboxDir); err != nil {
		return "", fmt.Errorf("box setup: journal archive was created at %s but its directory sync failed: %w", archivePath, err)
	}
	if err := os.Remove(journalPath); err != nil {
		return "", fmt.Errorf("box setup: journal archive is at %s but the active journal could not be removed: %w", archivePath, err)
	}
	if err := syncDir(sandboxDir); err != nil {
		return "", fmt.Errorf("box setup: journal archive is at %s but removal of the active journal could not be synced: %w", archivePath, err)
	}
	return archivePath, nil
}

func copyJournalArchive(journalPath, archivePath string, beforeCopy func(*os.File) error) error {
	raw, err := safefile.ReadRegularFileBounded(journalPath, maxJournalBytes)
	if err != nil {
		return err
	}
	// A crash during copy must never leave a partial file matching the final
	// archive pattern. Only a synced, protected temp file can take that name.
	f, err := os.CreateTemp(filepath.Dir(archivePath), filepath.Base(archivePath)+".*.partial")
	if err != nil {
		return err
	}
	tempPath := f.Name()
	published := false
	defer func() {
		if !published {
			_ = f.Close()
			_ = os.Remove(tempPath)
		}
	}()
	if beforeCopy != nil {
		if err := beforeCopy(f); err != nil {
			return err
		}
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := safefile.ProtectFile(tempPath); err != nil {
		return err
	}
	if err := cfgtxn.SyncFile(tempPath); err != nil {
		return err
	}
	if err := publishArchiveNoReplace(tempPath, archivePath); err != nil {
		return err
	}
	published = true
	return nil
}

// PartialRecoveryArchives reports incomplete private journal copies left by
// process loss during a no-hardlink discard. It never removes them: a partial
// from an earlier attempt may contain a different version of the old config.
// The bounded path list is for the owner's review after a successful retry.
type PartialArchiveReport struct {
	Count int
	Paths []string
}

func PartialRecoveryArchives(dataDir string) (PartialArchiveReport, error) {
	const maxListed = 8
	var report PartialArchiveReport
	dir := filepath.Join(dataDir, "sandbox")
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return report, nil
	} else if err != nil {
		return report, err
	}
	if err := privateSetupRoot(dir); err != nil {
		return report, err
	}
	f, err := safefile.OpenDirectoryNoFollow(dir)
	if err != nil {
		return report, err
	}
	defer f.Close()
	for {
		names, readErr := f.Readdirnames(128)
		for _, name := range names {
			if !strings.HasPrefix(name, ".box-setup-recovery.discarded.") ||
				!strings.Contains(name, ".json.") || !strings.HasSuffix(name, ".partial") {
				continue
			}
			report.Count++
			if len(report.Paths) < maxListed {
				report.Paths = append(report.Paths, filepath.Join(dir, name))
			}
		}
		if errors.Is(readErr, io.EOF) {
			return report, nil
		}
		if readErr != nil {
			return PartialArchiveReport{}, readErr
		}
	}
}

func recoverLocked(txn *cfgtxn.Txn, configPath, sandboxDir, journalPath, binaryDir string, afterStep, beforeDelete func(string)) error {
	if _, err := os.Lstat(journalPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := privateSetupRoot(sandboxDir); err != nil {
		return err
	}
	j, exists, err := readJournal(journalPath, configPath, sandboxDir)
	if err != nil || !exists {
		return err
	}
	disk, err := validateRecoveryDisk(configPath, j)
	if err != nil {
		return err
	}
	previousDir := filepath.Join(sandboxDir, ".box-setup-previous")
	binaryState, err := validateRecoveryBinaryState(j, binaryDir, previousDir)
	if err != nil {
		return err
	}
	if disk.foreignV9 && (!binaryState.stage || binaryState.previous || binaryState.discard || binaryState.binary != j.HadBinary) {
		return errors.New("box setup: config changed after interrupted setup; keep the recovery journal for manual repair")
	}
	if binaryState.previous {
		if binaryState.binary {
			if err := os.Rename(binaryDir, j.DiscardDir); err != nil {
				return err
			}
			if err := cfgtxn.SyncDir(sandboxDir); err != nil {
				return err
			}
		}
		if afterStep != nil {
			afterStep("binary-remove")
		}
		if err := os.Rename(previousDir, binaryDir); err != nil {
			return err
		}
		if err := cfgtxn.SyncDir(sandboxDir); err != nil {
			return err
		}
	} else if !j.HadBinary && binaryState.binary {
		if err := os.Rename(binaryDir, j.DiscardDir); err != nil {
			return err
		}
		if afterStep != nil {
			afterStep("binary-remove")
		}
		if err := cfgtxn.SyncDir(sandboxDir); err != nil {
			return err
		}
	}
	if afterStep != nil {
		afterStep("binary")
	}
	for _, item := range []struct {
		path  string
		state fileState
	}{
		{configPath + config.ConfigV9BackupSuffix, j.Backup},
		{config.MigrationV10RecordPath(configPath), j.Record},
	} {
		if err := restore(item.path, item.state); err != nil {
			return fmt.Errorf("box setup: restore %s: %w", item.path, err)
		}
		if afterStep != nil {
			if item.path == configPath+config.ConfigV9BackupSuffix {
				afterStep("backup")
			} else {
				afterStep("record")
			}
		}
	}
	for _, extra := range j.Extra {
		if err := os.Remove(extra); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if afterStep != nil {
		afterStep("side")
	}
	if disk.foreignV9 {
		// The later v9 edit belongs to its writer; only this setup's backup,
		// record, and staged binary were rolled back above.
	} else if !bytes.Equal(disk.config.Bytes, j.Config.Bytes) {
		if _, err := txn.Commit(disk.config.Bytes, j.Config.Bytes, true, j.Config.Mode,
			cfgtxn.Writer{Actor: "box-recovery", Reason: recoveryGenerationReason}); err != nil {
			return fmt.Errorf("box setup: restore config with a new generation: %w", err)
		}
	} else if disk.generation == "candidate" {
		if _, err := txn.RecordGeneration(j.ConfigSHA256,
			cfgtxn.Writer{Actor: "box-recovery", Reason: recoveryGenerationReason}); err != nil {
			return fmt.Errorf("box setup: advance generation after recovery: %w", err)
		}
	}
	if afterStep != nil {
		afterStep("config")
	}
	if binaryState.stage {
		if err := os.Rename(j.StageDir, j.DiscardDir); err != nil {
			return err
		}
		if err := cfgtxn.SyncDir(sandboxDir); err != nil {
			return err
		}
	}
	if binaryState.discard || binaryState.binary && (!j.HadBinary || binaryState.previous) || binaryState.stage {
		if beforeDelete != nil {
			beforeDelete(j.DiscardDir)
		}
		if err := os.RemoveAll(j.DiscardDir); err != nil {
			return err
		}
		if err := cfgtxn.SyncDir(sandboxDir); err != nil {
			return err
		}
	}
	if afterStep != nil {
		afterStep("stage")
	}
	if err := os.Remove(journalPath); err != nil {
		return err
	}
	return cfgtxn.SyncDir(sandboxDir)
}

func sibling(path string) string {
	suffix := ""
	if strings.HasSuffix(path, ".json") {
		path = strings.TrimSuffix(path, ".json")
		suffix = ".json"
	}
	base := path + "." + time.Now().UTC().Format("20060102T150405.000000000Z")
	for n := 0; ; n++ {
		candidate := base + suffix
		if n != 0 {
			candidate = fmt.Sprintf("%s.%d%s", base, n, suffix)
		}
		if _, err := os.Lstat(candidate); errors.Is(err, fs.ErrNotExist) {
			return candidate
		}
	}
}

// candidateForBox is the single migration and Box-key validation path used
// before downloading and again while holding the writer lock in Apply.
func candidateForBox(ctx context.Context, configPath, binaryPath string, source []byte) (*config.MigrateV10Result, []byte, error) {
	migration, err := config.MigrateV10(ctx, config.MigrateV10Input{ConfigPath: configPath, Source: source, DryRun: true})
	if err != nil {
		return nil, nil, err
	}
	// Box setup installs Box; it never changes the default backend
	// (sandbox.backend stays as configured, OpenShell when unset). Box is
	// selected per command with --backend box.
	changes := []configwrite.Change{
		{Path: "sandbox.enabled", Value: true},
	}
	if binaryPath != "" {
		changes = append(changes, configwrite.Change{Path: "sandbox.box.binary", Value: binaryPath})
	}
	candidate, _, err := configwrite.PatchDocument(migration.Migrated, changes)
	if err != nil {
		return nil, nil, err
	}
	if err := config.ValidateCandidate(configPath, candidate); err != nil {
		return nil, nil, err
	}
	return migration, candidate, nil
}

// Preflight checks whether the current config can become a Box config without
// changing it. Apply repeats this under the writer lock after staging.
func Preflight(ctx context.Context, in Input) error {
	configPath, _, _, _, err := paths(in)
	if err != nil {
		return err
	}
	source, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	_, _, err = candidateForBox(ctx, configPath, in.BinaryPath, source)
	return err
}

// Apply publishes config_version 10 with Box keys and swaps the verified
// binary set. The journal is durable before any side record or config changes.
func Apply(ctx context.Context, in Input) (err error) {
	configPath, sandboxDir, journalPath, binaryDir, err := paths(in)
	if err != nil {
		return err
	}
	stageDir, err := filepath.Abs(in.StageDir)
	if err != nil {
		return err
	}
	if filepath.Dir(stageDir) != sandboxDir || !strings.HasPrefix(filepath.Base(stageDir), ".box-stage-") {
		return errors.New("box setup: verified stage must be a direct sandbox child")
	}
	parentInfo, err := os.Lstat(sandboxDir)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("box setup: sandbox directory is not private")
	}
	info, err := os.Lstat(stageDir)
	if err != nil {
		return fmt.Errorf("box setup: verified stage is unavailable: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("box setup: verified stage is unavailable")
	}
	if err := privateSetupRoot(sandboxDir); err != nil {
		return err
	}
	txn, err := cfgtxn.Begin(ctx, configPath, 0)
	if err != nil {
		return err
	}
	defer txn.Close()
	if err := recoverLocked(txn, configPath, sandboxDir, journalPath, binaryDir, nil, nil); err != nil {
		return err
	}
	previousDir := filepath.Join(sandboxDir, ".box-setup-previous")
	if err := os.RemoveAll(previousDir); err != nil {
		return err
	}
	source, mode, exists, err := txn.Read()
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("box setup: config.yaml is missing")
	}
	migration, candidate, err := candidateForBox(ctx, configPath, in.BinaryPath, source)
	if err != nil {
		return err
	}
	record := migration.Record
	record.ResultSHA256 = cfgtxn.SHA256Hex(candidate)
	backupPath := configPath + config.ConfigV9BackupSuffix
	recordPath := config.MigrationV10RecordPath(configPath)
	states := make([]fileState, 0, 4)
	for _, path := range []string{configPath, backupPath, recordPath, cfgtxn.GenerationPath(configPath)} {
		state, readErr := regular(path)
		if readErr != nil {
			return readErr
		}
		states = append(states, state)
	}
	if !bytes.Equal(states[0].Bytes, source) {
		return cfgtxn.ErrConflict
	}
	backupAfter, recordAfter := states[1], states[2]
	var keptBackup, keptRecord string
	if !migration.Already {
		if states[1].Exists && !bytes.Equal(states[1].Bytes, source) {
			keptBackup = sibling(backupPath)
			record.Notes = append(record.Notes,
				fmt.Sprintf("previous backup %s saved as %s", backupPath, keptBackup))
		}
		if !states[1].Exists || !bytes.Equal(states[1].Bytes, source) {
			backupAfter = fileState{Exists: true, Mode: mode.Perm(), Bytes: source}
		}
		if states[2].Exists {
			keptRecord = sibling(recordPath)
		}
		encoded, marshalErr := json.MarshalIndent(record, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		recordAfter = fileState{Exists: true, Mode: 0o600, Bytes: append(encoded, '\n')}
	}
	genAfter, err := nextGenerationExpectation(configPath)
	if err != nil {
		return err
	}
	binInfo, binErr := os.Lstat(binaryDir)
	if binErr != nil && !errors.Is(binErr, fs.ErrNotExist) {
		return binErr
	}
	if binErr == nil && (!binInfo.IsDir() || binInfo.Mode()&os.ModeSymlink != 0) {
		return errors.New("box setup: existing Box binary set is not a directory")
	}
	stageEntries, err := binarySetEntries(stageDir)
	if err != nil {
		return err
	}
	if len(in.StagePins) == 0 || len(stageEntries) != len(in.StagePins) {
		return errors.New("box setup: verified Box stage has an incomplete pinned binary set")
	}
	for _, entry := range stageEntries {
		want, pinned := in.StagePins[entry.Name]
		// Windows os.FileMode has no executable-bit meaning. The file still
		// has to be regular, bounded and byte-for-byte pinned on every OS.
		if !pinned || !validSHA256Hex(want) || entry.SHA256 != want ||
			(runtime.GOOS != "windows" && entry.Mode&0o111 == 0) || entry.Mode&0o6000 != 0 {
			return errors.New("box setup: staged Box binary no longer matches its release pin")
		}
	}
	stageDigest, err := manifestDigest(stageEntries)
	if err != nil {
		return err
	}
	var discardToken [16]byte
	if _, err := rand.Read(discardToken[:]); err != nil {
		return err
	}
	discardDir := filepath.Join(sandboxDir, ".box-setup-discard-"+hex.EncodeToString(discardToken[:]))
	if _, err := os.Lstat(discardDir); err == nil {
		return errors.New("box setup: recovery discard path already exists")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	priorDigest := ""
	if binErr == nil {
		priorDigest, _, err = binarySetDigest(binaryDir)
		if err != nil {
			return err
		}
	}
	j := journal{Version: journalVersion, ConfigPath: configPath,
		ConfigSHA256: cfgtxn.SHA256Hex(states[0].Bytes),
		Config:       states[0], Backup: states[1], Record: states[2], Generation: states[3],
		Candidate:         fingerprint(fileState{Exists: true, Mode: mode.Perm(), Bytes: candidate}),
		BackupAfter:       fingerprint(backupAfter),
		RecordAfter:       fingerprint(recordAfter),
		GenerationAfter:   genAfter,
		StageBinarySHA256: stageDigest,
		StageManifest:     stageEntries,
		PriorBinarySHA256: priorDigest,
		HadBinary:         binErr == nil, StageDir: stageDir, DiscardDir: discardDir}
	for _, kept := range []string{keptBackup, keptRecord} {
		if kept != "" {
			j.Extra = append(j.Extra, kept)
		}
	}
	if err := writeJournal(journalPath, j); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if recoveryErr := recoverLocked(txn, configPath, sandboxDir, journalPath, binaryDir, nil, nil); recoveryErr != nil {
				err = fmt.Errorf("%w; Box setup recovery failed: %v", err, recoveryErr)
			}
		}
	}()
	if in.afterPhase != nil {
		if err = in.afterPhase("journal"); err != nil {
			return err
		}
	}
	if !migration.Already {
		if keptBackup != "" {
			if err = cfgtxn.WriteFileDurable(keptBackup, states[1].Bytes, 0o600); err != nil {
				return err
			}
		}
		if !states[1].Exists || !bytes.Equal(states[1].Bytes, source) {
			if err = cfgtxn.WriteFileDurable(backupPath, source, mode); err != nil {
				return err
			}
		}
		if in.afterPhase != nil {
			if err = in.afterPhase("backup"); err != nil {
				return err
			}
		}
		if keptRecord != "" {
			if err = cfgtxn.WriteFileDurable(keptRecord, states[2].Bytes, 0o600); err != nil {
				return err
			}
		}
		if err = cfgtxn.WriteFileDurable(recordPath, recordAfter.Bytes, recordAfter.Mode); err != nil {
			return err
		}
		if in.afterPhase != nil {
			if err = in.afterPhase("record"); err != nil {
				return err
			}
		}
	}
	if _, err = txn.Commit(source, candidate, true, mode, cfgtxn.Writer{Actor: "migration", Reason: setupGenerationReason}); err != nil {
		return err
	}
	if in.afterPhase != nil {
		if err = in.afterPhase("config"); err != nil {
			return err
		}
	}
	if j.HadBinary {
		if err = os.Rename(binaryDir, previousDir); err != nil {
			return err
		}
		if err = cfgtxn.SyncDir(sandboxDir); err != nil {
			return err
		}
	}
	if err = os.Rename(stageDir, binaryDir); err != nil {
		return err
	}
	if err = cfgtxn.SyncDir(sandboxDir); err != nil {
		return err
	}
	if in.afterPhase != nil {
		if err = in.afterPhase("binary"); err != nil {
			return err
		}
	}
	if err = os.Remove(journalPath); err != nil {
		return err
	}
	if err = cfgtxn.SyncDir(sandboxDir); err != nil {
		// Put the journal back before returning an error: the caller's
		// deferred recovery still has the prior binary set to restore.
		if journalErr := writeJournal(journalPath, j); journalErr != nil {
			return fmt.Errorf("%w; recovery journal could not be restored: %v", err, journalErr)
		}
		return err
	}
	if err = os.Remove(filepath.Join(sandboxDir, needsSetupName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err = cfgtxn.SyncDir(sandboxDir); err != nil {
		return err
	}
	if j.HadBinary {
		_ = os.RemoveAll(previousDir) // an old set left here is cleaned on the next setup
	}
	return nil
}
