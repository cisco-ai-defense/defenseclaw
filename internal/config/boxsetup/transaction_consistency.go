// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

const (
	setupGenerationReason    = "Strands Box setup and config_version 10 migration"
	recoveryGenerationReason = "Recover interrupted Strands Box setup"
)

func fingerprint(state fileState) fileFingerprint {
	if !state.Exists {
		return fileFingerprint{}
	}
	return fileFingerprint{Exists: true, Mode: state.Mode.Perm(), SHA256: cfgtxn.SHA256Hex(state.Bytes)}
}

func validFingerprint(fp fileFingerprint) bool {
	if !fp.Exists {
		return fp.Mode == 0 && fp.SHA256 == ""
	}
	return fp.Mode&^0o777 == 0 && validSHA256Hex(fp.SHA256)
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func matchesFingerprint(state fileState, expected fileFingerprint) bool {
	if state.Exists != expected.Exists {
		return false
	}
	if !state.Exists {
		return true
	}
	if cfgtxn.SHA256Hex(state.Bytes) != expected.SHA256 {
		return false
	}
	return runtime.GOOS == "windows" || state.Mode.Perm() == expected.Mode.Perm()
}

func nextGenerationExpectation(configPath string) (generationExpectation, error) {
	prior, err := cfgtxn.ReadGenerationState(configPath)
	if prior.Generation == math.MaxUint64 {
		return generationExpectation{}, errors.New("box setup: generation counter is exhausted")
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// ReadGenerationState returns a salvageable counter with a malformed
		// record. Commit uses the same counter and marks the next as a reset.
		if _, readErr := os.ReadFile(cfgtxn.GenerationPath(configPath)); readErr != nil {
			return generationExpectation{}, readErr
		}
	}
	next := generationExpectation{Counter: prior.Generation + 1, Reset: err != nil}
	if err == nil {
		next.PreviousSHA = prior.ConfigSHA256
	}
	return next, nil
}

func generationStateMatches(state fileState, j journal) string {
	if matchesFingerprint(state, fingerprint(j.Generation)) {
		return "prior"
	}
	if !state.Exists {
		return ""
	}
	var actual cfgtxn.GenerationState
	if err := json.Unmarshal(state.Bytes, &actual); err != nil {
		return ""
	}
	if _, err := time.Parse(time.RFC3339, actual.WrittenAt); err != nil {
		return ""
	}
	actual.WrittenAt = ""
	want := cfgtxn.GenerationState{
		Generation: actual.Generation, ConfigSHA256: j.Candidate.SHA256,
		Actor: "migration", Reason: setupGenerationReason,
		PreviousConfigSHA256: j.GenerationAfter.PreviousSHA,
		GenerationReset:      j.GenerationAfter.Reset,
	}
	if actual.Generation == j.GenerationAfter.Counter && actual == want {
		mode := os.FileMode(0o600)
		if j.Generation.Exists {
			mode = j.Generation.Mode.Perm() & 0o644
		}
		if runtime.GOOS == "windows" || state.Mode.Perm() == mode {
			return "candidate"
		}
	}
	if actual.Actor == "box-recovery" && actual.Reason == recoveryGenerationReason &&
		actual.ConfigSHA256 == j.ConfigSHA256 && actual.Generation >= j.GenerationAfter.Counter {
		return "recovery"
	}
	return ""
}

type recoveryDiskState struct {
	config     fileState
	generation string
	// A direct edit before Commit can race this setup despite the writer
	// lock. Its v9 config stays; only this setup's side files roll back.
	foreignV9 bool
}

func validateRecoveryDisk(configPath string, j journal) (recoveryDiskState, error) {
	var current recoveryDiskState
	items := []struct {
		name, path string
		prior      fileState
		after      fileFingerprint
	}{
		{"config", configPath, j.Config, j.Candidate},
		{"backup", configPath + config.ConfigV9BackupSuffix, j.Backup, j.BackupAfter},
		{"record", config.MigrationV10RecordPath(configPath), j.Record, j.RecordAfter},
	}
	for _, item := range items {
		state, err := regular(item.path)
		if err != nil {
			return current, err
		}
		if !matchesFingerprint(state, fingerprint(item.prior)) && !matchesFingerprint(state, item.after) {
			if item.name != "config" {
				return current, fmt.Errorf("box setup: %s changed after interrupted setup; leave the recovery journal in place and resolve the later edit before retrying", item.name)
			}
			current.foreignV9 = true
		}
		if item.name == "config" {
			current.config = state
		}
	}
	generation, err := regular(cfgtxn.GenerationPath(configPath))
	if err != nil {
		return current, err
	}
	current.generation = generationStateMatches(generation, j)
	if current.generation == "" {
		return current, errors.New("box setup: generation changed after interrupted setup; leave the recovery journal in place and resolve the later edit before retrying")
	}
	if current.foreignV9 {
		// A candidate generation means Box was published before the later
		// writer. That case needs explicit remediation, not an automatic
		// rollback which might destroy the writer's work.
		if current.generation != "prior" || !current.config.Exists {
			return current, errors.New("box setup: config changed after Box was published; keep the recovery journal for manual repair")
		}
		doc, err := config.ParseV8YAML(configPath, current.config.Bytes)
		if err != nil || config.DocumentConfigVersion(doc.Document.Content[0]) != config.ConfigVersionV9 {
			return current, errors.New("box setup: later config is not a safe config_version 9 source; keep the recovery journal")
		}
		if _, hasBoxSection := doc.Plain["sandbox"]; hasBoxSection {
			return current, errors.New("box setup: later config includes Box keys; keep the recovery journal")
		}
	}
	if current.generation == "recovery" && !matchesFingerprint(current.config, fingerprint(j.Config)) {
		return current, errors.New("box setup: recovered generation conflicts with current config; leave the recovery journal in place")
	}
	backupPath := configPath + config.ConfigV9BackupSuffix
	recordStem := strings.TrimSuffix(config.MigrationV10RecordPath(configPath), ".json")
	for _, path := range j.Extra {
		state, err := regular(path)
		if err != nil {
			return current, err
		}
		if !state.Exists {
			continue
		}
		prior := j.Record
		if strings.HasPrefix(path, backupPath+".") {
			prior = j.Backup
		} else if !strings.HasPrefix(path, recordStem+".") {
			return current, errors.New("box setup: recovery side record is outside the transaction")
		}
		// The migration writer keeps an older backup or record as an
		// owner-only copy even when the original had a wider mode.
		prior.Mode = 0o600
		if !matchesFingerprint(state, fingerprint(prior)) {
			return current, fmt.Errorf("box setup: side record %s changed after interrupted setup; leave it and the recovery journal in place", filepath.Base(path))
		}
	}
	return current, nil
}
