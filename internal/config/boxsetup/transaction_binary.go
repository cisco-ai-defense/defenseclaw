// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const (
	maxBinarySetFiles     = 16
	maxBinarySetFileBytes = 96 << 20
)

type binaryManifestEntry struct {
	Name   string `json:"name"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type recoveryBinaryState struct {
	stage, binary, previous, discard bool
}

func validDiscardName(name string) bool {
	const prefix = ".box-setup-discard-"
	if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+32 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(name, prefix))
	return err == nil
}

func recoveryDirectoryExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("box setup: recovery path is not a private directory: %s", filepath.Base(path))
	}
	if err := safefile.ValidatePrivateDirectory(path); err != nil {
		return false, fmt.Errorf("box setup: recovery directory is not private: %w", err)
	}
	return true, nil
}

func binarySetEntries(path string) ([]binaryManifestEntry, error) {
	exists, err := recoveryDirectoryExists(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("box setup: binary set disappeared while being checked")
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(maxBinarySetFiles + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxBinarySetFiles {
		return nil, errors.New("box setup: binary set has too many entries")
	}
	sort.Strings(names)
	entries := make([]binaryManifestEntry, 0, len(names))
	for _, name := range names {
		if !validBinaryEntryName(name) {
			return nil, errors.New("box setup: binary set has an invalid entry name")
		}
		filePath := filepath.Join(path, name)
		info, err := os.Lstat(filePath)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > maxBinarySetFileBytes {
			return nil, fmt.Errorf("box setup: binary set entry is not a bounded regular file: %s", name)
		}
		raw, err := safefile.ReadRegularFileBounded(filePath, maxBinarySetFileBytes)
		if err != nil {
			return nil, err
		}
		fileHash := sha256.Sum256(raw)
		entries = append(entries, binaryManifestEntry{Name: name, Mode: manifestMode(info.Mode()),
			Size: int64(len(raw)), SHA256: hex.EncodeToString(fileHash[:])})
	}
	return entries, nil
}

// manifestMode is a file mode in Unix octal form: the permission bits plus
// setuid (0o4000), setgid (0o2000) and sticky (0o1000), which Go keeps out
// of Perm(). Apply refuses a staged binary with setuid or setgid set, so the
// manifest must carry those bits.
func manifestMode(mode os.FileMode) uint32 {
	bits := uint32(mode.Perm())
	if mode&os.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if mode&os.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if mode&os.ModeSticky != 0 {
		bits |= 0o1000
	}
	return bits
}

func manifestDigest(entries []binaryManifestEntry) (string, error) {
	setHash := sha256.New()
	for _, entry := range entries {
		encoded, err := json.Marshal(entry)
		if err != nil {
			return "", err
		}
		_, _ = setHash.Write(encoded)
		_, _ = setHash.Write([]byte{'\n'})
	}
	return hex.EncodeToString(setHash.Sum(nil)), nil
}

func validBinaryEntryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`)
}

func validManifest(entries []binaryManifestEntry, digest string) bool {
	if len(entries) == 0 || len(entries) > maxBinarySetFiles {
		return false
	}
	previous := ""
	for _, entry := range entries {
		if !validBinaryEntryName(entry.Name) || entry.Name <= previous ||
			entry.Mode&^0o777 != 0 || entry.Size < 0 || entry.Size > maxBinarySetFileBytes ||
			!validSHA256Hex(entry.SHA256) {
			return false
		}
		previous = entry.Name
	}
	got, err := manifestDigest(entries)
	return err == nil && got == digest
}

func binarySetDigest(path string) (string, int, error) {
	entries, err := binarySetEntries(path)
	if err != nil {
		return "", 0, err
	}
	digest, err := manifestDigest(entries)
	return digest, len(entries), err
}

func validatePartialDiscard(path string, expected []binaryManifestEntry) error {
	actual, err := binarySetEntries(path)
	if err != nil {
		return err
	}
	byName := make(map[string]binaryManifestEntry, len(expected))
	for _, entry := range expected {
		byName[entry.Name] = entry
	}
	for _, entry := range actual {
		if want, ok := byName[entry.Name]; !ok || entry != want {
			return errors.New("box setup: recovery discard changed after interrupted setup; keep the recovery journal and resolve the later edit before retrying")
		}
	}
	return nil
}

func validateRecoveryBinaryState(j journal, binaryDir, previousDir string) (recoveryBinaryState, error) {
	state := recoveryBinaryState{}
	for _, item := range []struct {
		path string
		set  *bool
	}{
		{j.StageDir, &state.stage},
		{binaryDir, &state.binary},
		{previousDir, &state.previous},
		{j.DiscardDir, &state.discard},
	} {
		exists, err := recoveryDirectoryExists(item.path)
		if err != nil {
			return state, err
		}
		*item.set = exists
	}
	valid := false
	if state.discard {
		if j.HadBinary {
			valid = !state.stage && (state.previous && !state.binary || !state.previous && state.binary)
		} else {
			valid = !state.stage && !state.previous && !state.binary
		}
	} else if j.HadBinary {
		valid = state.stage && state.binary && !state.previous ||
			state.stage && !state.binary && state.previous ||
			!state.stage && state.binary && state.previous ||
			!state.stage && !state.binary && state.previous ||
			!state.stage && state.binary && !state.previous
	} else {
		valid = !state.previous && (state.stage && !state.binary || !state.stage && state.binary || !state.stage && !state.binary)
	}
	if !valid {
		return state, errors.New("box setup: binary state changed after interrupted setup; keep the recovery journal and resolve the later edit before retrying")
	}
	if state.discard {
		if err := validatePartialDiscard(j.DiscardDir, j.StageManifest); err != nil {
			return state, err
		}
	}
	currentWant := j.StageBinarySHA256
	if j.HadBinary && !state.previous {
		currentWant = j.PriorBinarySHA256
	}
	for _, item := range []struct {
		path, want string
		exists     bool
	}{
		{j.StageDir, j.StageBinarySHA256, state.stage},
		{previousDir, j.PriorBinarySHA256, state.previous},
		{binaryDir, currentWant, state.binary},
	} {
		if !item.exists {
			continue
		}
		got, _, err := binarySetDigest(item.path)
		if err != nil {
			return state, err
		}
		if got != item.want {
			return state, errors.New("box setup: binary contents changed after interrupted setup; keep the recovery journal and resolve the later edit before retrying")
		}
	}
	return state, nil
}
