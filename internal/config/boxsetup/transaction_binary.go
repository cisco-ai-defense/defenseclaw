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
	stage, binary, previous bool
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

func binarySetDigest(path string) (string, int, error) {
	exists, err := recoveryDirectoryExists(path)
	if err != nil {
		return "", 0, err
	}
	if !exists {
		return "", 0, errors.New("box setup: binary set disappeared while being checked")
	}
	dir, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(maxBinarySetFiles + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, err
	}
	if len(names) > maxBinarySetFiles {
		return "", 0, errors.New("box setup: binary set has too many entries")
	}
	sort.Strings(names)
	setHash := sha256.New()
	for _, name := range names {
		filePath := filepath.Join(path, name)
		info, err := os.Lstat(filePath)
		if err != nil {
			return "", 0, err
		}
		if !info.Mode().IsRegular() || info.Size() > maxBinarySetFileBytes {
			return "", 0, fmt.Errorf("box setup: binary set entry is not a bounded regular file: %s", name)
		}
		raw, err := safefile.ReadRegularFileBounded(filePath, maxBinarySetFileBytes)
		if err != nil {
			return "", 0, err
		}
		fileHash := sha256.Sum256(raw)
		entry := binaryManifestEntry{Name: name, Mode: uint32(info.Mode().Perm()),
			Size: int64(len(raw)), SHA256: hex.EncodeToString(fileHash[:])}
		encoded, err := json.Marshal(entry)
		if err != nil {
			return "", 0, err
		}
		_, _ = setHash.Write(encoded)
		_, _ = setHash.Write([]byte{'\n'})
	}
	return hex.EncodeToString(setHash.Sum(nil)), len(names), nil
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
	} {
		exists, err := recoveryDirectoryExists(item.path)
		if err != nil {
			return state, err
		}
		*item.set = exists
	}
	valid := false
	if j.HadBinary {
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
