// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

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
			!state.stage && state.binary && state.previous
	} else {
		valid = !state.previous && (state.stage && !state.binary || !state.stage && state.binary)
	}
	if !valid {
		return state, errors.New("box setup: binary state changed after interrupted setup; keep the recovery journal and resolve the later edit before retrying")
	}
	return state, nil
}
