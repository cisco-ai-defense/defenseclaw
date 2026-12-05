// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// Pending checks whether an interrupted setup still needs recovery. It is a
// read-only status probe; Recover and explicit DiscardRecovery change a
// journaled transaction.
func Pending(in Input) (bool, error) {
	_, sandboxDir, journalPath, _, err := paths(in)
	if err != nil {
		return true, err
	}
	info, err := os.Lstat(sandboxDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return true, errors.New("box setup directory is unavailable")
	}
	for _, path := range []string{journalPath, filepath.Join(sandboxDir, needsSetupName)} {
		info, err = os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return true, err
		}
		if err := privateSetupRoot(sandboxDir); err != nil {
			return true, err
		}
		if !info.Mode().IsRegular() || safefile.ValidatePrivateFile(path) != nil {
			return true, errors.New("box setup recovery record is unavailable")
		}
		return true, nil
	}
	return false, nil
}
