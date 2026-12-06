// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// publishArchiveNoReplace gives a complete private copy its final name only
// if that name is still free. It works on homes that forbid hard links.
func publishArchiveNoReplace(partial, archive string) error {
	return publishArchiveNoReplaceWith(partial, archive, func(from, to string) error {
		return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	})
}

func publishArchiveNoReplaceWith(partial, archive string, exclusive func(string, string) error) error {
	err := exclusive(partial, archive)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("publish partial journal %s as archive %s: %w", partial, archive, err)
	}
	// Some homes allow neither hard links nor RENAME_NOREPLACE. Discard holds
	// the config writer lock inside a checked private directory; check the
	// destination before the ordinary rename so these homes can still recover.
	if _, statErr := os.Lstat(archive); statErr == nil {
		return fmt.Errorf("publish partial journal %s as archive %s: %w", partial, archive, fs.ErrExist)
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return fmt.Errorf("check archive %s before publishing %s: %w", archive, partial, statErr)
	}
	if err := os.Rename(partial, archive); err != nil {
		return fmt.Errorf("publish partial journal %s as archive %s: %w", partial, archive, err)
	}
	return nil
}
