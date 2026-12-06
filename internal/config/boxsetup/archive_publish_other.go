// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package boxsetup

import (
	"fmt"
	"io/fs"
	"os"
)

// Box remains unavailable on these hosts. Keep the recovery copy usable for
// local diagnostics while refusing a destination that already exists.
func publishArchiveNoReplace(partial, archive string) error {
	if _, err := os.Lstat(archive); err == nil {
		return fmt.Errorf("publish partial journal %s as archive %s: %w", partial, archive, fs.ErrExist)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("check archive %s before publishing %s: %w", archive, partial, err)
	}
	if err := os.Rename(partial, archive); err != nil {
		return fmt.Errorf("publish partial journal %s as archive %s: %w", partial, archive, err)
	}
	return nil
}
