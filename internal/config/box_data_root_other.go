// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func boxDataDirNoLinks(dir string) error {
	resolved, err := winpath.EvalLinks(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if resolved != dir {
		return fmt.Errorf("resolved path differs from configured path")
	}
	return nil
}

func boxLocalVolumeSpelling(string) bool { return true }
