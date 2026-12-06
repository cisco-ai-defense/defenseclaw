// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package config

import (
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func boxDataDirNoLinks(dir string) error {
	return winpath.RejectNameSurrogateChain(dir)
}

// An SMB loopback spelling of a local folder does not compare equal to its
// drive-letter spelling. Refuse that spelling before a deny-sense comparison.
func boxLocalVolumeSpelling(path string) bool {
	volume := filepath.VolumeName(path)
	return len(volume) == 2 && volume[1] == ':' &&
		(volume[0] >= 'A' && volume[0] <= 'Z' || volume[0] >= 'a' && volume[0] <= 'z')
}
