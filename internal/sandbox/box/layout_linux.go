//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"crypto/sha256"
	"errors"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func boxUserSettingsPath(base, harness string) string {
	switch harness {
	case "claudecode":
		return filepath.Join(base, "agent", "home", ".claude", "settings.json")
	case "codex":
		return filepath.Join(base, "agent", "home", ".codex", "config.toml")
	default:
		return ""
	}
}

func trustedUserSettingsDigest(path string) ([sha256.Size]byte, error) {
	if path == "" || !noLinkedComponents(path) || safefile.ValidatePrivateFile(path) != nil {
		return [sha256.Size]byte{}, errors.New("box user settings: file is not private")
	}
	data, err := safefile.ReadRegularFileBounded(path, 1<<20)
	if err != nil || len(data) == 0 {
		return [sha256.Size]byte{}, errors.New("box user settings: file is unreadable")
	}
	return sha256.Sum256(data), nil
}
