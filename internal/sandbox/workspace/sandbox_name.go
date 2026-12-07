// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

var sandboxDNSUnsafe = lazyregexp.New(`[^a-z0-9-]+`)

// GenerateSandboxName gives either backend the same short project name.
func GenerateSandboxName(project string) (string, error) {
	var buf [2]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate sandbox name: %w", err)
	}
	return ComposeSandboxName(project, hex.EncodeToString(buf[:])), nil
}

// ComposeSandboxName names a project plus a four-hex-digit suffix. The
// 19-byte limit is the OpenShell creation limit shared by both backends.
func ComposeSandboxName(project, suffix string) string {
	repo := ""
	if project != "" {
		repo = strings.ToLower(RepoName(project))
	}
	repo = strings.Trim(sandboxDNSUnsafe.ReplaceAllString(repo, "-"), "-")
	if room := 19 - 5; len(repo) > room {
		repo = strings.TrimRight(repo[:room], "-")
	}
	if repo == "" {
		repo = "project"
	}
	return repo + "-" + suffix
}
