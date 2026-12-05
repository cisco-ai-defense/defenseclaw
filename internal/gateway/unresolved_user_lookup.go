// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// sameHostAccountHome uses only positive account evidence. A lookup miss,
// timeout, or unavailable resolver never proves that a shell will leave a
// named-user tilde literal, particularly on a directory-backed host.
func sameHostAccountHome(name string) (string, bool) {
	if runtime.GOOS != "linux" || !accountTildeName(name) {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/getent", "passwd", name)
	out, err := cmd.Output()
	if err != nil || ctx.Err() != nil || len(out) > 4096 {
		return "", false
	}
	return parsePositivePasswdHome(name, out)
}

func parsePositivePasswdHome(name string, out []byte) (string, bool) {
	fields := strings.SplitN(strings.TrimSpace(string(out)), ":", 7)
	if !accountTildeName(name) || len(fields) != 7 || fields[0] == "" ||
		strings.ContainsAny(fields[0], "\r\n") || !filepath.IsAbs(fields[5]) ||
		strings.ContainsAny(fields[5], "\r\n") {
		return "", false
	}
	return filepath.Clean(fields[5]), true
}

func accountTildeName(name string) bool {
	if name == "" || len(name) > 64 || name[0] == '-' {
		return false
	}
	allDigits := true
	for _, c := range name {
		allDigits = allDigits && c >= '0' && c <= '9'
		if c < 'a' || c > 'z' {
			if c < 'A' || c > 'Z' {
				if c < '0' || c > '9' {
					if c != '_' && c != '-' && c != '.' && c != '@' {
						return false
					}
				}
			}
		}
	}
	return !allDigits // ~N can be a Bash directory-stack reference.
}
