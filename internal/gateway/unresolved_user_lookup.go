// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// sameHostAccountDefinitelyAbsent is only used for a local release reading
// after the candidate path has been proved ordinary. A directory-backed or
// unavailable account source cannot establish that Bash will leave ~name
// unresolved, even when Go's own account lookup misses it.
func sameHostAccountDefinitelyAbsent(name string) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	nss, err := os.ReadFile("/etc/nsswitch.conf")
	if err != nil {
		return false
	}
	return localAccountNotFound(name, nss, func(ctx context.Context, account string) (int, error) {
		cmd := exec.CommandContext(ctx, "/usr/bin/getent", "passwd", account)
		err := cmd.Run()
		if err == nil {
			return 0, nil
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), nil
		}
		return -1, err
	})
}

func localAccountNotFound(name string, nss []byte, lookup func(context.Context, string) (int, error)) bool {
	if name == "" || len(name) > 64 || name[0] == '-' || !localPasswdSourcesOnly(nss) {
		return false
	}
	allDigits := true
	for _, c := range name {
		allDigits = allDigits && c >= '0' && c <= '9'
		if c < 'a' || c > 'z' {
			if c < 'A' || c > 'Z' {
				if c < '0' || c > '9' {
					if c != '_' && c != '-' && c != '.' {
						return false
					}
				}
			}
		}
	}
	// Bash treats ~N as a directory-stack reference. A passwd miss cannot
	// prove that it stays a literal path.
	if allDigits {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	status, err := lookup(ctx, name)
	return err == nil && ctx.Err() == nil && status == 2
}

func localPasswdSourcesOnly(nss []byte) bool {
	seen := false
	hasFiles := false
	for _, line := range strings.Split(string(nss), "\n") {
		line, _, _ = strings.Cut(line, "#")
		key, sources, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "passwd" {
			continue
		}
		if seen {
			return false
		}
		seen = true
		fields := strings.Fields(sources)
		if len(fields) == 0 {
			return false
		}
		for _, field := range fields {
			if field != "files" && field != "systemd" {
				return false
			}
			hasFiles = hasFiles || field == "files"
		}
	}
	return seen && hasFiles
}
