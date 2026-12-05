// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type accountPlacement uint8

const (
	accountUnknown accountPlacement = iota
	accountFound
	accountLocalMiss
)

type accountLookupResult struct {
	home      string
	placement accountPlacement
}

// accountLookupMemo makes every reading of one request use the same NSS answer.
// In particular, a slow first getent cannot disagree with the wrapper child.
type accountLookupMemo struct {
	mu     sync.Mutex
	values map[string]accountLookupResult
}

func sameHostAccountLookup(name string, memo *accountLookupMemo) accountLookupResult {
	if runtime.GOOS != "linux" || !accountTildeName(name) {
		return accountLookupResult{}
	}
	if memo == nil {
		return lookupHostAccount(name)
	}
	memo.mu.Lock()
	defer memo.mu.Unlock()
	if result, ok := memo.values[name]; ok {
		return result
	}
	result := lookupHostAccount(name)
	if memo.values == nil {
		memo.values = make(map[string]accountLookupResult)
	}
	memo.values[name] = result
	return result
}

// sameHostAccountHome reports a positive resolver result. It is also used by
// the fixture controls, where a random name must not unexpectedly exist.
func sameHostAccountHome(name string) (string, bool) {
	result := sameHostAccountLookup(name, nil)
	return result.home, result.placement == accountFound
}

func lookupHostAccount(name string) accountLookupResult {
	nss, err := os.ReadFile("/etc/nsswitch.conf")
	if err != nil {
		return accountLookupResult{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/getent", "passwd", name)
	out, err := cmd.Output()
	if ctx.Err() != nil || len(out) > 4096 {
		return accountLookupResult{}
	}
	status := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return accountLookupResult{}
		}
		status = exit.ExitCode()
	}
	return classifyAccountLookup(name, nss, out, status)
}

func classifyAccountLookup(name string, nss, out []byte, status int) accountLookupResult {
	if !accountTildeName(name) {
		return accountLookupResult{}
	}
	if status == 0 {
		if home, ok := parsePositivePasswdHome(name, out); ok {
			return accountLookupResult{home: home, placement: accountFound}
		}
		return accountLookupResult{}
	}
	// A completed local-source miss keeps the release reading; it is not a
	// claim that an account can never appear. Directory-backed sources and
	// all unavailable/error paths are unknown and keep the protected reading.
	if status == 2 && localPasswdSourcesOnly(nss) {
		return accountLookupResult{placement: accountLocalMiss}
	}
	return accountLookupResult{}
}

func localPasswdSourcesOnly(nss []byte) bool {
	seen, files := false, false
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
			files = files || field == "files"
		}
	}
	return seen && files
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
