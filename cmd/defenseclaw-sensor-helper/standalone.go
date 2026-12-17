// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	enterprisehooks "github.com/defenseclaw/defenseclaw/internal/enterprisehooks/ehmanifest"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

var errSensorConfigParse = errors.New("parse managed sensor configuration")

// Standalone managed deployments start the helper without an environment
// file: the service account is resolved by name and the watched homes come
// from the protected guardian manifest and the eligible-accounts record the
// enumerator publishes next to it.

const manifestLimit = 4 << 20

// validateManifestTrust is replaced by tests, which cannot create
// root-owned fixtures.
var validateManifestTrust = func(path string) error {
	return managed.ValidateTrustedFilePath(path, "guardian manifest")
}

// resolveServiceAccount returns the uid and primary gid of a local account.
func resolveServiceAccount(name string) (int, int, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("--service-account %s: %w", name, err)
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 {
		return 0, 0, fmt.Errorf("--service-account %s: unusable uid/gid %q:%q", name, account.Uid, account.Gid)
	}
	return uid, gid, nil
}

// manifestHomes returns the homes Plane C watches and a digest of the
// inputs they come from: the enabled rows of the guardian manifest plus the
// accounts the enumerator found eligible (eligibleFileScope). A deployment whose
// agents are all on machine policy has no manifest rows, and its users'
// homes went unwatched (GAP-1470). A missing manifest means "no homes yet";
// an untrusted manifest or eligible-accounts record is an error.
func manifestHomes(path string) ([]string, string, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		roots, _, enabled, err := managedFileDropRoots(path)
		if errors.Is(err, errSensorConfigParse) {
			// With no manifest there are no homes to widen. A malformed optional
			// config must not prevent the helper's baseline services from starting.
			return nil, "", nil
		}
		if err != nil || !enabled {
			return nil, "", err
		}
		return nil, manifestScopeDigest(nil, nil, roots, enabled), nil
	}
	if err := validateManifestTrust(path); err != nil {
		return nil, "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, manifestLimit+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > manifestLimit {
		return nil, "", fmt.Errorf("guardian manifest exceeds %d bytes", manifestLimit)
	}
	var manifest enterprisehooks.Manifest
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &manifest); err != nil {
			return nil, "", fmt.Errorf("parse guardian manifest: %w", err)
		}
	}
	set := map[string]bool{}
	add := func(home string) {
		home = strings.TrimSpace(home)
		if home == "" || !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
			return
		}
		set[filepath.Clean(home)] = true
	}
	for _, target := range manifest.Targets {
		if target.Enabled != nil && !*target.Enabled {
			continue
		}
		home := strings.TrimSpace(target.UserHome)
		if home == "" && target.User != "" {
			if account, err := user.Lookup(target.User); err == nil {
				home = account.HomeDir
			}
		}
		add(home)
	}
	eligible, roots, fileDropEnabled, err := eligibleFileScope(path, manifest)
	if err != nil {
		return nil, "", err
	}
	for _, home := range eligible {
		add(home)
	}
	homes := make([]string, 0, len(set))
	for home := range set {
		homes = append(homes, home)
	}
	sort.Strings(homes)
	return homes, manifestScopeDigest(data, homes, roots, fileDropEnabled), nil
}

// The digest represents enrollment and the protected file-drop scope.
func manifestScopeDigest(data []byte, homes, roots []string, fileDropEnabled bool) string {
	sum := sha256.New()
	sum.Write(data)
	if fileDropEnabled {
		sum.Write([]byte{2})
	}
	for _, home := range homes {
		sum.Write([]byte{0})
		sum.Write([]byte(home))
	}
	for _, root := range roots {
		sum.Write([]byte{1})
		sum.Write([]byte(root))
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// watchManifest cancels when the manifest or watched scope changes so the
// service manager restarts the helper with the current scope.
func watchManifest(parent context.Context, path, digest string, interval time.Duration, logger *slog.Logger) context.Context {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		defer cancel()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, current, err := manifestHomes(path)
				if err != nil {
					logger.Warn("guardian manifest unreadable; keeping the current home set", "error", err)
					continue
				}
				if current != digest {
					logger.Info("guardian manifest changed; restarting to watch the new home set")
					return
				}
			}
		}
	}()
	return ctx
}
