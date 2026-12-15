//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package ehmanifest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// UnixEligibleAccountsFileName is the root-only record the enumerator writes
// next to the manifest.
const UnixEligibleAccountsFileName = "eligible-accounts.json"

const (
	unixEligibleAccountsMaxBytes = 4 << 20
	unixCreatedDirsLimit         = 64
)

type UnixEligibleAccount struct {
	User        string   `json:"user"`
	UID         int      `json:"uid"`
	GID         int      `json:"gid"`
	Home        string   `json:"home"`
	HomeInode   uint64   `json:"home_inode,omitempty"`
	CreatedDirs []string `json:"created_dirs,omitempty"`
}

type UnixEligibleAccountsFile struct {
	Version      int                   `json:"version"`
	Accounts     []UnixEligibleAccount `json:"accounts"`
	IdentityOnly []UnixEligibleAccount `json:"identity_only,omitempty"`
}

var testOwnerAllowed atomic.Pointer[func(uint32) bool]

// RegisterTestOwnerAllowed wires enterprisehooks's test-only owner override.
func RegisterTestOwnerAllowed(fn func(uint32) bool) {
	testOwnerAllowed.Store(&fn)
}

func isAllowedOwner(uid uint32) bool {
	if uid == 0 {
		return true
	}
	if fn := testOwnerAllowed.Load(); fn != nil && *fn != nil {
		return (*fn)(uid)
	}
	return false
}

// UnixEligibleAccountsPath is the eligible-accounts record for manifestPath.
func UnixEligibleAccountsPath(manifestPath string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(manifestPath)), UnixEligibleAccountsFileName)
}

// ValidateRootOwnedDirChain verifies that dir and all its ancestors are real,
// root-owned, non-group/other-writable directories (relaxing platform
// installer ancestors per AIFW-34262).
func ValidateRootOwnedDirChain(dir string) error {
	leaf := filepath.Clean(dir)
	for current := leaf; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("enterprise hooks: inspect manifest directory %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("enterprise hooks: manifest directory element %s is not a real directory", current)
		}
		if info.Mode().Perm()&0o022 != 0 {
			advisory := current != leaf && managed.PlatformInstallerOwnedPath(current)
			if err := managed.RelaxAncestorTrustVerdict(advisory, current, "hook guardian manifest",
				fmt.Errorf("enterprise hooks: manifest directory element %s is group/other writable", current)); err != nil {
				return err
			}
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !isAllowedOwner(st.Uid) {
			return fmt.Errorf("enterprise hooks: manifest directory element %s is not root-owned", current)
		}
		if current == filepath.Dir(current) {
			return nil
		}
	}
}

func ReadBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// LoadUnixEligibleAccountsFile reads the root-only eligible-accounts record.
func LoadUnixEligibleAccountsFile(path string) (UnixEligibleAccountsFile, error) {
	var none UnixEligibleAccountsFile
	path = filepath.Clean(strings.TrimSpace(path))
	if err := ValidateRootOwnedDirChain(filepath.Dir(path)); err != nil {
		return none, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return none, fmt.Errorf("enterprise hooks: eligible accounts record %s must be a 0600 regular file", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || !isAllowedOwner(st.Uid) || st.Nlink != 1 {
		return none, fmt.Errorf("enterprise hooks: eligible accounts record %s is not a root-owned single-link file", path)
	}
	data, err := ReadBoundedFile(path, unixEligibleAccountsMaxBytes)
	if err != nil {
		return none, err
	}
	var record UnixEligibleAccountsFile
	if err := json.Unmarshal(data, &record); err != nil {
		return none, fmt.Errorf("enterprise hooks: parse eligible accounts record: %w", err)
	}
	if record.Version != 1 {
		return none, fmt.Errorf("enterprise hooks: eligible accounts record version %d is not supported", record.Version)
	}
	valid := func(accounts []UnixEligibleAccount) []UnixEligibleAccount {
		out := make([]UnixEligibleAccount, 0, len(accounts))
		for _, account := range accounts {
			home := filepath.Clean(strings.TrimSpace(account.Home))
			if account.UID <= 0 || account.GID < 0 || !filepath.IsAbs(home) || home == "/" || strings.TrimSpace(account.User) == "" {
				continue
			}
			account.Home = home
			account.CreatedDirs = UnixCreatedDirsBelow(home, account.CreatedDirs)
			out = append(out, account)
		}
		return out
	}
	return UnixEligibleAccountsFile{Version: 1, Accounts: valid(record.Accounts), IdentityOnly: valid(record.IdentityOnly)}, nil
}

// LoadUnixEligibleAccounts reads the record the enumerator published.
func LoadUnixEligibleAccounts(path string) ([]UnixEligibleAccount, error) {
	record, err := LoadUnixEligibleAccountsFile(path)
	return record.Accounts, err
}

// ManifestEnrolledAccounts keeps the accounts a target of manifest enrolls.
func ManifestEnrolledAccounts(accounts []UnixEligibleAccount, manifest Manifest) []UnixEligibleAccount {
	uids, users, homes := map[int]bool{}, map[string]bool{}, map[string]bool{}
	for _, target := range manifest.Targets {
		if target.UID != nil {
			uids[*target.UID] = true
		} else if user := strings.TrimSpace(target.User); user != "" {
			users[user] = true
		} else if home := strings.TrimSpace(target.UserHome); filepath.IsAbs(home) {
			homes[filepath.Clean(home)] = true
		}
	}
	out := make([]UnixEligibleAccount, 0, len(accounts))
	for _, account := range accounts {
		if uids[account.UID] || users[strings.TrimSpace(account.User)] || homes[filepath.Clean(account.Home)] {
			out = append(out, account)
		}
	}
	return out
}

// UnixCreatedDirsBelow keeps the absolute folders strictly below home, cleaned,
// without duplicates.
func UnixCreatedDirsBelow(home string, dirs []string) []string {
	var out []string
	for _, dir := range dirs {
		dir = filepath.Clean(strings.TrimSpace(dir))
		relative, err := filepath.Rel(home, dir)
		if !filepath.IsAbs(dir) || err != nil || relative == "." || relative == ".." ||
			strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			continue
		}
		if !slices.Contains(out, dir) {
			out = append(out, dir)
		}
		if len(out) >= unixCreatedDirsLimit {
			break
		}
	}
	return out
}
