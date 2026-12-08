// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// MCPSpoolIncompleteSuffix names the status sidecar, <SID>.incomplete,
// beside an account's version 1 record when the enumerator published the
// servers it could read but not all of them (a Codex plugin it could not
// read). It is a separate file so an older gateway, which decodes the record
// strictly and lists only *.json and *.skipped, keeps reading the servers.
const MCPSpoolIncompleteSuffix = ".incomplete"

// MCPSpoolIncompleteVersion is the sidecar format version.
const MCPSpoolIncompleteVersion = 1

const (
	maxMCPSpoolIncompleteBytes  = 64 << 10
	maxMCPSpoolIncompleteReason = 2048
)

// MCPSpoolIncomplete says the record of Key lists only part of the
// account's servers. The servers it lists are current; the gateway keeps the
// inventory rows of the others instead of retiring them.
type MCPSpoolIncomplete struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	User    string `json:"user,omitempty"`
	Home    string `json:"home"`
	Reason  string `json:"reason"`
}

// MarshalMCPSpoolIncomplete serializes the sidecar of sid for cause.
func MarshalMCPSpoolIncomplete(sid, user, home string, cause error) ([]byte, error) {
	reason := "the MCP server inventory is incomplete"
	if cause != nil {
		reason = cause.Error()
	}
	if len(reason) > maxMCPSpoolIncompleteReason {
		reason = reason[:maxMCPSpoolIncompleteReason]
	}
	return json.Marshal(MCPSpoolIncomplete{
		Version: MCPSpoolIncompleteVersion, Key: strings.ToUpper(strings.TrimSpace(sid)),
		User: strings.TrimSpace(user), Home: home, Reason: reason,
	})
}

// ReadMCPSpoolIncomplete returns the incomplete sidecar of sid in dir after
// trust validates it, nil when there is none. A sidecar that exists but
// cannot be read or trusted returns an error; the caller treats the account
// inventory as incomplete, the direction that never retires a row.
func ReadMCPSpoolIncomplete(dir, sid string, trust func(path, label string) error) (*MCPSpoolIncomplete, error) {
	key := strings.ToUpper(strings.TrimSpace(sid))
	if dir == "" || !strings.HasPrefix(key, "S-1-") || !validIdentitySpoolKey(key) {
		return nil, nil
	}
	path := filepath.Join(dir, key+MCPSpoolIncompleteSuffix)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxMCPSpoolIncompleteBytes {
		return nil, errors.New("mcp spool incomplete note is not a regular file within the size limit")
	}
	if trust != nil {
		if err := trust(path, "mcp spool incomplete note"); err != nil {
			return nil, err
		}
	}
	file, err := openMCPSpoolFile(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxMCPSpoolIncompleteBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxMCPSpoolIncompleteBytes {
		return nil, errors.New("mcp spool incomplete note exceeds the size limit")
	}
	var note MCPSpoolIncomplete
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&note); err != nil {
		return nil, fmt.Errorf("parse mcp spool incomplete note: %w", err)
	}
	if note.Version != MCPSpoolIncompleteVersion {
		return nil, fmt.Errorf("unsupported mcp spool incomplete note version %d", note.Version)
	}
	if !strings.EqualFold(note.Key, key) {
		return nil, errors.New("mcp spool incomplete note names another account")
	}
	return &note, nil
}

// appendCodexPluginSpoolServers adds the plugin servers to the account's
// config.toml servers. A config.toml server keeps its name: Codex runs it
// over a same-named plugin server.
func appendCodexPluginSpoolServers(user, plugins []config.MCPServerEntry) []config.MCPServerEntry {
	if len(plugins) == 0 {
		return user
	}
	seen := make(map[string]struct{}, len(user)+len(plugins))
	out := make([]config.MCPServerEntry, 0, len(user)+len(plugins))
	for _, server := range user {
		seen[server.Name] = struct{}{}
		out = append(out, server)
	}
	for _, server := range plugins {
		if _, ok := seen[server.Name]; ok {
			continue
		}
		seen[server.Name] = struct{}{}
		out = append(out, server)
	}
	return out
}
