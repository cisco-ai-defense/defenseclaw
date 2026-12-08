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
	"time"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// MCPSpoolGenerationSuffix names the sidecar, <SID>.generation, that holds
// the generation of an account's record. The enumerator writes a greater
// generation before it renames each new record into place, so a gateway that
// reads the same generation before and after the record saw no publication
// in between, even when a later record repeats an earlier one byte for byte
// in a file the system gave the same ID. It is a separate file for the
// reason the incomplete note is.
const MCPSpoolGenerationSuffix = ".generation"

// MCPSpoolGenerationVersion is the sidecar format version.
const MCPSpoolGenerationVersion = 1

const maxMCPSpoolGenerationBytes = 4 << 10

// openMCPSpoolFile opens a spool record or sidecar for reading. On Windows
// it shares delete access, so a gateway holding one open does not make the
// enumerator's rename over it fail and withdraw the record. Tests replace it.
var openMCPSpoolFile = winpath.OpenReadShared

// MCPSpoolGeneration is the generation of the record of Key.
type MCPSpoolGeneration struct {
	Version    int    `json:"version"`
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`
}

// MarshalMCPSpoolGeneration serializes the sidecar of sid for generation.
func MarshalMCPSpoolGeneration(sid string, generation uint64) ([]byte, error) {
	return json.Marshal(MCPSpoolGeneration{
		Version: MCPSpoolGenerationVersion, Key: strings.ToUpper(strings.TrimSpace(sid)), Generation: generation,
	})
}

// ReadMCPSpoolGeneration returns the generation of sid's record in dir after
// trust validates its sidecar. ok is false when there is no sidecar (an
// older enumerator wrote the record). A sidecar that exists but cannot be
// read or trusted returns an error.
func ReadMCPSpoolGeneration(dir, sid string, trust func(path, label string) error) (generation uint64, ok bool, err error) {
	key := strings.ToUpper(strings.TrimSpace(sid))
	if dir == "" || !strings.HasPrefix(key, "S-1-") || !validIdentitySpoolKey(key) {
		return 0, false, nil
	}
	path := filepath.Join(dir, key+MCPSpoolGenerationSuffix)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxMCPSpoolGenerationBytes {
		return 0, false, errors.New("mcp spool generation is not a regular file within the size limit")
	}
	if trust != nil {
		if err := trust(path, "mcp spool generation"); err != nil {
			return 0, false, err
		}
	}
	file, err := openMCPSpoolFile(path)
	if err != nil {
		return 0, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxMCPSpoolGenerationBytes+1))
	if err != nil {
		return 0, false, err
	}
	if len(data) > maxMCPSpoolGenerationBytes {
		return 0, false, errors.New("mcp spool generation exceeds the size limit")
	}
	var sidecar MCPSpoolGeneration
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&sidecar); err != nil {
		return 0, false, fmt.Errorf("parse mcp spool generation: %w", err)
	}
	if sidecar.Version != MCPSpoolGenerationVersion {
		return 0, false, fmt.Errorf("unsupported mcp spool generation version %d", sidecar.Version)
	}
	if !strings.EqualFold(sidecar.Key, key) {
		return 0, false, errors.New("mcp spool generation names another account")
	}
	return sidecar.Generation, true, nil
}

// nextMCPSpoolGeneration is the generation after previous: greater than it
// even when the clock went back, and greater than any earlier one when the
// sidecar was lost, as long as the clock did not go back too.
func nextMCPSpoolGeneration(previous uint64, now time.Time) uint64 {
	next := previous + 1
	if ns := now.UnixNano(); ns > 0 && uint64(ns) > next {
		next = uint64(ns)
	}
	return next
}
