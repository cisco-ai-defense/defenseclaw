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

package contain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// ContainedSchema is the contained.json schema id.
const ContainedSchema = "emergency-stop-contained-v1"

// maxContainedBytes bounds contained.json (4096 entries of ~300 bytes).
const maxContainedBytes = 4 << 20

// ContainedEntry is one frozen process the containment layer must resume.
type ContainedEntry struct {
	PID           int     `json:"pid"`
	PPID          int     `json:"ppid,omitempty"`
	StartIdentity string  `json:"start_identity"`
	UID           *uint32 `json:"uid,omitempty"`
	SID           string  `json:"sid,omitempty"`
	Connector     string  `json:"connector"`
	DirectiveID   string  `json:"directive_id,omitempty"`
	Epoch         uint64  `json:"epoch"`
	Depth         int     `json:"depth"`
	FrozenAt      string  `json:"frozen_at"`
	// ResumeFailures counts failed resume attempts (dropped at MaxResumeFailures).
	ResumeFailures int `json:"resume_failures,omitempty"`
}

func (e ContainedEntry) identity() Identity {
	return Identity{PID: e.PID, StartIdentity: e.StartIdentity, UID: e.UID, SID: e.SID}
}

type containedFile struct {
	Schema  string           `json:"schema"`
	Entries []ContainedEntry `json:"entries"`
}

// Ledger is contained.json: the durable record of every frozen identity.
// Callers hold the containment lock (Engine does) for read-modify-write.
type Ledger struct {
	Path string
	// Publish optionally adjusts ownership or ACLs on the staged temp file
	// before it is atomically renamed over Path (for example, granting both
	// SYSTEM and BUILTIN\Administrators access on managed Windows).
	Publish func(tmpPath string) error
}

// Load reads the ledger. A missing file is an empty ledger. A corrupt file is
// moved aside (contained.json.corrupt-<unix>) so the next write cannot lose
// the evidence, and reported as an error together with an empty ledger.
func (l Ledger) Load() ([]ContainedEntry, error) {
	if l.Path == "" {
		return nil, nil
	}
	info, err := os.Lstat(l.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("contain: stat %s: %w", l.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > maxContainedBytes {
		return nil, l.quarantine("not a bounded regular file")
	}
	f, err := os.Open(l.Path)
	if err != nil {
		return nil, fmt.Errorf("contain: open %s: %w", l.Path, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxContainedBytes+1))
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("contain: read %s: %w", l.Path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc containedFile
	if err := dec.Decode(&doc); err != nil || doc.Schema != ContainedSchema || len(doc.Entries) > MaxContainedEntries {
		// Best-effort lenient recovery before moving the corrupt file aside:
		// resume is strictly identity-verified (PID + StartIdentity + owner),
		// so recovering valid entries prevents stranding frozen processes.
		var partial containedFile
		var recovered []ContainedEntry
		if json.Unmarshal(raw, &partial) == nil && len(partial.Entries) <= MaxContainedEntries {
			for _, e := range partial.Entries {
				if e.PID > 1 && e.StartIdentity != "" && (e.UID != nil || e.SID != "") {
					recovered = append(recovered, e)
				}
			}
		}
		return recovered, l.quarantine("does not decode")
	}
	valid := doc.Entries[:0]
	for _, e := range doc.Entries {
		if e.PID > 1 && e.StartIdentity != "" && (e.UID != nil || e.SID != "") {
			valid = append(valid, e)
		}
	}
	return valid, nil
}

func (l Ledger) quarantine(why string) error {
	aside := fmt.Sprintf("%s.corrupt-%d", l.Path, time.Now().Unix())
	if err := os.Rename(l.Path, aside); err != nil {
		return fmt.Errorf("contain: %s %s and could not be moved aside: %w", l.Path, why, err)
	}
	return fmt.Errorf("contain: %s %s; moved to %s", l.Path, why, filepath.Base(aside))
}

// Save atomically replaces the ledger (0600, no symlink follow). An empty
// ledger removes the file so a disengaged host keeps no containment state.
func (l Ledger) Save(entries []ContainedEntry) error {
	if l.Path == "" {
		return nil
	}
	if len(entries) == 0 {
		if err := os.Remove(l.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("contain: remove %s: %w", l.Path, err)
		}
		return nil
	}
	if len(entries) > MaxContainedEntries {
		return fmt.Errorf("contain: %d contained entries exceed %d", len(entries), MaxContainedEntries)
	}
	sorted := append([]ContainedEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Depth != sorted[j].Depth {
			return sorted[i].Depth < sorted[j].Depth
		}
		return sorted[i].PID < sorted[j].PID
	})
	raw, err := json.MarshalIndent(containedFile{Schema: ContainedSchema, Entries: sorted}, "", "  ")
	if err != nil {
		return fmt.Errorf("contain: marshal ledger: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return fmt.Errorf("contain: create ledger dir: %w", err)
	}
	data := append(raw, '\n')
	if l.Publish != nil {
		if err := l.saveWithPublish(data); err != nil {
			return fmt.Errorf("contain: write %s: %w", l.Path, err)
		}
		return nil
	}
	if err := safefile.Write(l.Path, data); err != nil {
		return fmt.Errorf("contain: write %s: %w", l.Path, err)
	}
	return nil
}

func (l Ledger) saveWithPublish(data []byte) error {
	if info, err := os.Lstat(l.Path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", safefile.ErrSymlinkRefused, l.Path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(l.Path)
	tmp, err := os.CreateTemp(dir, ".emergency-contained-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	if err := l.Publish(tmpPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, l.Path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// sortBottomUp orders children before parents for resume.
func sortBottomUp(entries []ContainedEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Depth != entries[j].Depth {
			return entries[i].Depth > entries[j].Depth
		}
		if c, ok := compareStart(entries[i].StartIdentity, entries[j].StartIdentity); ok && c != 0 {
			return c > 0
		}
		return entries[i].PID > entries[j].PID
	})
}
