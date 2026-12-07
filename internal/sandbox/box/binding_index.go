// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// bindingIndex is published before minting a Box credential. It carries no
// credential or binding ID because the store generates that ID during Mint.
// The sandbox ID remains unique across the shared binding table.
type bindingIndex struct {
	Version   int    `json:"version"`
	SandboxID string `json:"sandbox_id"`
	Name      string `json:"name"`
}

// indexHoldsNameLocked is read under runtimeCore.mu alongside records and
// active creates so a later create cannot bypass an unrecorded mint.
func (r *Runtime) indexHoldsNameLocked(name string) bool {
	for _, indexed := range r.bindingIndexes {
		if indexed.Name == name {
			return true
		}
	}
	return false
}

func (r *Runtime) loadBindingIndexes() (map[string]bindingIndex, error) {
	indexes := map[string]bindingIndex{}
	if _, err := os.Lstat(r.boxRoot); errors.Is(err, fs.ErrNotExist) {
		return indexes, nil
	} else if err != nil {
		return nil, fmt.Errorf("box binding index root: %w", err)
	}
	if !noLinkedComponents(r.boxRoot) || safefile.ValidatePrivateDirectory(r.boxRoot) != nil {
		return nil, errors.New("box binding index root is not private")
	}
	entries, err := os.ReadDir(r.boxRoot)
	if err != nil {
		return nil, fmt.Errorf("box binding index inventory: %w", err)
	}
	names := map[string]string{}
	for _, entry := range entries {
		id := entry.Name()
		if !validBoxID(id) {
			continue
		}
		base := filepath.Join(r.boxRoot, id)
		if !entry.IsDir() || safefile.ValidatePrivateDirectory(base) != nil {
			return nil, fmt.Errorf("box binding index %s: sandbox directory is not private", id)
		}
		private := filepath.Join(base, "private")
		if _, err := os.Lstat(private); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil || safefile.ValidatePrivateDirectory(private) != nil {
			return nil, fmt.Errorf("box binding index %s: private directory is unavailable", id)
		}
		path := filepath.Join(private, "binding")
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil || safefile.ValidatePrivateFile(path) != nil {
			return nil, fmt.Errorf("box binding index %s: marker is not private", id)
		}
		data, err := safefile.ReadRegularFileBounded(path, 1024)
		if err != nil || !canonicalObject(data,
			map[string]bool{"version": true, "sandbox_id": true, "name": true},
			map[string]bool{"version": true, "sandbox_id": true, "name": true}, nil) {
			return nil, fmt.Errorf("box binding index %s: marker is malformed", id)
		}
		var indexed bindingIndex
		if json.Unmarshal(data, &indexed) != nil || indexed.Version != 1 ||
			indexed.SandboxID != "box:"+id || !openshell.ValidSandboxName(indexed.Name) {
			return nil, fmt.Errorf("box binding index %s: marker identity is invalid", id)
		}
		if other := names[indexed.Name]; other != "" {
			return nil, fmt.Errorf("box binding indexes %s and %s claim one name", other, id)
		}
		names[indexed.Name] = id
		indexes[id] = indexed
	}
	return indexes, nil
}

// publishBindingIndex is the last durable step before FileStore.Mint. A
// partially published marker leaves the creating record held for recovery.
func (r *Runtime) publishBindingIndex(name, id string) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	if !validBoxID(id) || !openshell.ValidSandboxName(name) || !r.hasCreatingID(id) {
		return errors.New("box binding index: creating record is unavailable")
	}
	r.mu.Lock()
	rec := r.records[name]
	owned := rec != nil && rec.ID == id
	restarting := owned && rec.Restarting
	r.mu.Unlock()
	if !owned {
		return errors.New("box binding index: record identity does not match")
	}
	base := filepath.Join(r.boxRoot, id)
	private := filepath.Join(base, "private")
	for _, dir := range []string{r.boxRoot, base, private} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil {
			return errors.New("box binding index: private directory is unavailable")
		}
	}
	path := filepath.Join(private, "binding")
	indexed := bindingIndex{Version: 1, SandboxID: "box:" + id, Name: name}
	if _, err := os.Lstat(path); err == nil {
		if restarting {
			disk, loadErr := r.loadBindingIndexes()
			if loadErr == nil && disk[id] == indexed {
				return nil
			}
		}
		return errors.New("box binding index: marker already exists")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return errors.New("box binding index: marker cannot be inspected")
	}
	data, err := json.Marshal(indexed)
	if err != nil {
		return err
	}
	if err := safefile.WritePrivate(path, append(data, '\n')); err != nil {
		r.markBindingIndexUnavailable()
		return errors.New("box binding index: marker could not be published")
	}
	dir, err := os.Open(private)
	if err == nil {
		err = dir.Sync()
		_ = dir.Close()
	}
	if err != nil {
		r.markBindingIndexUnavailable()
		return errors.New("box binding index: marker durability could not be proven")
	}
	r.mu.Lock()
	if r.bindingIndexes == nil {
		r.bindingIndexes = map[string]bindingIndex{}
	}
	r.bindingIndexes[id] = indexed
	r.mu.Unlock()
	return nil
}

func (r *Runtime) markBindingIndexUnavailable() {
	r.mu.Lock()
	r.unavailable = true
	r.mu.Unlock()
}
