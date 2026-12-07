//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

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
