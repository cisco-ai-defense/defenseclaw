//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// discardUnstarted removes a held creation that never entered a scope. The
// record remains held until the layout is gone and the index deletion is
// durable. It is the retry path after a scan or compiler refusal.
func (r *Runtime) discardUnstarted(name string) error {
	return r.removeBoxRecord(name, false)
}

func removableBoxPhase(phase string, allowProvenStopped bool) bool {
	return phase == "creating" || allowProvenStopped && (phase == "stopped" || phase == "error")
}

// removeBoxRecord is the durable deletion boundary for an abandoned creation
// or a record whose scope was proven stopped. The caller decides which phases
// are eligible; the scope identity must be absent in every case.
func (r *Runtime) removeBoxRecord(name string, allowProvenStopped bool) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.closing || r.unavailable || r.uncertainLaunch || r.failed[name] {
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	if r.activeCreates[name] != "" {
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeConflict, "Box creation is still in progress")
	}
	rec := r.records[name]
	if rec == nil {
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox was not found")
	}
	if !removableBoxPhase(rec.Phase, allowProvenStopped) ||
		rec.Restarting && !allowProvenStopped ||
		rec.ScopeNonce != "" || rec.ScopeInvocation != "" {
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeConflict, "Box sandbox scope must be verified stopped before deletion")
	}
	id := rec.ID
	bindingID := rec.BindingID
	r.mu.Unlock()
	if err := r.revokeSecretSession(id); err != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box helper credential could not be revoked")
	}
	if err := r.revokeBoxBindings(id, name, bindingID); err != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box ingress credential could not be revoked: %v", err)
	}
	layout := filepath.Join(r.boxRoot, id)
	if !noLinkedComponents(layout) {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout cannot be removed safely")
	}
	if info, err := os.Lstat(r.boxRoot); err == nil {
		if !info.IsDir() || safefile.ValidatePrivateDirectory(r.boxRoot) != nil {
			return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout root is not private")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout root cannot be read")
	}
	if err := os.RemoveAll(layout); err != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout could not be removed")
	}
	path, err := r.store.path(name)
	if err != nil || r.store.privateDirectoryChain() != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box record cannot be removed safely")
	}
	if _, err := os.Lstat(path); err == nil {
		if safefile.ValidatePrivateFile(path) != nil {
			return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box record cannot be removed safely")
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box record could not be removed")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box record cannot be removed safely")
	}
	dir, err := os.Open(r.store.dir)
	if err == nil {
		err = dir.Sync()
		_ = dir.Close()
	}
	if err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box record deletion could not be verified durable")
	}
	r.mu.Lock()
	if current := r.records[name]; current == nil || current.ID != id ||
		!removableBoxPhase(current.Phase, allowProvenStopped) ||
		current.Restarting && !allowProvenStopped ||
		current.ScopeNonce != "" || current.ScopeInvocation != "" {
		r.unavailable = true
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box record changed during deletion")
	}
	delete(r.records, name)
	delete(r.renderedHashes, id)
	delete(r.bindingIndexes, id)
	r.mu.Unlock()
	return nil
}
