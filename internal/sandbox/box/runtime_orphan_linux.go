//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// deleteIndexedOrphan is the explicit recovery path after a record was lost
// between marker publication and binding ID save. The binding is revoked
// before any private state is removed, and the name is released only after
// the deterministic scope and cgroup are both proven absent.
func (r *Runtime) deleteIndexedOrphan(ctx context.Context, name, id string) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	indexed, indexedOK := r.bindingIndexes[id]
	blocked := r.closing || r.unavailable || r.uncertainLaunch || r.failed[name] ||
		r.activeCreates[name] != "" || r.records[name] != nil || !indexedOK || indexed.Name != name
	r.mu.Unlock()
	if blocked {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan ownership cannot be read safely")
	}
	disk, err := r.loadBindingIndexes()
	if err != nil || disk[id] != indexed {
		r.markBindingIndexUnavailable()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan binding marker cannot be verified")
	}
	if err := r.revokeBoxBindings(id, name, ""); err != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan ingress credential could not be revoked: %v", err)
	}
	prove := r.scopeAbsence
	if prove == nil {
		prove = proveBoxScopeAbsent
	}
	if err := prove(ctx, id); err != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable,
			"Box orphan scope cannot be proven absent; stop the Box workload and retry deletion: %v", err)
	}
	layout := filepath.Join(r.boxRoot, id)
	if !noLinkedComponents(layout) || safefile.ValidatePrivateDirectory(r.boxRoot) != nil ||
		safefile.ValidatePrivateDirectory(layout) != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan layout is not private")
	}
	if err := os.RemoveAll(layout); err != nil {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan layout could not be removed")
	}
	root, err := os.Open(r.boxRoot)
	if err == nil {
		err = root.Sync()
		_ = root.Close()
	}
	if err != nil {
		r.markBindingIndexUnavailable()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan deletion could not be verified durable")
	}
	r.mu.Lock()
	if r.records[name] != nil || r.bindingIndexes[id] != indexed {
		r.unavailable = true
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box orphan ownership changed during deletion")
	}
	delete(r.bindingIndexes, id)
	r.mu.Unlock()
	return nil
}
