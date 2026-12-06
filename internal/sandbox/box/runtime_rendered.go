// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"crypto/sha256"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// RenderedPolicy reads the two bounded inputs this runtime published for a
// Box sandbox. Missing, changed or nonprivate inputs are unknown, never
// represented as a complete live policy.
func (r *Runtime) RenderedPolicy(ctx context.Context, name string) (*sandboxapi.RenderedPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	sandbox, err := r.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	if !validBoxID(sandbox.ID) || sandbox.Phase != "ready" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box policy is not available for this phase")
	}
	private := filepath.Join(r.boxRoot, sandbox.ID, "private")
	for _, dir := range []string{r.store.dataDir, filepath.Join(r.store.dataDir, "sandbox"),
		filepath.Dir(r.boxRoot), r.boxRoot, filepath.Join(r.boxRoot, sandbox.ID), private} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil || boxRenderedOwner(dir, true) != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box policy directory cannot be read safely")
		}
	}
	files := []sandboxapi.RenderedFile{}
	for _, file := range []struct{ name, format string }{
		{"box.toml", "box-toml"}, {"policy.dw", "dogwood-policy"},
	} {
		path := filepath.Join(private, file.name)
		if safefile.ValidatePrivateFile(path) != nil || boxRenderedOwner(path, false) != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box policy file cannot be read safely")
		}
		contents, err := safefile.ReadRegularFileBounded(path, 16<<20)
		if err != nil || len(contents) == 0 || safefile.ValidatePrivateFile(path) != nil ||
			boxRenderedOwner(path, false) != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box policy file cannot be read safely")
		}
		files = append(files, sandboxapi.RenderedFile{Name: file.name, Format: file.format, Content: string(contents)})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	written, ok := r.renderedHashes[sandbox.ID]
	r.mu.Unlock()
	if !ok || written.TOML != sha256.Sum256([]byte(files[0].Content)) ||
		written.Policy != sha256.Sum256([]byte(files[1].Content)) {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box policy changed after launch preparation")
	}
	return &sandboxapi.RenderedPolicy{Backend: sandboxbackend.Box, Sandbox: name,
		Source: sandboxapi.RenderedSourceLive, Files: files}, nil
}
