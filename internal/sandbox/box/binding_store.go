// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"fmt"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

// BindingStore is the shared daemon-owned ingress table. Box never creates a
// second table or revokes a binding whose Box identity it cannot prove.
type BindingStore interface {
	Mint(sandboxauth.Spec) (sandboxauth.Binding, string, error)
	Rotate(string) (sandboxauth.Binding, string, error)
	Revoke(string) error
	RevokeMatching(string, string, string) (bool, error)
	Lookup(string) (sandboxauth.Binding, error)
	List() []sandboxauth.Binding
}

// mintBoxBinding writes the private owner index before the shared store can
// mint its generated binding ID. A failed record publication leaves the index
// and name held, so restart recovery can distinguish this binding from a
// foreign same-name credential.
func (r *Runtime) mintBoxBinding(rec *record, spec sandboxauth.Spec) (sandboxauth.Binding, string, error) {
	if rec == nil || r.bindings == nil {
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding store is unavailable")
	}
	if err := r.publishBindingIndex(rec.Name, rec.ID); err != nil {
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding index could not be published: %v", err)
	}
	spec.SandboxID = "box:" + rec.ID
	spec.SandboxName = rec.Name
	spec.Connector = rec.Harness
	spec.PolicyProfile = rec.Profile
	binding, token, err := r.bindings.Mint(spec)
	if errors.Is(err, sandboxauth.ErrExists) {
		stale, lookupErr := r.bindings.Lookup(rec.Name)
		if lookupErr != nil || stale.SandboxID != spec.SandboxID {
			return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable,
				"a binding for %s exists that Box did not create; choose another name or remove its owner first", rec.Name)
		}
		if revokeErr := r.bindings.Revoke(stale.ID); revokeErr != nil {
			return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box prior binding could not be revoked")
		}
		binding, token, err = r.bindings.Mint(spec)
	}
	if err != nil {
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding could not be minted: %v", err)
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	current := r.records[rec.Name]
	if r.admissionClosedLocked() || r.unavailable || current == nil || current.ID != rec.ID ||
		current.Phase != "creating" || current.BindingID != "" {
		r.unavailable = true
		r.mu.Unlock()
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding record changed during mint")
	}
	updated := *current
	updated.BindingID = binding.ID
	r.mu.Unlock()
	if err := r.store.save(&updated); err != nil {
		r.markBindingIndexUnavailable()
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding record could not be saved")
	}
	r.mu.Lock()
	if r.records[rec.Name] != current {
		r.unavailable = true
		r.mu.Unlock()
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding record changed after publication")
	}
	*current = updated
	r.mu.Unlock()
	return binding, token, nil
}

func (r *Runtime) revokeBoxBindings(id, name, bindingID string) error {
	r.mu.Lock()
	indexed, hasIndex := r.bindingIndexes[id]
	r.mu.Unlock()
	if hasIndex && indexed.Name != name {
		return errors.New("box binding index differs from its record")
	}
	if r.bindings == nil {
		if bindingID == "" && !hasIndex {
			return nil
		}
		return errors.New("box binding store is unavailable")
	}
	if bindingID == "" && !hasIndex {
		return nil
	}
	if _, err := r.bindings.RevokeMatching("box:"+id, name, bindingID); err != nil {
		return fmt.Errorf("box binding revoke: %w", err)
	}
	return nil
}

// SweepOrphanBindings runs only after both backends have loaded their durable
// inventories. It never treats an arbitrary unclaimed binding as Box-owned:
// the private index must name the same Box ID and sandbox name. A live create
// or uncertain scope defers the entire sweep.
func (r *Runtime) SweepOrphanBindings() error {
	r.sweepMu.Lock()
	defer r.sweepMu.Unlock()
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.closing || r.unavailable || r.uncertainLaunch || len(r.activeCreates) != 0 || len(r.failed) != 0 {
		r.mu.Unlock()
		return errors.New("box binding inventory is unavailable")
	}
	indexes := make(map[string]bindingIndex, len(r.bindingIndexes))
	for id, indexed := range r.bindingIndexes {
		indexes[id] = indexed
	}
	records := make(map[string]record, len(r.records))
	for name, rec := range r.records {
		if rec != nil {
			records[name] = *rec
		}
	}
	r.mu.Unlock()
	if r.bindings == nil {
		if len(indexes) == 0 {
			return nil
		}
		return errors.New("box binding store is unavailable")
	}
	for _, binding := range r.bindings.List() {
		id, ok := strings.CutPrefix(binding.SandboxID, "box:")
		if !ok || !validBoxID(id) {
			continue
		}
		indexed, owned := indexes[id]
		if !owned || indexed.Name != binding.SandboxName {
			continue
		}
		if rec, exists := records[binding.SandboxName]; exists && rec.ID == id && rec.BindingID == binding.ID {
			continue
		}
		if _, err := r.bindings.RevokeMatching(binding.SandboxID, binding.SandboxName, binding.ID); err != nil {
			r.markBindingIndexUnavailable()
			return fmt.Errorf("box orphan binding could not be revoked: %w", err)
		}
	}
	return nil
}
