//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/workspace"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
)

// mintBoxBinding writes the private owner index before the shared store can
// mint its generated binding ID. A failed record publication leaves the index
// and name held, so restart recovery can distinguish this binding from a
// foreign same-name credential.
func (r *Runtime) mintBoxBinding(rec *record, spec sandboxauth.Spec) (sandboxauth.Binding, string, error) {
	if rec == nil || r.bindings == nil {
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box binding store is unavailable")
	}
	r.mu.Lock()
	active := r.activeCreates[rec.Name] == rec.ID && !r.admissionClosedLocked() && !r.unavailable
	r.mu.Unlock()
	if !active {
		return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box active create reservation is unavailable")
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
		if lookupErr != nil {
			return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable,
				"Box binding owner for %s could not be read", rec.Name)
		}
		if stale.SandboxID != spec.SandboxID {
			// Mint wrote nothing. Release this fresh Box reservation so the
			// foreign owner retains its normal name and adoption path.
			if !rec.Restarting {
				r.finishActiveCreate(rec.Name, rec.ID)
				if cleanupErr := r.discardUnstarted(rec.Name); cleanupErr != nil {
					return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable,
						"Box foreign-binding refusal could not release its reservation")
				}
			}
			return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeConflict,
				"a sandbox binding for %s exists that Strands Box did not create; choose another name, or delete the OpenShell sandbox %s first", rec.Name, rec.Name)
		}
		removed, revokeErr := r.bindings.RevokeMatching(spec.SandboxID, spec.SandboxName, stale.ID)
		if revokeErr != nil || !removed {
			return sandboxauth.Binding{}, "", sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box prior binding could not be revoked safely")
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
	if r.admissionClosedLocked() || r.unavailable || r.activeCreates[rec.Name] != rec.ID ||
		current == nil || current.ID != rec.ID ||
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

func (r *Runtime) scanBoxMasks(ctx context.Context, rec *record, eff *packs.Effective) ([]workspace.MaskedPath, error) {
	if rec == nil || eff == nil {
		return nil, errors.New("box workspace mask policy is unavailable")
	}
	return workspace.ScanSecrets(ctx, workspace.MountOptions{Project: rec.Project, Name: rec.Name,
		DataDir: r.store.dataDir, Masks: eff.Workspace.Masks, Unmask: eff.Workspace.Unmask,
		Protected: eff.PolicySources()})
}

func boxIngressSpec(rec *record, masks []workspace.MaskedPath) (sandboxauth.Spec, error) {
	if rec == nil {
		return sandboxauth.Spec{}, errors.New("box ingress identity is unavailable")
	}
	installed, ok := harness.Get(rec.Harness)
	if !ok || installed.DefaultVersion == "" {
		return sandboxauth.Spec{}, errors.New("box harness pin is unavailable")
	}
	contract := connector.ResolveSandboxHookContract(rec.Harness, installed.DefaultVersion)
	if contract.Status != connector.HookCompatibilityKnown || contract.Contract.ContractID == "" {
		return sandboxauth.Spec{}, errors.New("box hook contract is unavailable")
	}
	host, err := manager.ResolveHostUser(nil)
	if err != nil {
		return sandboxauth.Spec{}, fmt.Errorf("box host user: %w", err)
	}
	paths := make([]string, 0, len(masks))
	for _, mask := range masks {
		if mask.Rel == "." || !filepath.IsLocal(filepath.FromSlash(mask.Rel)) ||
			filepath.Clean(filepath.FromSlash(mask.Rel)) != filepath.FromSlash(mask.Rel) {
			return sandboxauth.Spec{}, errors.New("box workspace mask is not a clean relative path")
		}
		paths = append(paths, filepath.Join(rec.Project, filepath.FromSlash(mask.Rel)))
	}
	return sandboxauth.Spec{AgentVersion: installed.DefaultVersion, HookContractID: contract.Contract.ContractID,
		HostUser: sandboxauth.HostUser{UID: strconv.Itoa(host.UID), Name: host.Name},
		Workdir: sandboxauth.Workdir{Mode: sandboxauth.WorkdirMount,
			Mounts: []sandboxauth.Mount{{SandboxPath: rec.Project, HostPath: rec.Project}}, Masks: paths}}, nil
}

func (r *Runtime) revokeBoxBindings(id, name, bindingID string) error {
	r.mu.Lock()
	indexed, hasIndex := r.bindingIndexes[id]
	r.mu.Unlock()
	return r.revokeBoxBindingsOwned(indexed, hasIndex, id, name, bindingID)
}

func (r *Runtime) revokeBoxBindingsOwned(indexed bindingIndex, hasIndex bool, id, name, bindingID string) error {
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
