//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// Start rechecks policy and credentials before reusing a stopped Box identity.
// A fresh creating intent is durable before any rendered input or scope is
// prepared; a failed start retains the name for explicit recovery.
func (r *Runtime) Start(ctx context.Context, name string, req sandboxapi.StartRequest) (view *sandboxapi.Sandbox, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.AcceptPolicyDigest != "" && !sandboxapi.ValidRepoPolicyDigest(req.AcceptPolicyDigest) {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "Box policy acknowledgement needs the digest shown by the changed-policy refusal")
	}
	if r.config == nil || r.renderLaunch == nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box launch is not configured")
	}
	if !r.ingressLive() {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "shared sandbox ingress is unavailable")
	}
	if req.NoSnapshot || req.NewSnapshot || req.EndVM {
		return nil, sandboxapi.Errorf(sandboxapi.CodeRuleUnenforceable, "Box Preview cannot apply this start override")
	}
	r.mu.Lock()
	if r.admissionClosedLocked() || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 || r.activeCreates[name] != "" {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	current := r.records[name]
	if current == nil {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "Box sandbox was not found")
	}
	prior := *current
	r.mu.Unlock()
	if prior.Phase != "stopped" || prior.ScopeNonce != "" || prior.ScopeInvocation != "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box scope must be verified stopped before start")
	}
	if prior.Options == nil || prior.RepoPolicyDigest == "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box creation policy provenance is unavailable")
	}
	cfg := r.config()
	createReq := sandboxapi.CreateRequest{Name: prior.Name, Backend: sandboxbackend.Box,
		Harness: prior.Harness, Project: prior.Project, Pack: prior.Pack, Profile: prior.Profile,
		RepoPolicyDigest: prior.RepoPolicyDigest, LLM: req.LLM}
	if req.AcceptPolicyDigest != "" {
		// Admission resolves the policy again and requires the exact digest
		// the caller reviewed before the restart intent can be saved.
		createReq.RepoPolicyDigest = req.AcceptPolicyDigest
	}
	prior.Options.applyTo(&createReq)
	admitted, err := r.admitCreate(ctx, cfg, createReq)
	if err != nil {
		return nil, r.restartPolicyRefusal(&prior, req.AcceptPolicyDigest, err)
	}
	createReq.RepoPolicyDigest = admitted.repoDigest
	if admitted.name != prior.Name || admitted.project != prior.Project ||
		admitted.eff.Pack.Name != prior.Pack || admitted.eff.Profile != prior.Profile ||
		admitted.eff.Workspace.Mode != prior.Mode {
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box policy or project changed since creation")
	}
	if err := r.boxUserNamespaceReady(); err != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "%v", err)
	}
	reserved, err := r.reserveRestartRecord(&prior, admitted.repoDigest)
	if err != nil {
		return nil, err
	}
	defer r.finishActiveCreate(reserved.Name, reserved.ID)
	defer func() {
		if err != nil {
			err = errors.Join(err, r.restoreFailedRestart(&prior))
		}
	}()
	if err := r.revokeSecretSession(reserved.ID); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box previous helper credential could not be revoked")
	}
	layout, err := r.existingLayout(reserved.ID)
	if err != nil {
		return nil, err
	}
	credentials := admitted.llm.Credentials
	masks, maskErr := r.scanBoxMasks(ctx, reserved, admitted.eff)
	if maskErr != nil {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box workspace masks could not be scanned: %v", maskErr)
	}
	admitted.masked = masks
	if r.bindings != nil {
		spec, specErr := boxIngressSpec(reserved, masks)
		if specErr != nil {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "%v", specErr)
		}
		binding, token, bindErr := r.mintBoxBinding(reserved, spec)
		if bindErr != nil {
			return nil, bindErr
		}
		reserved.BindingID = binding.ID
		withBinding := make(map[string]string, len(credentials)+1)
		for key, value := range credentials {
			withBinding[key] = value
		}
		withBinding["DEFENSECLAW_SANDBOX_TOKEN"] = token
		credentials = withBinding
	}
	rendered, err := r.renderLaunch(ctx, cfg, createReq, admitted, layout)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(rendered.TOML) == 0 || len(rendered.Policy) == 0 {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "Box policy compilation returned incomplete inputs")
	}
	if err := r.writeRendered(reserved.ID, rendered); err != nil {
		return nil, err
	}
	revokeAfterError := func(cause error) error {
		if revokeErr := r.revokeSecretSession(reserved.ID); revokeErr != nil {
			r.mu.Lock()
			r.unavailable = true
			r.mu.Unlock()
			return errors.Join(cause, revokeErr)
		}
		return cause
	}
	if _, err := r.beginSecretSession(reserved.Name, credentials); err != nil {
		return nil, revokeAfterError(err)
	}
	if err := r.startPreparedBox(ctx, reserved); err != nil {
		return nil, revokeAfterError(err)
	}
	return r.Get(ctx, reserved.Name)
}

// restoreFailedRestart returns to the previous stopped state only when no
// scope nonce was ever published. A nonce means the scope may still run and
// must retain its creating or uncertain record for recovery instead.
func (r *Runtime) restoreFailedRestart(prior *record) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.unavailable || r.uncertainLaunch || r.activeCreates[prior.Name] != prior.ID {
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box failed restart cannot be recovered safely")
	}
	current := r.records[prior.Name]
	if current == nil || current.ID != prior.ID {
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box failed restart identity changed")
	}
	if !current.Restarting || current.Phase != "creating" && current.Phase != "error" ||
		current.ScopeNonce != "" || current.ScopeInvocation != "" {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	if err := r.revokeSecretSession(prior.ID); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box failed restart helper could not be revoked")
	}
	if err := r.revokeBoxBindings(current.ID, current.Name, current.BindingID); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box failed restart ingress credential could not be revoked")
	}
	copy := *prior
	copy.BindingID = ""
	if err := r.store.save(&copy); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box stopped state could not be restored")
	}
	r.mu.Lock()
	r.records[prior.Name] = &copy
	delete(r.renderedHashes, prior.ID)
	r.mu.Unlock()
	return nil
}

func (r *Runtime) reserveRestartRecord(prior *record, policyDigest string) (*record, error) {
	if prior == nil || !prior.valid(prior.Name) || prior.Phase != "stopped" ||
		prior.ScopeNonce != "" || prior.ScopeInvocation != "" || !sandboxapi.ValidRepoPolicyDigest(policyDigest) {
		return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid Box restart record")
	}
	if prior.BindingID != "" {
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box stopped ingress binding needs recovery before start")
	}
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.Lock()
	if r.admissionClosedLocked() || r.unavailable || r.uncertainLaunch || len(r.failed) != 0 ||
		r.activeCreates[prior.Name] != "" {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box state cannot be read safely")
	}
	current := r.records[prior.Name]
	if current == nil || *current != *prior {
		r.mu.Unlock()
		return nil, sandboxapi.Errorf(sandboxapi.CodeConflict, "Box state changed before start")
	}
	reserved := *prior
	if policyDigest != prior.RepoPolicyDigest {
		reserved.PendingPolicyDigest = policyDigest
	}
	reserved.Phase = "creating"
	reserved.Restarting = true
	reserved.persisted = false
	r.records[prior.Name] = &reserved
	r.activeCreates[prior.Name] = prior.ID
	r.mu.Unlock()
	if err := r.store.save(&reserved); err != nil {
		r.mu.Lock()
		r.unavailable = true
		r.mu.Unlock()
		r.finishActiveCreate(prior.Name, prior.ID)
		return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box restart intent could not be saved")
	}
	r.mu.Lock()
	reserved.persisted = true
	r.mu.Unlock()
	result := reserved
	return &result, nil
}

// restartPolicyRefusal gives a durable Box restart actionable advice when
// the repository policy no longer matches the digest it was created with.
// The second read is only for advice: admission remains the authority.
func (r *Runtime) restartPolicyRefusal(prior *record, accepted string, cause error) error {
	if !sandboxapi.IsCode(cause, sandboxapi.CodeConflict) {
		return cause
	}
	current, err := packs.LoadRepoPolicy(prior.Project)
	if err != nil {
		return cause
	}
	digest := sandboxapi.NoRepoPolicy
	if current != nil {
		digest = current.Digest
	}
	if accepted == "" && digest != prior.RepoPolicyDigest {
		return sandboxapi.Errorf(sandboxapi.CodeConflict,
			"the repository policy %s changed since this Box was created (saved digest %s, current digest %s); review it, then run defenseclaw sandbox start %s --accept-policy-change %s",
			packs.RepoPolicyPath, prior.RepoPolicyDigest, digest, prior.Name, digest)
	}
	if accepted != "" && digest != accepted {
		return sandboxapi.Errorf(sandboxapi.CodeConflict,
			"the repository policy %s changed after you reviewed digest %s (current digest %s); review it again before restarting this Box",
			packs.RepoPolicyPath, accepted, digest)
	}
	return cause
}

// existingLayout accepts only the original private tree. Start never makes
// a missing tree in place because that would silently lose prior state.
func (r *Runtime) existingLayout(id string) (boxLayout, error) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	if !validBoxID(id) || !r.hasCreatingID(id) || !noLinkedComponents(r.boxRoot) ||
		safefile.ValidatePrivateDirectory(filepath.Dir(r.boxRoot)) != nil {
		return boxLayout{}, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout cannot be read safely")
	}
	base := filepath.Join(r.boxRoot, id)
	layout := boxLayout{Root: base, View: filepath.Join(base, "view"),
		AgentHome: filepath.Join(base, "agent", "home"), AgentBin: filepath.Join(base, "agent", "bin"),
		HookFailures: filepath.Join(base, "agent", "hook-failures"),
		Private:      filepath.Join(base, "private"), Telemetry: filepath.Join(base, "private", "telemetry")}
	for _, dir := range []string{r.boxRoot, base, layout.View, filepath.Join(base, "agent"),
		layout.AgentHome, layout.AgentBin, layout.HookFailures, layout.Private, layout.Telemetry} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil {
			return boxLayout{}, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "Box layout is missing or not private")
		}
	}
	return layout, nil
}
