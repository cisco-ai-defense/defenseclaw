// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
)

// ErrQuarantineStateRecoveryRequired means an existing hook projection has
// no private revision record. The owning lifecycle must restore or explicitly
// migrate the state before it can enable directive delivery.
var ErrQuarantineStateRecoveryRequired = errors.New("quarantine projection exists without private revision state; explicit recovery required")

// VerifiedDirectiveStore is provisioned by the installed, privileged caller.
// State is private to that caller. LoadState returns os.ErrNotExist on first
// use. Both writes replace their respective records durably, and ReadProjection
// reads back the same protected file that the installed hooks use.
type VerifiedDirectiveStore interface {
	LoadState() ([]byte, error)
	WriteState([]byte) error
	// HasExistingProjection covers current and legacy formats. A false result
	// without an error requires confirming that neither file exists.
	HasExistingProjection() (bool, error)
	PublishProjection(HookProjection) error
	ReadProjection() (HookProjection, error)
}

// DirectiveReceipt confirms that the projection for the accepted revision was
// durably published and read back. It does not report the outcome of a hook.
type DirectiveReceipt struct {
	SurfaceID string
	Revision  uint64
	Engaged   bool
}

// DirectiveApplier is bound to one authenticated enrollment. A single
// privileged lifecycle owns the store and allows exactly one live applier per
// installation. It stops the old caller before binding a new enrollment.
// Transport authentication and signature verification belong to the future caller.
type DirectiveApplier struct {
	mu         sync.Mutex
	store      VerifiedDirectiveStore
	enrollment Enrollment
}

func NewDirectiveApplier(store VerifiedDirectiveStore, enrollment Enrollment) (*DirectiveApplier, error) {
	if store == nil || !validApplyEnrollment(enrollment) {
		return nil, errors.New("quarantine store and authenticated enrollment are required")
	}
	return &DirectiveApplier{store: store, enrollment: enrollment}, nil
}

// ApplyVerified accepts a verified directive for the bound enrollment after
// successful startup reconciliation. Persist the revision before publishing
// its flags. If publication fails, replaying this revision repairs the
// projection. No receipt is produced for a partial apply.
func (a *DirectiveApplier) ApplyVerified(directive Directive) (DirectiveReceipt, error) {
	return a.applyVerified(context.Background(), directive)
}

func (a *DirectiveApplier) applyVerified(ctx context.Context, directive Directive) (DirectiveReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return DirectiveReceipt{}, err
	}
	current, err := a.loadReconciledState()
	if err != nil {
		return DirectiveReceipt{}, err
	}
	next, err := current.Apply(a.enrollment, directive)
	if err != nil {
		return DirectiveReceipt{}, err
	}
	if err := a.persistAndPublish(applyState{state: next, ready: true}); err != nil {
		return DirectiveReceipt{}, err
	}
	return DirectiveReceipt{
		SurfaceID: directive.SurfaceID, Revision: directive.Revision, Engaged: directive.Engaged,
	}, nil
}

// The caller holds a.mu.
func (a *DirectiveApplier) loadReconciledState() (State, error) {
	current, err := a.load()
	if err != nil {
		return State{}, err
	}
	if current.state.enrollment != a.enrollment || !current.ready {
		return State{}, errors.New("quarantine enrollment has not been reconciled")
	}
	return current.state, nil
}

// ReconcileVerified initializes the bound enrollment on first use and repairs
// interrupted publication for that enrollment on restart. First use requires
// both private state and any hook projection to be absent. An existing v1 or
// v2 projection without revision state requires explicit recovery or migration
// by the owning lifecycle. Only that lifecycle may transition an enrollment.
func (a *DirectiveApplier) ReconcileVerified() error {
	return a.reconcile(Enrollment{})
}

// SwitchVerifiedEnrollment is called by the owning lifecycle after it verifies
// the enrollment transition and stops the previous caller. Persist a new,
// pending empty binding before replacing the old projection. Updates to the
// new binding remain blocked until the all-clear projection is verified.
func (a *DirectiveApplier) SwitchVerifiedEnrollment(previous Enrollment) error {
	if !validApplyEnrollment(previous) || previous == a.enrollment {
		return errors.New("a distinct previous quarantine enrollment is required")
	}
	return a.reconcile(previous)
}

func (a *DirectiveApplier) reconcile(previous Enrollment) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	current, err := a.load()
	if err != nil {
		return err
	}
	if current.state.enrollment != a.enrollment {
		if current.state.enrollment != previous {
			return errors.New("stored quarantine state does not match the expected enrollment")
		}
		if previous == (Enrollment{}) {
			exists, err := a.store.HasExistingProjection()
			if err != nil {
				return fmt.Errorf("check hook projection before initializing quarantine state: %w", err)
			}
			if exists {
				return ErrQuarantineStateRecoveryRequired
			}
		}
		current = applyState{state: State{enrollment: a.enrollment}}
	}
	if err := a.persistAndPublish(current); err != nil {
		return err
	}
	if current.ready {
		return nil
	}
	current.ready = true
	return a.persist(current)
}

type applyState struct {
	state State
	ready bool
}

func (a *DirectiveApplier) persist(saved applyState) error {
	data, err := json.Marshal(persistedState{
		Version:    persistedStateVersion,
		Enrollment: saved.state.enrollment,
		Ready:      saved.ready,
		Directives: saved.state.directives[:],
	})
	if err != nil {
		return fmt.Errorf("encode quarantine state: %w", err)
	}
	if err := a.store.WriteState(data); err != nil {
		return fmt.Errorf("persist quarantine state: %w", err)
	}
	return nil
}

func (a *DirectiveApplier) persistAndPublish(saved applyState) error {
	if err := a.persist(saved); err != nil {
		return err
	}
	projection := saved.state.Project(a.enrollment)
	if err := a.store.PublishProjection(projection); err != nil {
		return fmt.Errorf("publish quarantine projection: %w", err)
	}
	actual, err := a.store.ReadProjection()
	if err != nil {
		return fmt.Errorf("read published quarantine projection: %w", err)
	}
	if actual != projection {
		return errors.New("published quarantine projection does not match persisted state")
	}
	return nil
}

const (
	persistedStateVersion = 1
	maxPersistedStateSize = 16 * 1024
)

// persistedState is private local storage. It is not the device command or
// acknowledgment format, and should never be placed in the hook projection.
type persistedState struct {
	Version    int         `json:"version"`
	Enrollment Enrollment  `json:"enrollment"`
	Ready      bool        `json:"ready"`
	Directives []Directive `json:"directives"`
}

func (a *DirectiveApplier) load() (applyState, error) {
	data, err := a.store.LoadState()
	if errors.Is(err, os.ErrNotExist) {
		return applyState{}, nil
	}
	if err != nil {
		return applyState{}, fmt.Errorf("load quarantine state: %w", err)
	}
	if len(data) > maxPersistedStateSize {
		return applyState{}, errors.New("stored quarantine state exceeds its size bound")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var saved persistedState
	if err := dec.Decode(&saved); err != nil {
		return applyState{}, fmt.Errorf("decode stored quarantine state: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF || saved.Version != persistedStateVersion ||
		!validApplyEnrollment(saved.Enrollment) || len(saved.Directives) != int(productCount) {
		return applyState{}, errors.New("invalid stored quarantine state format")
	}
	restored := State{enrollment: saved.Enrollment}
	for index, directive := range saved.Directives {
		if directive == (Directive{}) {
			continue
		}
		if !saved.Ready {
			return applyState{}, errors.New("a pending quarantine enrollment cannot hold directives")
		}
		if directive.SurfaceID != avcagentid.ProductSurfaceID(saved.Enrollment.CMID, productConnectors[index]) {
			return applyState{}, errors.New("stored quarantine directive does not match its product")
		}
		restored, err = restored.Apply(saved.Enrollment, directive)
		if err != nil {
			return applyState{}, fmt.Errorf("restore quarantine directive: %w", err)
		}
	}
	return applyState{state: restored, ready: saved.Ready}, nil
}

func validApplyEnrollment(e Enrollment) bool {
	return e.TenantID != "" && e.CMID != "" && e.CMID == avcagentid.NormalizeCMID(e.CMID)
}
