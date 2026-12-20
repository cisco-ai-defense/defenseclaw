// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

// Package agentquarantine applies verified agent controls to managed hooks.
package agentquarantine

import (
	"errors"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
)

// Enrollment identifies the endpoint's current authenticated enrollment.
type Enrollment struct {
	TenantID string
	CMID     string
}

// Directive is the enforcement data from an authenticated control. Callers
// verify its signature before passing it to State.Apply.
type Directive struct {
	TenantID  string
	SurfaceID string
	Revision  uint64
	Engaged   bool
}

// State holds the latest control for each supported product. Its zero value
// allows all products. A released directive retains its revision.
type State struct {
	enrollment Enrollment
	directives [productCount]Directive
}

// Apply returns the new state after validating the target and its revision
// against the current authenticated enrollment and applied state.
func (s State) Apply(enrollment Enrollment, directive Directive) (State, error) {
	if enrollment.TenantID == "" || enrollment.TenantID != directive.TenantID {
		return s, errors.New("quarantine target does not match the tenant")
	}
	targetCMID, product, ok := avcagentid.ParseProductSurfaceID(directive.SurfaceID)
	if !ok || targetCMID != enrollment.CMID {
		return s, errors.New("quarantine target does not match the device")
	}

	next := s
	if s.enrollment != enrollment {
		next = State{enrollment: enrollment}
	}
	if directive.Revision == 0 {
		return s, errors.New("quarantine revision must be positive")
	}
	for index, connector := range productConnectors {
		if product != avcagentid.ProductKey(connector) {
			continue
		}
		current := &next.directives[index]
		if current.SurfaceID == directive.SurfaceID {
			if directive.Revision < current.Revision {
				return s, errors.New("quarantine revision is stale")
			}
			if directive.Revision == current.Revision && directive != *current {
				return s, errors.New("quarantine revision conflicts with current state")
			}
		}
		*current = directive
		return next, nil
	}
	return s, errors.New("quarantine target product is unsupported")
}

// Blocks reports whether the registered hook must deny the action. The caller
// passes the connector and event bound by the managed hook, never a surface ID
// asserted by the hook payload.
func (s State) Blocks(enrollment Enrollment, connector, event string) bool {
	product, known := connectorProduct(connector)
	if !known || !CanBlockHook(connector, event) {
		return false
	}
	return s.engaged(enrollment, product)
}

func (s State) engaged(enrollment Enrollment, product quarantineProduct) bool {
	current := s.directives[product]
	return s.enrollment == enrollment && current.Engaged &&
		current.SurfaceID == avcagentid.ProductSurfaceID(enrollment.CMID, productConnectors[product])
}
