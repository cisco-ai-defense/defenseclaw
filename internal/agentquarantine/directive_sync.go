// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"context"
	"errors"
	"fmt"
)

// VerifiedDirectiveSource authenticates the supplied enrollment and verifies
// the issuer and scope of each directive before returning it. It returns at
// most the current directive for each supported product, including directives
// still awaiting a receipt. A product omitted from the result is untouched.
type VerifiedDirectiveSource func(context.Context, Enrollment) ([]Directive, error)

// DirectiveReceiptReporter reports durable publication under the authenticated
// enrollment used by the source. It must make retries of the same receipt
// equivalent. A receipt carries no device time or proof of a hook outcome.
type DirectiveReceiptReporter func(context.Context, Enrollment, DirectiveReceipt) error

// SyncVerified fetches current verified directives and reports each successful
// publication. The installed owner first calls ReconcileVerified or completes a
// verified enrollment switch. It cancels and drains this operation before
// retiring that enrollment. A failed report or cancellation leaves published
// state intact, so the source can reoffer the same revision after a restart.
func (a *DirectiveApplier) SyncVerified(ctx context.Context, source VerifiedDirectiveSource, report DirectiveReceiptReporter) error {
	if source == nil || report == nil {
		return errors.New("verified quarantine source and receipt reporter are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	_, err := a.loadReconciledState()
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	directives, err := source(ctx, a.enrollment)
	if err != nil {
		return fmt.Errorf("fetch verified quarantine directives: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(directives) > int(productCount) {
		return errors.New("quarantine source returned too many directives")
	}
	seen := make(map[string]struct{}, len(directives))
	for _, directive := range directives {
		// Check every directive's enrollment and shape before changing any
		// state. ApplyVerified separately checks the current revision floor.
		if _, err := (State{}).Apply(a.enrollment, directive); err != nil {
			return fmt.Errorf("validate verified quarantine directive: %w", err)
		}
		if _, duplicate := seen[directive.SurfaceID]; duplicate {
			return errors.New("quarantine source returned multiple directives for one product")
		}
		seen[directive.SurfaceID] = struct{}{}
	}

	var failures []error
	for _, directive := range directives {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		receipt, err := a.applyVerified(ctx, directive)
		if err != nil {
			failures = append(failures, fmt.Errorf("apply verified quarantine directive: %w", err))
			continue
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if err := report(ctx, a.enrollment, receipt); err != nil {
			failures = append(failures, fmt.Errorf("report quarantine projection receipt: %w", err))
		}
	}
	return errors.Join(failures...)
}
