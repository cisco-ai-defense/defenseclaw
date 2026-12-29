// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/config"
)

// aidQuarantineClient belongs to one verified installed enrollment. Its owner
// must cancel and drain the poller before replacing the enrollment or moving
// its protected stores. The bootstrap response cannot establish that binding.
type aidQuarantineClient struct {
	lifetime context.Context
	scope    aidQuarantineEnrollment
	applier  *agentquarantine.DirectiveApplier
	journal  *aidQuarantineReportJournal
	verify   func(context.Context, agentquarantine.DirectiveReceipt) (aidQuarantineHookEvidence, error)
	// The credential callback must verify the live enrollment at send time.
	credential func(context.Context, aidQuarantineReportScope) (string, error)
}

// Evidence is tied to this receipt by the installed verifier. A projection
// readback is already represented by the receipt; it does not prove either
// hook path. For release, verification checks removal of the quarantine deny,
// including when ordinary policy still blocks the action.
type aidQuarantineHookEvidence struct {
	gateway bool
	native  bool
}

// bindAIDQuarantineEnrollment installs the handler before the sidecar starts.
// A trusted owner must supply the enrollment and retire it on a binding change.
func (s *Sidecar) bindAIDQuarantineEnrollment(bound *aidQuarantineClient) {
	s.handleAIDQuarantinePoll = func(ctx context.Context, client *http.Client, poll aidEndpointPoll, epoch uint64) error {
		return bound.handlePoll(ctx, s.configMgr, client, poll, epoch)
	}
}

func (c *aidQuarantineClient) matches(poll aidEndpointPoll) bool {
	if c.lifetime == nil || c.lifetime.Err() != nil || c.scope.origin == "" || c.scope.device.TenantID == "" ||
		c.scope.device.CMID == "" || poll.generation != config.AIDefenseGeneration2 ||
		poll.origin != c.scope.origin || poll.deviceCMID != c.scope.device.CMID {
		return false
	}
	if c.journal == nil {
		return c.applier == nil && c.credential != nil
	}
	return c.applier != nil && c.journal.scope.enrollment == c.scope.device &&
		c.journal.scope.origin == config.CiscoAIDefenseEndpointOrigin(c.scope.origin)
}

// bindInstalledStores runs after the accepted poll matches the independently
// verified enrollment. Store paths and owners come from the installed service.
func (c *aidQuarantineClient) bindInstalledStores(client *http.Client) error {
	if c.applier != nil {
		return nil
	}
	store, err := installedAIDQuarantineStore()
	if err != nil {
		return err
	}
	files, err := installedAIDQuarantineReportFiles()
	if err != nil {
		return err
	}
	journal, err := newAIDQuarantineReportJournal(
		aidQuarantineReportScope{origin: c.scope.origin, enrollment: c.scope.device}, files, c.credential, client,
	)
	if err != nil {
		return err
	}
	applier, err := agentquarantine.NewDirectiveApplier(store, c.scope.device)
	if err != nil {
		return err
	}
	if err := applier.ReconcileVerified(); err != nil {
		return err
	}
	c.applier, c.journal = applier, journal
	return nil
}

// handlePoll queues outcomes before posting them. No network or hook probe
// runs with the config-manager lock held. current rechecks the config epoch;
// the separate enrollment lifetime cancels ongoing service-side work.
func (c *aidQuarantineClient) handlePoll(ctx context.Context, m *ConfigManager, client *http.Client, poll aidEndpointPoll, epoch uint64) error {
	if !c.matches(poll) {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifetime, cancel)
	defer stop()
	current := func() bool {
		return ctx.Err() == nil && c.matches(poll) &&
			m.aidEndpointConfigCurrentLocked(ctx, poll.origin, epoch) && m.Current().AIDefense2()
	}
	var receipts []agentquarantine.DirectiveReceipt
	registered := false
	defer func() {
		if registered {
			m.mu.Lock()
			m.aidEndpointQuarantineCancel = nil
			m.mu.Unlock()
		}
	}()
	applyErr := func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !current() || m.aidEndpointQuarantineCancel != nil {
			return nil
		}
		// Reload cancels even a status send that has already started. This
		// slot is owned by the serial poll until the handler has drained.
		m.aidEndpointQuarantineCancel = cancel
		registered = true
		if err := c.bindInstalledStores(client); err != nil {
			return err
		}
		return syncAIDQuarantinePoll(ctx, poll, c.scope, c.applier, func(_ context.Context, _ agentquarantine.Enrollment, receipt agentquarantine.DirectiveReceipt) error {
			receipts = append(receipts, receipt)
			return nil
		})
	}()
	var failures []error
	for _, receipt := range receipts {
		if ctx.Err() != nil {
			return errors.Join(applyErr, ctx.Err())
		}
		evidence := aidQuarantineHookEvidence{}
		if c.verify != nil {
			observed, err := c.verify(ctx, receipt)
			if err != nil {
				failures = append(failures, err)
			} else {
				evidence = observed
			}
		}
		m.mu.Lock()
		if current() {
			if err := c.record(receipt, evidence); err != nil {
				failures = append(failures, err)
			}
		}
		m.mu.Unlock()
	}
	m.mu.Lock()
	canReport := registered && current() && c.journal != nil
	m.mu.Unlock()
	if canReport {
		// A missing directive leaves state intact and must not starve a retry.
		if err := c.journal.flush(ctx); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(append(failures, applyErr)...)
}

func (c *aidQuarantineClient) record(receipt agentquarantine.DirectiveReceipt, evidence aidQuarantineHookEvidence) error {
	levers := map[string]string{
		"projection":   aidQuarantineApplied,
		"gateway_hook": aidQuarantineUnknown,
		"native_hook":  aidQuarantineUnknown,
	}
	if evidence.gateway {
		levers["gateway_hook"] = aidQuarantineApplied
	}
	if evidence.native {
		levers["native_hook"] = aidQuarantineApplied
	}
	status := aidQuarantinePartiallyApplied
	if evidence.gateway && evidence.native {
		status = aidQuarantineApplied
	}
	return c.journal.record(aidQuarantineObservation{
		SurfaceID: receipt.SurfaceID, Enabled: receipt.Engaged, Revision: int64(receipt.Revision),
		ObservedAt: time.Now(), Status: status, LeverOutcomes: levers,
	})
}
