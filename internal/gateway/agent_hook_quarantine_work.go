// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
)

const quarantineWorkPollInterval = 250 * time.Millisecond

var errAgentHookQuarantined = errors.New("agent hook quarantined")

type quarantineProjectionReader func() (agentquarantine.HookProjection, bool)

// hookWorkCancellation watches the installed projection only while eligible
// work is active. Its cancellation belongs to the evaluator; the hook reply
// and its audit records use the original request context.
type hookWorkCancellation struct {
	mu    sync.Mutex
	watch *quarantineHookWatch
}

type quarantineHookWatch struct {
	done chan struct{}
	work map[*quarantineHookWork]struct{}
}

type quarantineHookWork struct {
	connector   string
	event       string
	cancel      context.CancelCauseFunc
	quarantined bool // guarded by hookWorkCancellation.mu
}

func finishUntrackedQuarantineWork() bool { return false }

// begin requires a verified baseline, including an explicit inactive
// projection. An unavailable or untrusted projection grants no authority to
// interrupt a request.
func (c *hookWorkCancellation) begin(
	ctx context.Context,
	connectorName, event string,
	read quarantineProjectionReader,
	interval time.Duration,
) (context.Context, func() bool) {
	if !agentquarantine.CanBlockHook(connectorName, event) {
		return ctx, finishUntrackedQuarantineWork
	}
	workCtx, cancel := context.WithCancelCause(ctx)
	work := &quarantineHookWork{connector: connectorName, event: event, cancel: cancel}
	c.mu.Lock()
	watch := c.watch
	if watch == nil {
		watch = &quarantineHookWatch{done: make(chan struct{}), work: make(map[*quarantineHookWork]struct{})}
		c.watch = watch
		go c.run(watch, read, interval)
	}
	watch.work[work] = struct{}{}
	c.mu.Unlock()
	return workCtx, func() bool {
		c.mu.Lock()
		if _, active := watch.work[work]; active {
			delete(watch.work, work)
			if len(watch.work) == 0 {
				c.watch = nil
				close(watch.done)
			}
		}
		quarantined := work.quarantined
		c.mu.Unlock()
		cancel(nil)
		return quarantined
	}
}

func (c *hookWorkCancellation) run(
	watch *quarantineHookWatch,
	read quarantineProjectionReader,
	interval time.Duration,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-watch.done:
			return
		case <-ticker.C:
			c.refresh(watch, read)
		}
	}
}

func (c *hookWorkCancellation) refresh(watch *quarantineHookWatch, read quarantineProjectionReader) {
	c.mu.Lock()
	pending := make([]*quarantineHookWork, 0, len(watch.work))
	for work := range watch.work {
		if !work.quarantined {
			pending = append(pending, work)
		}
	}
	c.mu.Unlock()
	if len(pending) == 0 {
		return
	}

	// Only work already present when this read began can consume its
	// answer. A new request may have started after a release was published.
	projection, verified := read()
	if !verified {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, work := range pending {
		if _, active := watch.work[work]; active && projection.Blocks(work.connector, work.event) {
			work.quarantined = true
			work.cancel(errAgentHookQuarantined)
		}
	}
}
