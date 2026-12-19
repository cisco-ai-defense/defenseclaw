// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/contain"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// Test seams for the OSS process layer (Emergency Stop Layer 4).
var (
	esContainLister                 = contain.SystemLister
	esContainSignaler               = contain.NewSignaler
	esContainOwner                  = contain.CurrentOwner
	esContainFacts                  = contain.SystemFacts
	esContainLog          io.Writer = os.Stderr
	esContainLayerEnabled           = ossEmergencyStopProcessLayerOn
)

// ossEmergencyStopContain is Emergency Stop Layer 4 for the OSS per-user
// gateway: the continuous half of `emergency-stop engage --mode
// contain|terminate` that the CLI's first sweep cannot do on its own. It
// contains respawned agent trees of the gateway's own account (UID or SID,
// never another user) while a contain/terminate directive is active, and it
// resumes every recorded identity when the directive is released or its TTL
// expires, even when no CLI runs at that moment.
//
// It drives a contain.Guardian from the runtime's OnChange callback. While
// nothing is engaged, recorded or queued it holds no timer and runs no
// goroutine: Kick evaluates the snapshot inline and returns. Only an armed
// guardian (a sweep or a TTL expiry is due) runs one loop goroutine, which
// exits as soon as the guardian disarms. A nil value is inert.
type ossEmergencyStopContain struct {
	rt        *EmergencyStopRuntime
	cfgSource func() *config.Config
	engine    *contain.Engine
	g         *contain.Guardian

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// mu guards running, stopped and lastKey. The guardian is not safe for
	// concurrent use: while running is false only callers holding mu touch
	// it; while running is true only the loop goroutine does.
	mu      sync.Mutex
	running bool
	stopped bool
	lastKey string
	wake    chan struct{}
}

// ossEmergencyStopProcessLayerOn reports whether cfg is an OSS per-user
// install with emergency_stop.layers.process not off. Managed hosts run
// Layer 4 in the hook guardian (Z1); Secure Client has no Emergency Stop.
func ossEmergencyStopProcessLayerOn(cfg *config.Config) bool {
	if cfg == nil || cfg.StandaloneEnterprise() || cfg.SecureClientIntegration() || managed.IsManagedEnterprise(cfg.DeploymentMode) {
		return false
	}
	return cfg.EmergencyStop.EffectiveProcessLayer() != config.EmergencyStopLayerOff
}

// newOSSEmergencyStopContain returns the OSS process layer for rt, or nil
// (nothing wired, nothing to stop) on a managed or Secure Client host, when
// emergency_stop.layers.process is off, or when the gateway's own account
// cannot be identified. ctx bounds every sweep; Stop also ends it.
func newOSSEmergencyStopContain(ctx context.Context, rt *EmergencyStopRuntime, cfgSource func() *config.Config) *ossEmergencyStopContain {
	if rt == nil || rt.Store() == nil || cfgSource == nil {
		return nil
	}
	layout := rt.Store().Layout()
	if layout.Managed || layout.ContainedPath == "" {
		return nil
	}
	enabled := esContainLayerEnabled(cfgSource())
	if !enabled {
		// Even with layers.process: off, resume any previously frozen
		// processes still recorded in contained.json on release/TTL expiry.
		if _, err := os.Stat(layout.ContainedPath); err != nil {
			return nil
		}
	}
	uid, sid := esContainOwner()
	if uid == nil && sid == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	disabled := ""
	if !enabled {
		disabled = contain.UnavailableLayerOff
	}
	engine := &contain.Engine{
		List:           esContainLister(),
		Signaler:       esContainSignaler(),
		Ledger:         contain.Ledger{Path: layout.ContainedPath},
		Storms:         contain.NewStormTracker(),
		TerminateGrace: contain.DefaultTerminateGrace,
		Disabled:       disabled,
	}
	// Own account only: the per-user gateway never signals another user's
	// processes, whatever the directive scope says.
	engine.Select.OwnUID, engine.Select.OwnSID = uid, sid
	engine.Select.Facts = esContainFacts()
	c := &ossEmergencyStopContain{
		rt:        rt,
		cfgSource: cfgSource,
		engine:    engine,
		wake:      make(chan struct{}, 1),
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.g = contain.NewGuardian(contain.GuardianConfig{
		Engine:    engine,
		Load:      c.load,
		Post:      c.post,
		Queue:     contain.Queue{Path: layout.EnforcementQueuePath},
		StateDir:  layout.StateDir,
		Log:       esContainLog,
		LogPrefix: "[emergency-stop]",
	})
	if c.g == nil {
		c.cancel()
		return nil
	}
	return c
}

// load is the guardian's view of Emergency Stop: the runtime's published
// snapshot (no extra disk read) and the live process layer switch, so a
// config reload that turns layers.process off resumes what was frozen.
func (c *ossEmergencyStopContain) load() *emergencystop.Snapshot {
	c.engine.Disabled = ""
	if !esContainLayerEnabled(c.cfgSource()) {
		c.engine.Disabled = contain.UnavailableLayerOff
	}
	return c.rt.Snapshot()
}

// post records one enforcement row in-process, exactly as the enforcement
// route records a guardian's or the CLI's row: an audit action and the v8
// summary and metric. It never fails, so nothing is queued.
func (c *ossEmergencyStopContain) post(ctx context.Context, row contain.EnforcementReport) error {
	c.rt.recordProcessEnforcement(ctx, EmergencyStopEnforcementReport{
		Epoch:        row.Epoch,
		DirectiveID:  row.DirectiveID,
		Mode:         row.Mode,
		Layer:        row.Layer,
		Connector:    row.Connector,
		Outcome:      row.Outcome,
		Count:        row.Count,
		Summary:      row.Summary,
		DirectiveIDs: row.DirectiveIDs,
	})
	return nil
}

// recordProcessEnforcement records one Layer 4 row of the in-process OSS
// guardian (handleManagedEmergencyStopEnforcement is the HTTP route).
func (r *EmergencyStopRuntime) recordProcessEnforcement(ctx context.Context, rep EmergencyStopEnforcementReport) {
	if r == nil || rep.Layer == "" || rep.Count < 0 {
		return
	}
	if rep.Outcome == "" {
		rep.Outcome = "applied"
	}
	if rep.Mode == "" {
		rep.Mode = string(emergencystop.ModeContain)
	}
	if r.logger != nil {
		details := fmt.Sprintf("layer=%s mode=%s outcome=%s count=%d epoch=%d directive_id=%s summary=%s",
			rep.Layer, rep.Mode, rep.Outcome, rep.Count, rep.Epoch, rep.DirectiveID, strconv.Quote(truncate(rep.Summary, 256)))
		_ = r.logger.LogActionSeverityConnector(string(audit.ActionEmergencyStopEnforced), rep.Layer, details, "HIGH", rep.Connector)
	}
	r.emitEnforcementSummaryV8(ctx, rep)
	if rep.Count > 0 {
		r.emitEnforcementMetricV8(ctx, rep.Layer, rep.Connector, emergencystop.Mode(rep.Mode), rep.Outcome, rep.Count)
	}
}

// onChange is the EmergencyStopRuntime.OnChange callback. Every event in the
// state directory reloads the runtime, the guardian's own contained.json
// writes included, so a running guardian is only re-kicked when the snapshot
// itself changed (engage, release, invalid store). Otherwise its own backoff
// stands, and a respawn storm cannot become a 200 ms sweep loop.
func (c *ossEmergencyStopContain) onChange(snap *emergencystop.Snapshot) {
	if c == nil {
		return
	}
	key := "none"
	if snap != nil {
		key = strconv.FormatUint(snap.Epoch, 10)
		if snap.Invalid {
			key = "invalid:" + key
		}
	}
	c.mu.Lock()
	changed := key != c.lastKey
	c.lastKey = key
	running := c.running
	c.mu.Unlock()
	if running && !changed {
		return
	}
	c.Kick()
}

// Kick re-evaluates the snapshot: it starts the loop goroutine when the
// guardian arms, wakes a running loop, and otherwise returns at once.
func (c *ossEmergencyStopContain) Kick() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || c.ctx.Err() != nil {
		return
	}
	if c.running {
		select {
		case c.wake <- struct{}{}:
		default:
		}
		return
	}
	c.g.Kick()
	if !c.g.Armed() {
		return
	}
	c.running = true
	c.wg.Add(1)
	go c.loop()
}

// loop owns the guardian while it is armed and exits once it disarms.
func (c *ossEmergencyStopContain) loop() {
	defer c.wg.Done()
	for {
		sweepC, expiryC := c.g.SweepC(), c.g.ExpiryC()
		if sweepC == nil && expiryC == nil {
			c.mu.Lock()
			select {
			case <-c.wake:
				c.mu.Unlock()
				c.g.Kick()
				continue
			default:
			}
			c.running = false
			c.mu.Unlock()
			return
		}
		select {
		case <-c.ctx.Done():
			c.g.Stop()
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
			return
		case <-c.wake:
			c.g.Kick()
		case <-sweepC:
			c.g.OnSweep(c.ctx)
		case <-expiryC:
			// TTL expiry: resume, bottom-up, every recorded identity no
			// directive still covers.
			c.g.OnExpiry(c.ctx)
		}
	}
}

// isRunning reports whether the loop goroutine is live (tests).
func (c *ossEmergencyStopContain) isRunning() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Stop ends the loop and disarms every timer. Frozen processes stay recorded
// in contained.json; the next gateway start, or the CLI's release or
// resync, resumes them.
func (c *ossEmergencyStopContain) Stop() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.stopped = true
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
	c.mu.Lock()
	c.g.Stop()
	c.mu.Unlock()
}

// initOSSEmergencyStopContain binds the sidecar lifetime context and lazily
// attaches the OSS process containment controller when layers.process is on
// (or a contained.json ledger already exists).
func (s *Sidecar) initOSSEmergencyStopContain(ctx context.Context) {
	if s == nil || s.emergencyStop == nil {
		return
	}
	s.esContainMu.Lock()
	s.esContainCtx = ctx
	c := newOSSEmergencyStopContain(ctx, s.emergencyStop, s.currentConfig)
	s.esContain = c
	s.esContainMu.Unlock()
	if c != nil {
		s.emergencyStop.OnChange(c.onChange)
		c.onChange(s.emergencyStop.Snapshot())
	}
}

func (s *Sidecar) stopOSSEmergencyStopContain() {
	if s == nil {
		return
	}
	s.esContainMu.Lock()
	c := s.esContain
	s.esContain = nil
	s.esContainCtx = nil
	s.esContainMu.Unlock()
	if c != nil {
		c.Stop()
	}
}

// reconcileEmergencyStopOnConfigReload applies hot-reloaded emergency_stop.*
// changes to live Layer 3 sandbox holds and Layer 4 OSS process containment:
//   - Turning layers.sandbox off immediately drops active sandbox egress holds
//     instead of leaving running sandboxes suspended until restart.
//   - Turning layers.process on after starting with it off initializes the OSS
//     containment controller immediately; turning it off kicks it so any frozen
//     processes resume at once.
func (s *Sidecar) reconcileEmergencyStopOnConfigReload(ctx context.Context, oldCfg, appliedCfg *config.Config) {
	if s == nil || s.emergencyStop == nil || oldCfg == nil || appliedCfg == nil {
		return
	}
	if reflect.DeepEqual(oldCfg.EmergencyStop, appliedCfg.EmergencyStop) {
		return
	}
	snap := s.emergencyStop.Snapshot()
	s.esSandboxes.onChange(snap)

	var c *ossEmergencyStopContain
	var newlyCreated bool
	s.esContainMu.Lock()
	if s.esContain == nil && s.esContainCtx != nil && esContainLayerEnabled(appliedCfg) {
		s.esContain = newOSSEmergencyStopContain(s.esContainCtx, s.emergencyStop, s.currentConfig)
		newlyCreated = s.esContain != nil
	}
	c = s.esContain
	s.esContainMu.Unlock()
	if c != nil {
		if newlyCreated {
			s.emergencyStop.OnChange(c.onChange)
			c.onChange(snap)
		} else {
			c.Kick()
		}
	}
	// Refresh layer state gauges/health against the updated layer switches.
	s.emergencyStop.Reload(ctx, "config-reload")
}
