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

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop/contain"
)

// emergencyStopEnforcementAPIPath is the gateway route that records process
// layer enforcement (gateway managedEmergencyStopEnforcementPath).
const emergencyStopEnforcementAPIPath = "/api/v1/managed/emergency-stop-enforcement"

// emergencyStopContainFirstSweepTimeout bounds the Z0 first sweep: the
// longest terminate grace plus freeze rounds and the report.
const emergencyStopContainFirstSweepTimeout = contain.MaxTerminateGrace + 30*time.Second

// Test seams for the process layer.
var (
	emergencyStopContainLister   = contain.SystemLister
	emergencyStopContainSignaler = contain.NewSignaler
	emergencyStopContainPostFn   = defaultEmergencyStopContainPost
	emergencyStopContainFacts    = contain.SystemFacts
)

// emergencyStopContainAfterCommit runs Emergency Stop Layer 4 right after
// emergencystop.Apply has committed state.json and the latch.
//
// On a standalone managed host (Z0, root/SYSTEM) it performs the immediate
// first sweep, guardian up or down: it freezes or terminates every verified
// CLI agent tree a contain/terminate directive covers, and on release or
// expiry resumes every recorded identity no directive still covers,
// bottom-up, never a recycled PID. On an OSS per-user install it does the
// same for the caller's own UID/SID only.
//
// The outcome is recorded in res.LayerResults["process"] and reported to the
// gateway (falling back to the offline enforcement queue). The returned
// error becomes an Apply warning; it never fails the committed directive.
func emergencyStopContainAfterCommit(ctx context.Context, managedHost bool, snap *emergencystop.Snapshot, res *emergencystop.ApplyResult) error {
	setResult := func(v string) {
		if res != nil {
			if res.LayerResults == nil {
				res.LayerResults = make(map[string]string)
			}
			res.LayerResults[emergencystop.LayerProcess] = v
		}
	}
	store, layout, loadedCfg, err := emergencyStopContainStoreAndLayout(managedHost)
	if err != nil {
		setResult("unavailable")
		return fmt.Errorf("process layer: %w", err)
	}
	// Refresh the committed snapshot right before sweeping: Apply releases the
	// store lock before AfterStateCommitted runs (and the sandbox fan-out may
	// run for minutes ahead of this layer), so a concurrent release can already
	// have cleared the stop. Never freeze or terminate processes from a stale
	// engage snapshot once a newer committed state exists on disk.
	if store != nil {
		if freshSnap, status := emergencystop.LoadSnapshot(store, time.Now()); status.StateExisted || status.LatchExisted || status.Invalid {
			snap = freshSnap
		}
	}
	engine := newEmergencyStopContainEngine(layout, managedHost, loadedCfg)
	// A guardian mid-sweep holds the containment lock; it enforces this
	// epoch on its next pass, so the CLI does not wait for it.
	engine.LockTimeout = 5 * time.Second
	if !managedHost {
		uid, sid := contain.CurrentOwner()
		if uid == nil && sid == "" {
			setResult("unavailable")
			return errors.New("process layer: the current account cannot be identified")
		}
		engine.Select.OwnUID, engine.Select.OwnSID = uid, sid
	}
	sweepCtx, cancel := context.WithTimeout(ctx, emergencyStopContainFirstSweepTimeout)
	defer cancel()
	rep, err := engine.Sweep(sweepCtx, snap)
	switch {
	case errors.Is(err, contain.ErrBusy):
		// The guardian is sweeping now; it enforces this epoch next.
		setResult("deferred")
		return nil
	case err != nil:
		setResult("failed")
		return fmt.Errorf("process layer: %w", err)
	}
	setResult(emergencyStopContainLayerResult(rep))
	if rows := rep.Rows(); len(rows) > 0 {
		queue := contain.Queue{Path: layout.EnforcementQueuePath}
		post := func(ctx context.Context, row contain.EnforcementReport) error {
			return emergencyStopContainPostFn(ctx, managedHost, loadedCfg, row)
		}
		if _, queued, derr := queue.Deliver(ctx, post, rows); derr != nil && queued > 0 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d enforcement report rows queued for the gateway", queued))
		}
	}
	if len(rep.Warnings) > 0 {
		return fmt.Errorf("process layer: %s", strings.Join(rep.Warnings, "; "))
	}
	return nil
}

// emergencyStopContainStoreAndLayout resolves the Emergency Stop store,
// layout, and config of this host the same way resolveEmergencyStopContext does.
func emergencyStopContainStoreAndLayout(managedHost bool) (emergencystop.Store, emergencystop.Layout, *config.Config, error) {
	if managedHost {
		store, _, err := emergencyStopManagedStoreFn()
		if err != nil {
			return nil, emergencystop.Layout{}, nil, err
		}
		return store, store.Layout(), tryLoadEmergencyStopConfig(true), nil
	}
	dataDir, loadedCfg, err := emergencyStopOSSDataDirFn()
	if err != nil {
		return nil, emergencystop.Layout{}, nil, err
	}
	layout := emergencystop.OSSLayout(dataDir)
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: layout})
	return store, layout, loadedCfg, nil
}

// newEmergencyStopContainEngine builds the process-layer engine shared by the
// Z0 CLI first sweep and the Z1 guardian.
func newEmergencyStopContainEngine(layout emergencystop.Layout, managedHost bool, loadedCfg *config.Config) *contain.Engine {
	ledger := contain.Ledger{Path: layout.ContainedPath}
	if managedHost {
		ledger.Publish = managedContainLedgerPublish()
	}
	engine := &contain.Engine{
		List:           emergencyStopContainLister(),
		Signaler:       emergencyStopContainSignaler(),
		Ledger:         ledger,
		Storms:         contain.NewStormTracker(),
		TerminateGrace: contain.DefaultTerminateGrace,
	}
	if managedHost {
		engine.Select.ExcludeRoots = emergencyStopManagedInstallRoots()
	}
	// OS group membership of each owner, so a --group scoped contain or
	// terminate reaches only that group's members. Without a resolver
	// (Windows) a group or profile scope matches no process: the process
	// layer never widens it to every user on a multi-user host.
	engine.Select.Facts = emergencyStopContainFacts()
	engine.Disabled = emergencyStopProcessLayerDisabled(loadedCfg)
	return engine
}

// emergencyStopProcessLayerDisabled is contain.UnavailableLayerOff when
// emergency_stop.layers.process is off, else "".
func emergencyStopProcessLayerDisabled(loadedCfg *config.Config) string {
	if loadedCfg != nil && loadedCfg.EmergencyStop.EffectiveProcessLayer() == config.EmergencyStopLayerOff {
		return contain.UnavailableLayerOff
	}
	return ""
}

// newEmergencyStopGuardian builds the Z1 hook guardian's continuous
// containment controller for a managed layout. It only reads the Emergency
// Stop store (never writes state.json or the latch), re-reads the process
// layer switch from the running config on every load (the Windows guardian
// reloads config in place), and reports over the guardian transport with the
// offline queue as fallback.
func newEmergencyStopGuardian(layout emergencystop.Layout, trust emergencystop.TrustCheck, w io.Writer) *contain.Guardian {
	store := emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: layout, TrustCheck: trust})
	engine := newEmergencyStopContainEngine(layout, true, cfg)
	return contain.NewGuardian(contain.GuardianConfig{
		Engine: engine,
		Load: func() *emergencystop.Snapshot {
			engine.Disabled = emergencyStopProcessLayerDisabled(cfg)
			snap, _ := emergencystop.LoadSnapshot(store, time.Now())
			return snap
		},
		Post:      postEmergencyStopEnforcementManaged,
		Queue:     contain.Queue{Path: layout.EnforcementQueuePath},
		StateDir:  layout.StateDir,
		Log:       w,
		LogPrefix: "[hook-guardian]",
	})
}

func emergencyStopContainLayerResult(rep contain.Report) string {
	switch {
	case rep.Unavailable == contain.UnavailableLayerOff:
		return "off"
	case rep.Unavailable != "":
		return "unavailable: " + rep.Unavailable
	}
	t := rep.Totals()
	if t.Frozen+t.Terminated+t.Killed+t.Resumed+t.Stale+t.Failed == 0 && rep.Contained == 0 && rep.Mode == "" {
		return "not_applicable"
	}
	return rep.Summary()
}

// defaultEmergencyStopContainPost delivers one row: managed hosts use the
// guardian transport (Unix hook socket as UID 0, Windows loopback with the
// administrator token); OSS uses the per-user loopback API with its token.
func defaultEmergencyStopContainPost(ctx context.Context, managedHost bool, loadedCfg *config.Config, row contain.EnforcementReport) error {
	if managedHost {
		return postEmergencyStopEnforcementManaged(ctx, row)
	}
	body, err := json.Marshal(row)
	if err != nil {
		return fmt.Errorf("%w: %v", contain.ErrRejected, err)
	}
	err = ossEmergencyStopGatewayRequest(ctx, http.MethodPost, emergencyStopEnforcementAPIPath, loadedCfg, body, nil)
	if err != nil && emergencyStopEnforcementRejected(err.Error()) {
		return fmt.Errorf("%w: %v", contain.ErrRejected, err)
	}
	return err
}

// emergencyStopEnforcementStatusRejected maps a refusal of the row itself
// (as opposed to a gateway that is down, restarting or older) to ErrRejected
// so one bad row cannot block the offline queue.
func emergencyStopEnforcementStatusRejected(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

func emergencyStopEnforcementRejected(message string) bool {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity} {
		if strings.HasSuffix(message, fmt.Sprintf("HTTP %d", status)) {
			return true
		}
	}
	return false
}
