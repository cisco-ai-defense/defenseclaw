// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/observability/destinations/managedaid"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const maxManagedSkillScanStateBytes = 1 << 20

type managedSkillScanCheckpoint struct {
	ContentHash string                  `json:"content_hash"`
	UploadID    string                  `json:"upload_id,omitempty"`
	Run         managedaid.SkillScanRun `json:"run"`
	Rejected    bool                    `json:"rejected,omitempty"`
}

func (checkpoint managedSkillScanCheckpoint) terminal() bool {
	return checkpoint.Rejected || checkpoint.Run.Status == "COMPLETED" || checkpoint.Run.Status == "FAILED"
}

type managedSkillScanState struct {
	Scope       string                                `json:"scope"`
	LastAttempt string                                `json:"last_attempt,omitempty"`
	Skills      map[string]managedSkillScanCheckpoint `json:"skills"`
}

type discoveredSkillScanClient interface {
	RegisterAndUpload(context.Context, string, []byte, *managedaid.SkillScanDiscovery) (string, error)
	Start(context.Context, string) (managedaid.SkillScanRun, error)
	Status(context.Context, string, string) (managedaid.SkillScanRun, error)
}

// withManagedSkillScan submits newly discovered versions after the managed
// inventory publisher runs. The authorization is separate from SKILL.md export.
func (s *Sidecar) withManagedSkillScan(discovery *inventory.ContinuousDiscoveryService, emit func(context.Context)) func(context.Context) {
	cfg := s.currentConfig()
	if !cfg.SecureClientIntegration() || !cfg.AIDiscovery.SkillScan.Enabled() ||
		!cfg.AIDiscovery.EffectiveIncludeSkillContentHashes() || cfg.DataDir == "" {
		return emit
	}
	uploadOrigin := cfg.AIDiscovery.SkillScan.UploadOrigin
	return func(ctx context.Context) {
		emit(ctx)
		if ctx.Err() != nil || !s.managedSkillScanMu.TryLock() {
			return
		}
		go func() {
			defer s.managedSkillScanMu.Unlock()
			err := s.submitManagedSkillScans(ctx, cfg, discovery, uploadOrigin)
			if err != nil && !errors.Is(err, context.Canceled) {
				// Protocol errors carry typed categories and HTTP status only.
				fmt.Fprintf(os.Stderr, "[sidecar] managed skill scans: %v\n", err)
			}
		}()
	}
}

func (s *Sidecar) submitManagedSkillScans(ctx context.Context, cfg *config.Config, discovery *inventory.ContinuousDiscoveryService, uploadOrigin string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	active := func() bool {
		return ctx.Err() == nil && s.currentConfig() == cfg && s.aiDiscoverySnapshot() == discovery
	}
	if !active() {
		return nil
	}
	report := discovery.Snapshot()
	rows := discoveredEntriesFromReport(report, inventory.SignalSkill, "skill")
	if !skillScanComplete(&report) ||
		!managedInventorySnapshotEligible(endpointSkillInventorySource, config.ObservabilityV8ManagedSkillInventoryAction, rows) {
		return nil
	}

	s.observabilityV8Mu.Lock()
	owner, _ := s.observabilityV8.(*sidecarOwnedObservabilityV8Runtime)
	s.observabilityV8Mu.Unlock()
	if owner == nil || owner.runtime == nil || owner.destinationFactory == nil {
		return managedaid.ErrSkillScanUnavailable
	}
	plan := owner.runtime.Active().Plan()
	destination, ok := plan.RuntimeDestination(config.ObservabilityV8ManagedAIDDestinationName)
	if !ok {
		return managedaid.ErrSkillScanUnavailable
	}
	digest := sha256.Sum256([]byte(destination.Transport.Endpoint + "\x00" + uploadOrigin))
	path := filepath.Join(cfg.DataDir, "managed_skill_scans.json")
	state, err := loadManagedSkillScanState(path, hex.EncodeToString(digest[:]))
	if err != nil {
		return err
	}
	client, err := owner.destinationFactory.ManagedSkillScanClient(ctx, plan, uploadOrigin)
	if err != nil {
		return err
	}
	save := func(state managedSkillScanState) error {
		payload, err := json.Marshal(state)
		if err != nil {
			return err
		}
		if err := managed.WriteServiceRuntimeFile(managed.PinnedDeploymentMode(), path, "managed skill scans", payload); err != nil {
			return errors.New("cannot persist managed skill scan checkpoints")
		}
		return nil
	}
	return runManagedSkillScanCycle(ctx, client, managedSkillScanSources(rows), state, active, save, discovery.BuildSkillScanPackage)
}

func loadManagedSkillScanState(path, scope string) (managedSkillScanState, error) {
	empty := managedSkillScanState{Scope: scope, Skills: map[string]managedSkillScanCheckpoint{}}
	data, err := safefile.ReadRegularFileBounded(path, maxManagedSkillScanStateBytes)
	if os.IsNotExist(err) {
		return empty, nil
	}
	var state managedSkillScanState
	if err != nil || json.Unmarshal(data, &state) != nil || state.Scope == "" || state.Skills == nil {
		return managedSkillScanState{}, errors.New("cannot read managed skill scan checkpoints")
	}
	if state.Scope != scope {
		return empty, nil
	}
	return state, nil
}

type managedSkillScanSource struct {
	ContentHash string
	PathHash    string
}

// Use the same component keys and content hashes published to Inventory. Keep
// ambiguous or temporarily unreadable rows present without selecting a folder.
func managedSkillScanSources(rows []endpointInventoryComponent) map[string]managedSkillScanSource {
	sources := make(map[string]managedSkillScanSource, len(rows))
	for _, row := range rows {
		source := managedSkillScanSource{}
		ref := managedaid.SkillScanDiscovery{ComponentKey: row.id, ContentHash: row.skillContentHash}
		if row.skillContentStatus == inventory.SkillContentOK && row.skillManifestHash != "" && ref.Valid() {
			source = managedSkillScanSource{ContentHash: row.skillContentHash, PathHash: row.skillScanPathHash}
		}
		if existing, duplicate := sources[row.id]; duplicate && existing != source {
			source = managedSkillScanSource{}
		}
		sources[row.id] = source
	}
	return sources
}

func runManagedSkillScanCycle(ctx context.Context, client discoveredSkillScanClient, sources map[string]managedSkillScanSource, state managedSkillScanState, active func() bool, save func(managedSkillScanState) error, pack func(string, string) ([]byte, error)) error {
	var pending []string
	for key, source := range sources {
		prior := state.Skills[key]
		if source.PathHash != "" && (prior.ContentHash != source.ContentHash || !prior.terminal()) {
			pending = append(pending, key)
		}
	}
	dirty := false
	for key := range state.Skills {
		if _, present := sources[key]; !present {
			delete(state.Skills, key)
			dirty = true
		}
	}
	sort.Strings(pending)
	next := sort.Search(len(pending), func(i int) bool { return pending[i] > state.LastAttempt })
	var firstErr error
	for n := range pending {
		if !active() {
			break
		}
		key := pending[(next+n)%len(pending)]
		source := sources[key]
		checkpoint := state.Skills[key]
		if checkpoint.ContentHash != source.ContentHash {
			checkpoint = managedSkillScanCheckpoint{ContentHash: source.ContentHash}
		}
		state.LastAttempt = key
		dirty = true
		persist := func() error {
			state.Skills[key] = checkpoint
			if err := save(state); err != nil {
				return errManagedSkillScanStateWrite
			}
			dirty = false
			return nil
		}
		ref := managedaid.SkillScanDiscovery{ComponentKey: key, ContentHash: source.ContentHash}
		packageCurrent := func() ([]byte, error) {
			return pack(source.PathHash, source.ContentHash)
		}
		err := advanceDiscoveredSkillScan(ctx, client, ref, &checkpoint, active, persist, packageCurrent)
		if errors.Is(err, managedaid.ErrSkillScanUploadExpired) {
			checkpoint.UploadID = ""
			if err := persist(); err != nil {
				return err
			}
			if active() {
				err = advanceDiscoveredSkillScan(ctx, client, ref, &checkpoint, active, persist, packageCurrent)
			}
		}
		switch {
		case errors.Is(err, errManagedSkillScanStateWrite):
			return err
		case errors.Is(err, inventory.ErrSkillScanPackageUnsupported), errors.Is(err, managedaid.ErrSkillScanAssessmentRejected):
			checkpoint.Rejected = true
			if err := persist(); err != nil {
				return err
			}
		case errors.Is(err, managedaid.ErrSkillScanUploadExpired):
			// If the replacement expired too, leave the next cycle able to retry.
			// A recorded run's status lookup never signals an expired upload.
			checkpoint.UploadID = ""
			if err := persist(); err != nil {
				return err
			}
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if errors.Is(err, managedaid.ErrSkillScanAuth) {
			break
		}
	}
	if dirty {
		if err := save(state); err != nil {
			return err
		}
	}
	return firstErr
}

var errManagedSkillScanStateWrite = errors.New("cannot persist managed skill scan checkpoints")

func advanceDiscoveredSkillScan(ctx context.Context, client discoveredSkillScanClient, ref managedaid.SkillScanDiscovery, checkpoint *managedSkillScanCheckpoint, active func() bool, save func() error, pack func() ([]byte, error)) error {
	if checkpoint.UploadID == "" {
		archive, err := pack()
		if err != nil {
			return err
		}
		if !active() {
			return nil
		}
		uploadID, err := client.RegisterAndUpload(ctx, ref.ComponentKey+".zip", archive, &ref)
		if err != nil {
			return err
		}
		checkpoint.UploadID = uploadID
		if err := save(); err != nil {
			return err
		}
	}
	if !active() {
		return nil
	}
	var run managedaid.SkillScanRun
	var err error
	if checkpoint.Run.ScanID == "" {
		run, err = client.Start(ctx, checkpoint.UploadID)
		if errors.Is(err, managedaid.ErrSkillScanProjectionPending) {
			// Inventory publishing is asynchronous. Let the row become
			// visible before retrying once on this full discovery pass.
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				if active() {
					run, err = client.Start(ctx, checkpoint.UploadID)
				}
			}
		}
	} else {
		run, err = client.Status(ctx, checkpoint.Run.ResourceID, checkpoint.Run.ScanID)
	}
	if err != nil {
		return err
	}
	checkpoint.Run = run
	return save()
}
