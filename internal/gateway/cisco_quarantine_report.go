// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/google/uuid"
)

const (
	aidQuarantineStatusPath   = "/api/v2/defenseclaw/status"
	aidQuarantineReportType   = "kill_switch_enforcement"
	aidQuarantineJournalName  = "enforcement-reports-v1.json"
	aidQuarantineJournalLimit = 128 << 10
	aidQuarantineReportLimit  = 16 << 10
	aidQuarantineSurfaceLimit = 64

	aidQuarantineApplied          = "APPLIED"
	aidQuarantinePartiallyApplied = "PARTIALLY_APPLIED"
	aidQuarantineFailed           = "FAILED"
	aidQuarantineUnknown          = "UNKNOWN"
	aidQuarantineNotApplicable    = "NOT_APPLICABLE"
)

var aidQuarantineLeverName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)

type aidQuarantineReportScope struct {
	origin     string
	enrollment agentquarantine.Enrollment
}

// The installed lifecycle supplies complete, non-mutating checks of file type,
// ownership, ancestry, and private access. It can supply service-specific
// protection for an unpublished file. Only that lifecycle chooses the private
// directory or changes its enrollment.
type aidQuarantineReportFiles struct {
	directory         string
	validateDirectory func(string) error
	validateFile      func(string) error
	protectFile       func(string) error
}

// The enforcement engine provides this observation, including the time. A
// durable projection receipt alone cannot establish an APPLIED observation.
type aidQuarantineObservation struct {
	SurfaceID     string            `json:"surface_id"`
	Enabled       bool              `json:"enabled"`
	Revision      int64             `json:"revision"`
	ObservedAt    time.Time         `json:"observed_at"`
	Status        string            `json:"enforcement_status"`
	LeverOutcomes map[string]string `json:"lever_outcomes,omitempty"`
}

type aidQuarantineResult struct {
	aidQuarantineObservation
	ResultID string `json:"result_id"`
	Sequence int64  `json:"result_sequence"`
}

type aidQuarantineStatusReport struct {
	Type        string              `json:"type"`
	Enforcement aidQuarantineResult `json:"kill_switch_enforcement"`
}

type aidQuarantineJournalResult struct {
	Result    aidQuarantineResult `json:"result"`
	Delivered bool                `json:"delivered"`
}

type aidQuarantineJournalState struct {
	Version    int                                   `json:"version"`
	Origin     string                                `json:"origin"`
	Enrollment agentquarantine.Enrollment            `json:"enrollment"`
	Results    map[string]aidQuarantineJournalResult `json:"results"`
}

// One installed poller owns this journal. credential must recheck that the
// current credential and origin are bound to the supplied verified enrollment
// before returning the token. The journal also checks the exact device claim.
type aidQuarantineReportJournal struct {
	mu         sync.Mutex
	scope      aidQuarantineReportScope
	files      aidQuarantineReportFiles
	credential func(context.Context, aidQuarantineReportScope) (string, error)
	client     http.Client
}

func newAIDQuarantineReportJournal(scope aidQuarantineReportScope, files aidQuarantineReportFiles, credential func(context.Context, aidQuarantineReportScope) (string, error), client *http.Client) (*aidQuarantineReportJournal, error) {
	if scope.enrollment.TenantID == "" || scope.enrollment.CMID == "" || scope.enrollment.CMID != avcagentid.NormalizeCMID(scope.enrollment.CMID) || credential == nil || client == nil {
		return nil, errors.New("verified quarantine report enrollment and credential are required")
	}
	scope.origin = config.CiscoAIDefenseEndpointOrigin(scope.origin)
	if !validAIDEndpointConfigOrigin(scope.origin) {
		return nil, errors.New("invalid quarantine report origin")
	}
	if !filepath.IsAbs(files.directory) || filepath.Clean(files.directory) != files.directory || files.validateDirectory == nil || files.validateFile == nil {
		return nil, errors.New("installed quarantine report directory and trust checks are required")
	}
	if files.protectFile == nil {
		files.protectFile = safefile.ProtectFile
	}
	sender := &aidQuarantineReportJournal{
		scope: scope, files: files, credential: credential,
		client: http.Client{Transport: client.Transport, Timeout: client.Timeout, CheckRedirect: refuseInspectRedirect},
	}
	if _, err := sender.load(); err != nil {
		return nil, err
	}
	return sender, nil
}

// record keeps the latest outcome for a product and revision. Identical
// observations keep the same result ID, sequence, and original observation time.
func (j *aidQuarantineReportJournal) record(observation aidQuarantineObservation) error {
	if err := observation.validate(j.scope.enrollment.CMID); err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	state, err := j.load()
	if err != nil {
		return err
	}
	sequence := int64(1)
	if current, exists := state.Results[observation.SurfaceID]; exists {
		previous := current.Result
		switch {
		case observation.Revision < previous.Revision:
			return errors.New("quarantine observation has a stale revision")
		case observation.Revision == previous.Revision:
			if observation.Enabled != previous.Enabled {
				return errors.New("quarantine observation conflicts with its revision")
			}
			if observation.Status == previous.Status && maps.Equal(observation.LeverOutcomes, previous.LeverOutcomes) {
				return nil
			}
			if !observation.ObservedAt.After(previous.ObservedAt) {
				return errors.New("changed quarantine outcome must have a newer observation time")
			}
			if previous.Sequence == math.MaxInt64 {
				return errors.New("quarantine report sequence exhausted")
			}
			sequence = previous.Sequence + 1
		}
	} else if len(state.Results) >= aidQuarantineSurfaceLimit {
		return errors.New("quarantine report journal has too many targets")
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return errors.New("could not create quarantine result ID")
	}
	observation.ObservedAt = observation.ObservedAt.UTC()
	state.Results[observation.SurfaceID] = aidQuarantineJournalResult{
		Result: aidQuarantineResult{aidQuarantineObservation: observation, ResultID: id.String(), Sequence: sequence},
	}
	return j.save(state)
}

// flush is called from the bounded poll lifecycle. A failed send or journal
// write leaves observation identity intact for an equivalent retry. One
// request carries the latest pending result for one product.
func (j *aidQuarantineReportJournal) flush(ctx context.Context) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	state, err := j.load()
	if err != nil {
		return err
	}
	var failures []error
	for _, target := range slices.Sorted(maps.Keys(state.Results)) {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		current := state.Results[target]
		if current.Delivered {
			continue
		}
		if err := j.send(ctx, current.Result); err != nil {
			failures = append(failures, err)
			continue
		}
		current.Delivered = true
		state.Results[target] = current
		if err := j.save(state); err != nil {
			return errors.Join(append(failures, err)...)
		}
	}
	return errors.Join(failures...)
}

func (j *aidQuarantineReportJournal) send(ctx context.Context, result aidQuarantineResult) error {
	data, err := json.Marshal(aidQuarantineStatusReport{Type: aidQuarantineReportType, Enforcement: result})
	if err != nil || len(data) > aidQuarantineReportLimit {
		return errors.New("could not encode bounded quarantine status report")
	}
	ctx, cancel := context.WithTimeout(ctx, endpointConfigTimeout)
	defer cancel()
	token, err := j.credential(ctx, j.scope)
	if err != nil {
		return errors.New("quarantine report credential unavailable for the verified enrollment")
	}
	cmid, err := avcagentid.CMIDFromToken(token)
	if err != nil || cmid != j.scope.enrollment.CMID {
		return errors.New("quarantine report credential has a different device binding")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.scope.origin+aidQuarantineStatusPath, bytes.NewReader(data))
	if err != nil {
		return errors.New("could not construct quarantine status request")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")
	resp, err := j.client.Do(req)
	if err != nil {
		return errors.New("quarantine status request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("quarantine status returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (o aidQuarantineObservation) validate(cmid string) error {
	device, _, ok := avcagentid.ParseProductSurfaceID(o.SurfaceID)
	if !ok || device != cmid || o.Revision <= 0 || o.ObservedAt.IsZero() || o.ObservedAt.UTC().Year() < 1 || o.ObservedAt.UTC().Year() > 9999 {
		return errors.New("invalid quarantine observation target, revision or time")
	}
	if !validAIDQuarantineStatus(o.Status) || len(o.LeverOutcomes) > 16 {
		return errors.New("invalid quarantine observation status or lever count")
	}
	for name, outcome := range o.LeverOutcomes {
		if !aidQuarantineLeverName.MatchString(name) || (!validAIDQuarantineStatus(outcome) && outcome != aidQuarantineNotApplicable) ||
			(o.Status == aidQuarantineApplied && outcome != aidQuarantineApplied && outcome != aidQuarantineNotApplicable) {
			return errors.New("invalid quarantine lever outcome")
		}
	}
	return nil
}

func validAIDQuarantineStatus(status string) bool {
	switch status {
	case aidQuarantineApplied, aidQuarantinePartiallyApplied, aidQuarantineFailed, aidQuarantineUnknown:
		return true
	default:
		return false
	}
}

func (j *aidQuarantineReportJournal) load() (aidQuarantineJournalState, error) {
	state := aidQuarantineJournalState{Version: 1, Origin: j.scope.origin, Enrollment: j.scope.enrollment, Results: make(map[string]aidQuarantineJournalResult)}
	if err := j.files.validateDirectory(j.files.directory); err != nil {
		return state, err
	}
	path := filepath.Join(j.files.directory, aidQuarantineJournalName)
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, nil
		}
		return state, err
	}
	if err := j.files.validateFile(path); err != nil {
		return state, err
	}
	data, err := safefile.ReadRegularFileBounded(path, aidQuarantineJournalLimit)
	if err != nil {
		return state, err
	}
	var saved aidQuarantineJournalState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var extra json.RawMessage
	if decoder.Decode(&saved) != nil || decoder.Decode(&extra) != io.EOF || saved.Version != state.Version ||
		saved.Origin != state.Origin || saved.Enrollment != state.Enrollment || saved.Results == nil || len(saved.Results) > aidQuarantineSurfaceLimit {
		return state, errors.New("invalid quarantine report journal or enrollment binding")
	}
	for target, stored := range saved.Results {
		result := stored.Result
		id, err := uuid.Parse(result.ResultID)
		if target != result.SurfaceID || result.validate(j.scope.enrollment.CMID) != nil || err != nil || id == uuid.Nil || result.Sequence <= 0 {
			return state, errors.New("invalid saved quarantine report result")
		}
	}
	return saved, nil
}

func (j *aidQuarantineReportJournal) save(state aidQuarantineJournalState) error {
	if err := j.files.validateDirectory(j.files.directory); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > aidQuarantineJournalLimit {
		return errors.New("could not encode bounded quarantine report journal")
	}
	return configwrite.WriteFileDurablePublished(filepath.Join(j.files.directory, aidQuarantineJournalName), data, 0o600, func(path string) error {
		if err := j.files.protectFile(path); err != nil {
			return err
		}
		return j.files.validateFile(path)
	})
}
