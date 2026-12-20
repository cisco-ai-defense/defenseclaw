// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// Agent AVC agent IDs under the AI Defense 2.0 contracts.
//
// An endpoint agent surface names one product on one device. Discovery
// registers product groups, and the authenticated connector selects the
// same group for inspections and runtime events.
//
// Everything here is attribution. It runs only under the AI Defense 2.0
// gate (Secure Client plus ai_defense_generation "2" in env_config.json,
// config.Config.AIDefense2), never refuses, delays or changes a decision,
// and any failure leaves the AVC agent ID fields out and reports the request as
// unresolved. OSS, standalone and Secure Client with AI Defense 1.0 never
// reach it: every entry point returns at once while the gate is off.

// avcAgentOn is the AI Defense 2.0 gate of the committed config, set
// with the identity posture (applyIdentityPosture).
var avcAgentOn atomic.Bool

// avcAgentActive reports whether the AI Defense 2.0 contracts apply.
func avcAgentActive() bool { return avcAgentOn.Load() }

var (
	// avcAgents holds the installs of the latest discovery cycle.
	avcAgents avcagentid.Registry
	// avcAgentCMID holds the device ID of the gateway's own token.
	avcAgentCMID avcagentid.CMIDCache
	// avcAgentGOOS is the platform claims are resolved for; tests
	// replace it.
	avcAgentGOOS = runtime.GOOS
	// avcAgentStatePath is the file the device ID is kept in, so a
	// gateway that starts offline keeps naming installs alike.
	avcAgentStateMu   sync.Mutex
	avcAgentStatePath string
)

// avcAgentStateFile is the gateway state file that keeps the device ID
// and the installs the gateway reported. It is its own file, so no state
// file an older release decodes changes.
const avcAgentStateFile = "avc_agent_id_state.json"

// maxAvcAgentKnown bounds the installs kept in the state.
const (
	maxAvcAgentKnown      = 256
	maxAvcAgentStateBytes = 256 << 10
)

// avcAgentRemovedRetention is how long an install that is no longer found
// stays in the state. Its removal is part of every install snapshot until
// then, so a removal whose first send was lost is sent with the next
// changed snapshot.
const avcAgentRemovedRetention = 7 * 24 * time.Hour

// avcAgentKnown is one install the gateway reported: what is needed to
// report its removal once it is no longer found.
type avcAgentKnown struct {
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen,omitempty"`
	Connector       string `json:"connector,omitempty"`
	Type            string `json:"type,omitempty"`
	DisplayLocation string `json:"display_location,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	// RemovedAt is when a full scan first did not find the install.
	RemovedAt string `json:"removed_at,omitempty"`
}

type avcAgentState struct {
	Version  int                      `json:"version"`
	CMID     string                   `json:"cmid,omitempty"`
	Installs map[string]avcAgentKnown `json:"surfaces,omitempty"`
}

// validAvcAgentKnown bounds an entry read from the state file.
func validAvcAgentKnown(id string, known avcAgentKnown) bool {
	return avcagentid.IsProductSurfaceID(id) && len(known.LastSeen) <= 64 && len(known.FirstSeen) <= 64 && len(known.RemovedAt) <= 64 &&
		len(known.Connector) <= 64 && len(known.Type) <= 32 && len(known.DisplayLocation) <= avcagentid.MaxIDBytes &&
		len(known.Publisher) <= 256
}

// avcAgentSaves counts the background state saves (tests wait on it).
var avcAgentSaves sync.WaitGroup

// avcAgentKnownInstalls are the installs the gateway reported, by AVC agent
// ID; guarded by avcAgentStateMu.
var avcAgentKnownInstalls map[string]avcAgentKnown

// avcAgentsScanned reports that a full scan registered installs under a
// known device ID in this process. Until then the registry is not a full
// picture, so no install is treated as removed.
var avcAgentsScanned atomic.Bool

// setAvcAgentPosture applies the gate of a committed config. Turning it
// on loads the state an earlier run kept; turning it off forgets the
// discovered installs.
func setAvcAgentPosture(cfg *config.Config) {
	on := cfg.AIDefense2()
	avcAgentOn.Store(on)
	if !on {
		clearAvcAgentDiscovery()
		return
	}
	path := ""
	if dataDir := strings.TrimSpace(cfg.DataDir); dataDir != "" {
		path = filepath.Join(dataDir, avcAgentStateFile)
	}
	avcAgentStateMu.Lock()
	defer avcAgentStateMu.Unlock()
	if path == avcAgentStatePath {
		return
	}
	avcAgentStatePath = path
	avcAgentKnownInstalls = nil
	if path == "" {
		return
	}
	raw, err := safefile.ReadRegularFileBounded(path, maxAvcAgentStateBytes)
	if err != nil {
		return
	}
	var state avcAgentState
	if json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		return
	}
	avcAgentCMID.Seed(state.CMID)
	for id, known := range state.Installs {
		if len(avcAgentKnownInstalls) >= maxAvcAgentKnown {
			break
		}
		if validAvcAgentKnown(id, known) {
			if avcAgentKnownInstalls == nil {
				avcAgentKnownInstalls = make(map[string]avcAgentKnown)
			}
			avcAgentKnownInstalls[id] = known
		}
	}
}

// observeAvcAgentToken reads the device ID of a token the gateway's own
// credential provider returned. It decodes a token once, and keeps a new
// device ID in the state file in the background.
func observeAvcAgentToken(token string) {
	if !avcAgentActive() || token == "" {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			secureClientUserWarnf("AVC agent ID's CMID not read after a panic: %v", r)
		}
	}()
	if _, changed := avcAgentCMID.Observe(token); changed {
		avcAgentDiscovery.Lock()
		refreshAvcAgentDiscoveryLocked()
		publish := avcAgentDiscovery.publishPending
		avcAgentDiscovery.publishPending = nil
		avcAgentDiscovery.Unlock()
		avcAgentSaves.Add(1)
		go func() {
			defer avcAgentSaves.Done()
			saveAvcAgentState()
			if publish != nil {
				publish()
			}
		}()
	}
}

// avcAgentInstallStateFor records the installs of a full scan: the
// first-seen time of a new install, and the time a known install stopped
// being found. A removed install is kept for avcAgentRemovedRetention, then
// forgotten; one found again is current again. It returns every install the
// state keeps (current and removed) and saves the state when it changed.
// Called by the discovery cycle only.
func avcAgentInstallStateFor(installs []avcagentid.Install, now time.Time) (map[string]avcAgentKnown, bool) {
	at := now.UTC().Format(time.RFC3339)
	avcAgentStateMu.Lock()
	next := make(map[string]avcAgentKnown, len(installs))
	changed := false
	for _, install := range installs {
		prior, ok := avcAgentKnownInstalls[install.ID]
		if !agentSurfaceInstallationsFit(install.ProductInstallations) {
			if ok && len(next) < maxAvcAgentKnown && !avcAgentTombstoneExpired(prior.RemovedAt, now) {
				next[install.ID] = prior
			}
			continue
		}
		known := avcAgentKnown{
			FirstSeen: prior.FirstSeen, LastSeen: at, Connector: install.Connector, Type: string(install.Type),
			DisplayLocation: install.DisplayLocation, Publisher: install.Publisher,
		}
		if known.FirstSeen == "" {
			known.FirstSeen = at
		}
		if !ok || known != prior {
			changed = true
		}
		if len(next) < maxAvcAgentKnown {
			next[install.ID] = known
		}
	}
	for id, prior := range avcAgentKnownInstalls {
		if _, current := next[id]; current {
			continue
		}
		if prior.RemovedAt == "" {
			prior.RemovedAt = at
			changed = true
		} else if avcAgentTombstoneExpired(prior.RemovedAt, now) {
			changed = true
			continue
		}
		if len(next) >= maxAvcAgentKnown {
			changed = true
			continue
		}
		next[id] = prior
	}
	avcAgentKnownInstalls = next
	out := make(map[string]avcAgentKnown, len(next))
	for id, known := range next {
		out[id] = known
	}
	avcAgentStateMu.Unlock()
	return out, changed
}

func avcAgentTombstoneExpired(removedAt string, now time.Time) bool {
	if removedAt == "" {
		return false
	}
	removed, err := time.Parse(time.RFC3339, removedAt)
	return err != nil || now.Sub(removed) >= avcAgentRemovedRetention
}

// avcAgentSaveMu serializes state saves, so a save that read older state
// never writes over a newer one.
var avcAgentSaveMu sync.Mutex

// saveAvcAgentState writes the device ID and first-seen times; a
// failure is logged and changes nothing else.
func saveAvcAgentState() {
	avcAgentSaveMu.Lock()
	defer avcAgentSaveMu.Unlock()
	avcAgentStateMu.Lock()
	path := avcAgentStatePath
	state := avcAgentState{Version: 1, CMID: avcAgentCMID.CMID(), Installs: make(map[string]avcAgentKnown, len(avcAgentKnownInstalls))}
	for id, known := range avcAgentKnownInstalls {
		state.Installs[id] = known
	}
	avcAgentStateMu.Unlock()
	if path == "" {
		return
	}
	raw, err := json.Marshal(state)
	if err == nil && len(raw) > maxAvcAgentStateBytes {
		err = fmt.Errorf("agent surface state exceeds %d bytes", maxAvcAgentStateBytes)
	}
	if err == nil {
		err = safefile.Write(path, raw)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[avc-agent-id] state not saved: %v\n", err)
	}
}

// avcAgentTokenProvider passes the tokens of the gateway's credential
// provider to observeAvcAgentToken. It changes no token and no error.
type avcAgentTokenProvider struct {
	cloudreg.Provider
}

func (p avcAgentTokenProvider) Token(ctx context.Context) (string, error) {
	token, err := p.Provider.Token(ctx)
	if err == nil {
		observeAvcAgentToken(token)
	}
	return token, err
}

func (p avcAgentTokenProvider) TokenAfterInvalidation(ctx context.Context, operationTimeout time.Duration) (string, error) {
	provider, ok := p.Provider.(cloudreg.InvalidationTokenProvider)
	if !ok {
		if operationTimeout <= 0 {
			return p.Token(ctx)
		}
		fetchCtx, cancel := context.WithTimeout(ctx, operationTimeout)
		defer cancel()
		return p.Token(fetchCtx)
	}
	token, err := provider.TokenAfterInvalidation(ctx, operationTimeout)
	if err == nil {
		observeAvcAgentToken(token)
	}
	return token, err
}

// withAvcAgentTokens wraps the gateway's credential provider.
func withAvcAgentTokens(provider cloudreg.Provider) cloudreg.Provider {
	if provider == nil {
		return nil
	}
	return avcAgentTokenProvider{Provider: provider}
}

type avcAgentContextKey struct{}

// withAvcAgent resolves an authenticated hook request's product. Off the gate, and after a panic, ctx
// is returned as it was.
func withAvcAgent(ctx context.Context, connectorName string, _ http.Header) (out context.Context) {
	if ctx == nil || !avcAgentActive() {
		return ctx
	}
	defer func() {
		if r := recover(); r != nil {
			out = ctx
			secureClientUserWarnf("AVC agent ID not resolved after a panic: %v", r)
		}
	}()
	result := resolveProductSurface(connectorName)
	return context.WithValue(ctx, avcAgentContextKey{}, result)
}

// avcAgentForRequest is the install resolution of the request on ctx:
// the one its hook resolved, else the connector's only install when gateway
// authentication names the connector. ok is false off the gate and for a
// request with no connector.
func avcAgentForRequest(ctx context.Context) (result avcagentid.Result, ok bool) {
	if ctx == nil || !avcAgentActive() {
		return avcagentid.Result{}, false
	}
	if result, ok := ctx.Value(avcAgentContextKey{}).(avcagentid.Result); ok {
		return result, true
	}
	defer func() {
		if r := recover(); r != nil {
			result, ok = avcagentid.Result{}, false
		}
	}()
	connectorName := managedInspectConnector(ctx)
	if connectorName == "" {
		return avcagentid.Result{}, false
	}
	return resolveProductSurface(connectorName), true
}

func resolveProductSurface(connector string) avcagentid.Result {
	connector = canonicalSurfaceConnector(connector)
	id := avcagentid.ProductSurfaceID(avcAgentCMID.CMID(), connector)
	if id != "" && avcAgents.Resolve(avcAgentGOOS, connector, "").ID == id {
		return avcagentid.Result{Resolution: avcagentid.Resolved, ID: id, ClassID: avcagentid.ProductKey(connector)}
	}
	return avcagentid.Result{Resolution: avcagentid.Unresolved}
}

// managedInspectConnector is the connector gateway authentication or a typed
// hook adapter established for the request, or "" when there is none or the
// hook and inspect contexts name different ones. A connector a request body
// asserts never counts.
func managedInspectConnector(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	hookConnector := authenticatedHookConnector(ctx)
	inspectConnector := authenticatedInspectConnector(ctx)
	if hookConnector != "" && inspectConnector != "" && hookConnector != inspectConnector {
		return ""
	}
	if hookConnector != "" {
		return hookConnector
	}
	return inspectConnector
}

// avcAgentFields are the AVC agent ID attributes of one runtime record.
type avcAgentFields struct {
	ID, Resolution, ClassID observability.Optional[string]
}

// avcAgentFieldsFor is the AVC agent ID attributes of the request on ctx;
// all absent off the gate and for a request with no connector.
func avcAgentFieldsFor(ctx context.Context) avcAgentFields {
	result, ok := avcAgentForRequest(ctx)
	if !ok {
		return avcAgentFields{}
	}
	return avcAgentFieldsOf(result)
}

func avcAgentFieldsOf(result avcagentid.Result) avcAgentFields {
	resolution := result.Resolution
	if resolution == "" {
		resolution = avcagentid.Unresolved
	}
	fields := avcAgentFields{Resolution: observability.Present(string(resolution))}
	if resolution == avcagentid.Resolved && avcagentid.IsProductSurfaceID(result.ID) {
		fields.ID = observability.Present(result.ID)
	} else if resolution == avcagentid.Resolved {
		fields.Resolution = observability.Present(string(avcagentid.Unresolved))
	}
	if result.ClassID != "" {
		fields.ClassID = observability.Present(result.ClassID)
	}
	return fields
}

// avcAgentFieldNames are the generated builder input fields of the
// AVC agent ID attributes; every family that carries them names them alike.
var avcAgentFieldNames = [...]string{
	"DefenseClawAgentSurfaceID", "DefenseClawAgentAvcResolution", "AgentSurfaceID", "ProjectName",
}

var avcAgentFieldIndex sync.Map // reflect.Type -> [len(avcAgentFieldNames)]int

// applyTo sets the AVC agent ID attributes on a generated builder input (a
// pointer to an observability.*Input struct). A family without them is
// skipped, as is a field the emitter set itself. With nothing present it
// changes nothing, so a record off the gate keeps its bytes.
func (f avcAgentFields) applyTo(input any) {
	if !f.Resolution.IsPresent() {
		return
	}
	value := reflect.ValueOf(input)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return
	}
	target := value.Elem()
	t := target.Type()
	var indexes [len(avcAgentFieldNames)]int
	if cached, ok := avcAgentFieldIndex.Load(t); ok {
		indexes = cached.([len(avcAgentFieldNames)]int)
	} else {
		for i, name := range avcAgentFieldNames {
			indexes[i] = -1
			if field, ok := t.FieldByName(name); ok && len(field.Index) == 1 {
				indexes[i] = field.Index[0]
			}
		}
		avcAgentFieldIndex.Store(t, indexes)
	}
	values := [...]observability.Optional[string]{f.ID, f.Resolution, f.ID, f.ClassID}
	for i, index := range indexes {
		if index < 0 || !values[i].IsPresent() {
			continue
		}
		field := target.Field(index)
		if !field.CanSet() || field.Type() != reflect.TypeOf(values[i]) {
			continue
		}
		if current, ok := field.Interface().(observability.Optional[string]); ok && current.IsPresent() {
			continue
		}
		field.Set(reflect.ValueOf(values[i]))
	}
}

// avcAgentInspectBlock is the dc_metadata.agent block of a defense_claw
// inspection: the AVC agent ID (resolved only), the class, the form factor
// and the resolution. nil off the gate and for a request with no
// connector. The user block stays separate.
func avcAgentInspectBlock(ctx context.Context) (block map[string]interface{}) {
	defer func() {
		if r := recover(); r != nil {
			block = nil
			secureClientUserWarnf("inspection sent without its agent after a panic: %v", r)
		}
	}()
	result, ok := avcAgentForRequest(ctx)
	if !ok {
		return nil
	}
	fields := avcAgentFieldsOf(result)
	resolution, _ := fields.Resolution.Get()
	block = map[string]interface{}{"agent_id_resolution": resolution}
	if id, present := fields.ID.Get(); present {
		block["agent_id"] = id
	}
	if classID, present := fields.ClassID.Get(); present {
		block["product_key"] = classID
	}
	if result.Type != "" {
		block["agent_type"] = string(result.Type)
	}
	return block
}
