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

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/managed/cloudreg"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// Agent AVC agent IDs under the AI Defense 2.0 contracts.
//
// An AVC agent ID names one installation of one agent product on one device
// (internal/avcagentid). Discovery registers each install it finds; a hook
// request names the agent's executable (hookexec.AgentExecutableHeader),
// which the gateway resolves against those installs only; inspections,
// events and inventory records then carry the same ID.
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
// and the first time each install was discovered. It is its own file, so no
// state file an older release decodes changes.
const avcAgentStateFile = "avc_agent_id_state.json"

// maxAvcAgentFirstSeen bounds the first-seen times kept.
const maxAvcAgentFirstSeen = 256

type avcAgentState struct {
	Version   int               `json:"version"`
	CMID      string            `json:"cmid,omitempty"`
	FirstSeen map[string]string `json:"first_seen,omitempty"`
}

// avcAgentSaves counts the background state saves (tests wait on it).
var avcAgentSaves sync.WaitGroup

// avcAgentFirstSeen maps an AVC agent ID to the RFC3339 time discovery
// first found it; guarded by avcAgentStateMu.
var avcAgentFirstSeen map[string]string

// setAvcAgentPosture applies the gate of a committed config. Turning it
// on loads the state an earlier run kept; turning it off forgets the
// discovered installs.
func setAvcAgentPosture(cfg *config.Config) {
	on := cfg.AIDefense2()
	avcAgentOn.Store(on)
	if !on {
		avcAgents.Replace(nil)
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
	avcAgentFirstSeen = nil
	if path == "" {
		return
	}
	raw, err := safefile.ReadRegularFileBounded(path, 256<<10)
	if err != nil {
		return
	}
	var state avcAgentState
	if json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		return
	}
	avcAgentCMID.Seed(state.CMID)
	for id, at := range state.FirstSeen {
		if len(avcAgentFirstSeen) >= maxAvcAgentFirstSeen {
			break
		}
		if avcagentid.ValidID(id) && len(at) <= 64 {
			if avcAgentFirstSeen == nil {
				avcAgentFirstSeen = make(map[string]string)
			}
			avcAgentFirstSeen[id] = at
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
		avcAgentSaves.Add(1)
		go func() {
			defer avcAgentSaves.Done()
			saveAvcAgentState()
		}()
	}
}

// avcAgentFirstSeenFor returns the first-seen time of each of ids,
// recording now for an ID seen for the first time, and keeps only ids. It
// saves the state when it changed. Called by the discovery cycle only.
func avcAgentFirstSeenFor(ids []string, now string) map[string]string {
	avcAgentStateMu.Lock()
	next := make(map[string]string, len(ids))
	changed := len(ids) != len(avcAgentFirstSeen)
	for _, id := range ids {
		at, ok := avcAgentFirstSeen[id]
		if !ok {
			at, changed = now, true
		}
		if len(next) < maxAvcAgentFirstSeen {
			next[id] = at
		}
	}
	avcAgentFirstSeen = next
	out := make(map[string]string, len(next))
	for id, at := range next {
		out[id] = at
	}
	avcAgentStateMu.Unlock()
	if changed {
		saveAvcAgentState()
	}
	return out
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
	state := avcAgentState{Version: 1, CMID: avcAgentCMID.CMID(), FirstSeen: make(map[string]string, len(avcAgentFirstSeen))}
	for id, at := range avcAgentFirstSeen {
		state.FirstSeen[id] = at
	}
	avcAgentStateMu.Unlock()
	if path == "" {
		return
	}
	raw, err := json.Marshal(state)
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

// withAvcAgentTokens wraps the gateway's credential provider.
func withAvcAgentTokens(provider cloudreg.Provider) cloudreg.Provider {
	if provider == nil {
		return nil
	}
	return avcAgentTokenProvider{Provider: provider}
}

type avcAgentContextKey struct{}

// withAvcAgent resolves the install of an authenticated hook request
// from the executable its hook named. Off the gate, and after a panic, ctx
// is returned as it was.
func withAvcAgent(ctx context.Context, connectorName string, header http.Header) (out context.Context) {
	if ctx == nil || !avcAgentActive() {
		return ctx
	}
	defer func() {
		if r := recover(); r != nil {
			out = ctx
			secureClientUserWarnf("AVC agent ID not resolved after a panic: %v", r)
		}
	}()
	executable := ""
	if header != nil {
		executable = hookexec.AgentExecutableHeaderValue(header.Get(hookexec.AgentExecutableHeader))
	}
	result := avcAgents.Resolve(avcAgentGOOS, canonicalConnectorRulePackKey(connectorName), executable)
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
	return avcAgents.Resolve(avcAgentGOOS, connectorName, ""), true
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
	if resolution == avcagentid.Resolved && avcagentid.ValidID(result.ID) {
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
	"DefenseClawAgentAvcAgentID", "DefenseClawAgentAvcResolution", "DefenseClawAgentClassID",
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
	values := [...]observability.Optional[string]{f.ID, f.Resolution, f.ClassID}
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
		block["agent_class_id"] = classID
	}
	if result.Type != "" {
		block["agent_type"] = string(result.Type)
	}
	return block
}
