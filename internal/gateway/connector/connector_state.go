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

package connector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
)

const activeConnectorFile = "active_connector.json"
const hookContractLockFile = "hook_contract_lock.json"
const agentSelectionFile = "agent_selection.json"

const (
	agentSelectionSchemaVersion  = 1
	agentSelectionMaxBytes       = 64 << 10
	activeConnectorStateMaxBytes = 64 << 10
	hookContractLockMaxBytes     = 2 << 20
	hookRuntimeEvidenceMaxBytes  = 64 << 10
	agentSelectionMaxLifetime    = 15 * time.Minute
	agentSelectionClockSkew      = 5 * time.Minute
	// managedHookContractLockMaxBytes is kept in lock-step with
	// hookContractLockMaxBytes so the managed save path and the registration
	// verification path agree on the maximum acceptable lock-file size. A
	// larger managed cap would write records the base verifier permanently
	// rejects.
	managedHookContractLockMaxBytes    int64 = hookContractLockMaxBytes
	managedHookRuntimeArtifactMaxBytes int64 = 4 << 20
	managedProtectedArtifactMaxBytes   int64 = 1 << 30
)

type agentSelectionReceipt struct {
	SchemaVersion int                               `json:"schema_version"`
	UpdatedAt     string                            `json:"updated_at"`
	Selections    map[string]agentSelectionEvidence `json:"selections"`
}

type agentSelectionEvidence struct {
	Connector         string `json:"connector"`
	Source            string `json:"source"`
	Executable        string `json:"executable"`
	RawVersion        string `json:"raw_version"`
	NormalizedVersion string `json:"normalized_version"`
	SHA256            string `json:"sha256"`
	SelectedAt        string `json:"selected_at"`
	ExpiresAt         string `json:"expires_at"`
}

// hookContractLockVersion 2 separates artifacts that have one physical copy
// per data directory from connector-owned registration artifacts.  Version 1
// repeated the shared inspect-script hashes in every connector entry, which
// could make a mixed installation impossible to validate when a selected
// connector rendered different bytes into those shared paths.
const hookContractLockVersion = 2

var activeConnectorStateMu sync.Mutex

// activeConnectorStateVersion is the schema version written by
// SaveActiveConnectors. Version 2 introduced the multi-connector "names"
// set. Version 3 adds connector-scoped inactive tombstones so a running hook
// guard can distinguish intentional teardown from missing/corrupt state
// without suppressing unrelated connectors. Version-less / "name"-only files
// are the legacy pre-v2 layout that LoadActiveConnectors migrates on read.
const activeConnectorStateVersion = 3

// connectorState is the on-disk shape of active_connector.json.
//
// Names is the canonical active-connector set (v2+). Name is retained as a
// mirror of the primary (Names[0]) and is still WRITTEN so cross-language and
// older readers keep working — notably the Python boot drift detector
// (cli/defenseclaw/bootstrap.py::_running_connector_name reads "name") and any
// pre-v2 gateway binary that only understands the single "name" field. On
// read, Names wins; a legacy file with only "name" is surfaced as a
// one-element set.
type connectorState struct {
	Version       int      `json:"version,omitempty"`
	Names         []string `json:"names,omitempty"`
	InactiveNames []string `json:"inactive_names,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
	Name          string   `json:"name,omitempty"`
}

// ActiveConnectorStateSnapshot is an opaque, byte-exact rollback point for
// active_connector.json. Multi-connector boot captures it before installing
// any connector so an active-roster publication error cannot strand a newer
// roster after a late durability failure.
type ActiveConnectorStateSnapshot struct {
	state exactConnectorStateFileSnapshot
}

// HookContractLockSnapshot is an opaque, byte-exact rollback point for the
// complete hook_contract_lock.json document. Restoring the whole document
// preserves unrelated connector entries and shared digests exactly.
type HookContractLockSnapshot struct {
	state exactConnectorStateFileSnapshot
}

type exactConnectorStateFileSnapshot struct {
	dataDir  string
	filename string
	maxBytes int64
	existed  bool
	body     []byte
}

// CaptureActiveConnectorStateSnapshot records the exact active/inactive roster
// bytes without creating or modifying the persistent advisory lock file.
func CaptureActiveConnectorStateSnapshot(dataDir string) (*ActiveConnectorStateSnapshot, error) {
	state, err := captureExactConnectorStateFile(dataDir, activeConnectorFile, activeConnectorStateMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("capture active connector state: %w", err)
	}
	return &ActiveConnectorStateSnapshot{state: state}, nil
}

// Restore restores the exact active/inactive roster captured before setup.
func (s *ActiveConnectorStateSnapshot) Restore() error {
	if s == nil {
		return nil
	}
	path := filepath.Join(s.state.dataDir, s.state.filename)
	return restoreExactConnectorStateFile(s.state, func(fn func() error) error {
		return withActiveConnectorStateLock(path, fn)
	})
}

// CaptureHookContractLockSnapshot records the complete lock document before a
// multi-connector setup transaction publishes any per-connector evidence.
func CaptureHookContractLockSnapshot(dataDir string) (*HookContractLockSnapshot, error) {
	state, err := captureExactConnectorStateFile(dataDir, hookContractLockFile, hookContractLockMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("capture hook contract lock: %w", err)
	}
	return &HookContractLockSnapshot{state: state}, nil
}

// Restore restores the exact pre-transaction lock bytes (or exact absence).
func (s *HookContractLockSnapshot) Restore() error {
	if s == nil {
		return nil
	}
	path := filepath.Join(s.state.dataDir, s.state.filename)
	return restoreExactConnectorStateFile(s.state, func(fn func() error) error {
		return withFileLock(path, fn)
	})
}

// RawEntry returns one unfiltered entry from the captured lock bytes. Unlike
// LoadHookContractLockEntry, it deliberately does not honor a newer protected
// Codex setup receipt: a rollback must retain the old entry as authority while
// the repair transaction is in flight. Normal runtime/setup reads keep using
// LoadHookContractLockEntry and its intentional superseding-receipt behavior.
func (s *HookContractLockSnapshot) RawEntry(connectorName string) HookContractLockEntry {
	if s == nil || !s.state.existed || len(s.state.body) == 0 {
		return HookContractLockEntry{}
	}
	var lock hookContractLock
	if err := json.Unmarshal(s.state.body, &lock); err != nil ||
		lock.Version < 1 || lock.Version > hookContractLockVersion ||
		lock.Connectors == nil {
		return HookContractLockEntry{}
	}
	return lock.Connectors[normalizeConnectorName(connectorName)]
}

func captureExactConnectorStateFile(dataDir, filename string, maxBytes int64) (exactConnectorStateFileSnapshot, error) {
	if strings.TrimSpace(dataDir) == "" || !filepath.IsAbs(dataDir) {
		return exactConnectorStateFileSnapshot{}, errors.New("connector state snapshot requires an absolute data directory")
	}
	body, existed, err := readRequiredStablePrivateStateFile(dataDir, filename, maxBytes)
	if err != nil {
		return exactConnectorStateFileSnapshot{}, err
	}
	return exactConnectorStateFileSnapshot{
		dataDir:  dataDir,
		filename: filename,
		maxBytes: maxBytes,
		existed:  existed,
		body:     append([]byte(nil), body...),
	}, nil
}

func restoreExactConnectorStateFile(
	snapshot exactConnectorStateFileSnapshot,
	withLock func(func() error) error,
) error {
	current, exists, currentErr := readRequiredStablePrivateStateFile(
		snapshot.dataDir,
		snapshot.filename,
		snapshot.maxBytes,
	)
	if currentErr == nil && exists == snapshot.existed && (!exists || bytes.Equal(current, snapshot.body)) {
		// A failed atomic publication normally leaves the old file untouched.
		// Avoid acquiring a now-unsafe advisory lock when the canonical state is
		// already byte-identical to the rollback point.
		return nil
	}

	path := filepath.Join(snapshot.dataDir, snapshot.filename)
	return withLock(func() error {
		if !snapshot.existed {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
		return atomicWriteFile(path, snapshot.body, 0o600)
	})
}

type hookContractLock struct {
	Version                 int                              `json:"version"`
	UpdatedAt               string                           `json:"updated_at"`
	SharedHookScriptDigests map[string]string                `json:"shared_hook_script_digests,omitempty"`
	Connectors              map[string]HookContractLockEntry `json:"connectors"`
}

// HookContractLockEntry is the persisted reproduction record for the hook
// surface that setup actually installed. It intentionally stores raw and
// normalized agent versions, the resolved contract, and hook script digests so
// doctor/setup can detect "the agent binary changed underneath us" instead of
// silently applying stale capabilities to a new upstream hook protocol.
type HookContractLockEntry struct {
	Connector              string                   `json:"connector"`
	RawAgentVersion        string                   `json:"raw_agent_version,omitempty"`
	NormalizedAgentVersion string                   `json:"normalized_agent_version,omitempty"`
	AgentExecutable        string                   `json:"agent_executable,omitempty"`
	AgentExecutableSource  string                   `json:"agent_executable_source,omitempty"`
	AgentExecutableSHA256  string                   `json:"agent_executable_sha256,omitempty"`
	ContractID             string                   `json:"contract_id,omitempty"`
	CompatibilityStatus    string                   `json:"compatibility_status,omitempty"`
	CompatibilityReason    string                   `json:"compatibility_reason,omitempty"`
	HookScriptVersion      string                   `json:"hook_script_version,omitempty"`
	HookScriptDigests      map[string]string        `json:"hook_script_digests,omitempty"`
	Locations              ConnectorLocations       `json:"locations,omitempty"`
	DefenseClawVersion     string                   `json:"defenseclaw_version,omitempty"`
	HookFailMode           string                   `json:"hook_fail_mode,omitempty"`
	RegistrationPosture    *HookRegistrationPosture `json:"registration_posture,omitempty"`
	// ManagedGatewayServiceName binds a Windows managed publication to the
	// exact SCM gateway identity that owns its runtime. It contains no token
	// material and remains stable across ordinary Guardian reconciles, while a
	// different certification/production scope necessarily changes it.
	ManagedGatewayServiceName string `json:"managed_gateway_service_name,omitempty"`
	UpdatedAt                 string `json:"updated_at"`
}

// HookRegistrationPosture is the non-secret subset of SetupOpts that can
// change where or how a connector registers its hooks. Persisting it beside
// the hook contract gives multi-connector publication rollback an exact prior
// semantic input without retaining runtime bearer tokens or stale endpoints.
type HookRegistrationPosture struct {
	CodexOtelEnvironment string `json:"codex_otel_environment,omitempty"`
	// These fields identify a prior native review registration without storing
	// executable shell text or authorizing its replay from the lock file.
	CodexNativeReviewTeamID        string `json:"codex_native_review_team_id,omitempty"`
	CodexNativeReviewCommandSHA256 string `json:"codex_native_review_command_sha256,omitempty"`

	ConfigHome            string `json:"config_home,omitempty"`
	ManagedEnterprise     bool   `json:"managed_enterprise,omitempty"`
	WorkspaceDir          string `json:"workspace_dir,omitempty"`
	GuardrailMode         string `json:"guardrail_mode"`
	HILTEnabled           bool   `json:"hilt_enabled"`
	InstallCodeGuard      bool   `json:"install_code_guard,omitempty"`
	HookExecutable        string `json:"hook_executable,omitempty"`
	CodexEnforcement      bool   `json:"codex_enforcement,omitempty"`
	ClaudeCodeEnforcement bool   `json:"claudecode_enforcement,omitempty"`
	// HookSocket and HookSocketServiceUID record the standalone unix hook
	// socket transport the hooks were rendered with (see
	// managedPluginHookSocket). Both are empty for the TCP transport, so
	// locks written by per-user, Secure Client and Windows installs are
	// unchanged. HookTransportDrifted compares them with the configured
	// transport.
	HookSocket           string `json:"hook_socket,omitempty"`
	HookSocketServiceUID int    `json:"hook_socket_service_uid,omitempty"`
	// HookCredentialBinding records which per-user credentials the hooks
	// were rendered with: the bound identity and a truncated digest of the
	// credentials (see hookCredentialBinding). Empty for every install that
	// does not bind credentials to a user. HookCredentialDrifted compares
	// it with the configured credentials.
	HookCredentialBinding string `json:"hook_credential_binding,omitempty"`
	// ForeignHookGuard records the administrator-owned hook binary the
	// standalone Hermes shell hook was rendered to run for the foreign-hook
	// guard (see shellHookForeignGuardBinary). Empty for every other hook
	// and install. HookForeignGuardDrifted compares it with the configured
	// guard.
	ForeignHookGuard string `json:"foreign_hook_guard,omitempty"`
}

// LoadActiveConnector reads the previously active connector name from
// <dataDir>/active_connector.json. Returns "" if the file does not
// exist or is unreadable.
func LoadActiveConnector(dataDir string) string {
	names := LoadActiveConnectors(dataDir)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// LoadActiveConnectors reads the full active-connector set from
// <dataDir>/active_connector.json. Returns nil if the file is absent or
// unreadable. A v2+ file is read from "names"; a legacy ("name"-only) file is
// migrated on read into a one-element set so the next SaveActiveConnectors
// rewrites it in the current form.
func LoadActiveConnectors(dataDir string) []string {
	names, _, err := ReadActiveConnectorState(dataDir)
	if err != nil {
		return nil
	}
	return names
}

// LoadProtectedActiveConnectors returns the exact authoritative active roster
// required before destructive lock-only registration recovery. Legacy,
// missing, malformed, redirected, insufficiently protected, or non-canonical
// state is not teardown authority and fails closed.
func LoadProtectedActiveConnectors(dataDir string) ([]string, error) {
	body, exists, err := readRequiredStablePrivateStateFile(
		dataDir,
		activeConnectorFile,
		activeConnectorStateMaxBytes,
	)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, errors.New("protected active connector state is missing")
	}
	var state connectorState
	if err := json.Unmarshal(body, &state); err != nil {
		return nil, fmt.Errorf("decode protected active connector state: %w", err)
	}
	if state.Version < 2 || state.Version > activeConnectorStateVersion {
		return nil, fmt.Errorf("unsupported protected active connector state version %d", state.Version)
	}
	if strings.TrimSpace(state.UpdatedAt) != state.UpdatedAt || state.UpdatedAt == "" {
		return nil, errors.New("protected active connector state has no canonical freshness timestamp")
	}
	if _, err := time.Parse(time.RFC3339, state.UpdatedAt); err != nil {
		return nil, fmt.Errorf("parse protected active connector state freshness: %w", err)
	}
	names, err := canonicalProtectedConnectorNames("active", state.Names)
	if err != nil {
		return nil, err
	}
	inactive, err := canonicalProtectedConnectorNames("inactive", state.InactiveNames)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		if state.Name != "" {
			return nil, errors.New("protected active connector state has a primary name without an active roster")
		}
	} else if state.Name != names[0] {
		return nil, errors.New("protected active connector state primary name does not match its canonical roster")
	}
	for _, name := range names {
		if containsConnectorName(inactive, name) {
			return nil, fmt.Errorf("protected active connector state names %q as both active and inactive", name)
		}
	}
	return names, nil
}

func canonicalProtectedConnectorNames(field string, rawNames []string) ([]string, error) {
	names := make([]string, len(rawNames))
	for i, rawName := range rawNames {
		name := normalizeConnectorName(rawName)
		if name == "" || name != rawName {
			return nil, fmt.Errorf("protected active connector state has non-canonical %s name %q", field, rawName)
		}
		if i > 0 && names[i-1] >= name {
			return nil, fmt.Errorf("protected active connector state has unsorted or duplicate %s name %q", field, rawName)
		}
		names[i] = name
	}
	return names, nil
}

// ReadActiveConnectorState reads the active connector set without collapsing
// an explicitly empty state file into the same result as a missing or corrupt
// file. Callers that need teardown intent must use ConnectorExplicitlyInactive;
// an empty active set alone never suppresses a connector guard.
func ReadActiveConnectorState(dataDir string) (names []string, exists bool, err error) {
	data, err := readConnectorStateFile(filepath.Join(dataDir, activeConnectorFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var state connectorState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, true, err
	}
	if len(state.Names) > 0 {
		return normalizeConnectorSet(state.Names), true, nil
	}
	if trimmed := strings.TrimSpace(state.Name); trimmed != "" {
		return []string{trimmed}, true, nil
	}
	return nil, true, nil
}

// ConnectorExplicitlyInactive reports whether name has a connector-scoped
// inactive tombstone. Missing, corrupt, legacy, and merely empty state are not
// treated as intentional teardown: the hook guard continues to heal in those
// cases. An explicit active entry wins over a stale inactive entry.
func ConnectorExplicitlyInactive(dataDir, name string) bool {
	data, err := readConnectorStateFile(filepath.Join(dataDir, activeConnectorFile))
	if err != nil {
		return false
	}
	var state connectorState
	if err := json.Unmarshal(data, &state); err != nil {
		return false
	}
	want := strings.TrimSpace(name)
	for _, active := range activeNamesFromState(state) {
		if strings.EqualFold(strings.TrimSpace(active), strings.TrimSpace(name)) {
			return false
		}
	}
	for _, inactive := range state.InactiveNames {
		if strings.EqualFold(strings.TrimSpace(inactive), want) {
			return true
		}
	}
	return false
}

// SaveActiveConnector persists a single active connector. It is a backward-
// compatible shim over SaveActiveConnectors so existing callers (and the
// single-connector boot path) keep their exact contract.
func SaveActiveConnector(dataDir, name string) error {
	return SaveActiveConnectors(dataDir, []string{name})
}

// SaveActiveConnectors persists the active-connector set to
// <dataDir>/active_connector.json so the next sidecar boot can detect added
// or removed connectors and reconcile teardown. Names are trimmed, de-duped,
// and sorted for a stable representation. Existing inactive tombstones are
// preserved unless names explicitly reactivates that connector. The primary
// (Names[0]) is mirrored into the legacy "name" field for cross-language/older
// readers.
func SaveActiveConnectors(dataDir string, names []string) error {
	path := filepath.Join(dataDir, activeConnectorFile)
	return withActiveConnectorStateLock(path, func() error {
		set := normalizeConnectorSet(names)
		inactive := loadInactiveConnectorNames(path)
		inactive = withoutConnectorNames(inactive, set)
		return writeConnectorState(path, set, inactive)
	})
}

// MarkConnectorInactive atomically revokes one connector's runtime ownership
// before its agent configuration is removed. The returned restore function
// reinstates the exact previous bytes when no concurrent writer intervened;
// otherwise it merges the rollback into the newer state. This lets teardown
// proceed through recoverable state corruption while still rolling back only
// its ownership change if connector cleanup fails.
func MarkConnectorInactive(dataDir, name string) (restore func() error, err error) {
	path := filepath.Join(dataDir, activeConnectorFile)
	var original, marked []byte
	var existed, originalValid, originallyActive, originallyInactive bool
	want := strings.TrimSpace(name)
	err = withActiveConnectorStateLock(path, func() error {
		var readErr error
		original, readErr = readConnectorStateFile(path)
		existed = true
		if readErr != nil {
			if !os.IsNotExist(readErr) {
				return readErr
			}
			existed = false
			original = nil
		}

		var state connectorState
		if existed {
			if json.Unmarshal(original, &state) == nil {
				originalValid = true
				originallyActive = containsConnectorName(activeNamesFromState(state), want)
				originallyInactive = containsConnectorName(state.InactiveNames, want)
			} else {
				state = connectorState{}
			}
		}
		// Corrupt JSON is recoverable here: teardown writes a valid,
		// connector-scoped tombstone and the restore closure retains the exact
		// original bytes if subsequent agent cleanup fails before another
		// runtime-state writer commits newer information.
		active := withoutConnectorNames(activeNamesFromState(state), []string{want})
		inactive := append(append([]string(nil), state.InactiveNames...), want)
		var marshalErr error
		marked, marshalErr = marshalConnectorState(active, inactive)
		if marshalErr != nil {
			return marshalErr
		}
		return atomicWriteFile(path, marked, 0o600)
	})
	if err != nil {
		return nil, err
	}

	return func() error {
		return withActiveConnectorStateLock(path, func() error {
			current, readErr := readConnectorStateFile(path)
			if readErr != nil && !os.IsNotExist(readErr) {
				return readErr
			}
			// No writer touched the state after MarkConnectorInactive. Restore
			// the exact previous representation, including corrupt legacy bytes.
			if readErr == nil && bytes.Equal(current, marked) {
				if !existed {
					return removeActiveConnectorStateFile(path)
				}
				return atomicWriteFile(path, original, 0o600)
			}

			// A concurrent state writer committed newer information. Preserve it
			// while undoing only this teardown's ownership change.
			var state connectorState
			if readErr == nil {
				if err := json.Unmarshal(current, &state); err != nil {
					return err
				}
			}
			active := activeNamesFromState(state)
			inactive := withoutConnectorNames(state.InactiveNames, []string{want})
			if originalValid && originallyActive && !containsConnectorName(active, want) {
				active = append(active, want)
			}
			if originalValid && originallyInactive && !containsConnectorName(inactive, want) {
				inactive = append(inactive, want)
			}
			if !existed && len(active) == 0 && len(inactive) == 0 {
				return removeActiveConnectorStateFile(path)
			}
			return writeConnectorState(path, active, inactive)
		})
	}, nil
}

// A connector state file is published by atomic replacement. On Windows the
// publisher keeps its renamed handle for a short validation step, and another
// process (an indexer or antivirus scan) can hold the file briefly too, so a
// reader waits a bounded time for such a lock before it reports the error
// (rel-1-0-3 GAP-0300).
const (
	connectorStateReadAttempts   = 10
	connectorStateReadRetryDelay = 100 * time.Millisecond
)

// connectorStateReadSleep is the wait between attempts; tests replace it.
var connectorStateReadSleep = time.Sleep

func openConnectorStateFileWithRetry(path string) (*os.File, error) {
	for attempt := 1; ; attempt++ {
		file, err := openConnectorStateFile(path)
		if err == nil || !connectorStateFileBusy(err) || attempt >= connectorStateReadAttempts {
			return file, err
		}
		connectorStateReadSleep(connectorStateReadRetryDelay)
	}
}

// readConnectorStateFile is os.ReadFile with the sharing and bounded lock wait
// of openConnectorStateFileWithRetry. The hook runtime files (the .hookcfg
// sidecars, the hook contract lock and the hook scripts) are read the same
// way: a fail-mode change publishes them while the gateway hook guard and
// running hooks read them (rel-1-0-4 GAP-0584).
func readConnectorStateFile(path string) ([]byte, error) {
	file, err := openConnectorStateFileWithRetry(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(file)
}

func loadInactiveConnectorNames(path string) []string {
	data, err := readConnectorStateFile(path)
	if err != nil {
		return nil
	}
	var state connectorState
	if json.Unmarshal(data, &state) != nil {
		return nil
	}
	return normalizeConnectorSet(state.InactiveNames)
}

func writeConnectorState(path string, active, inactive []string) error {
	data, err := marshalConnectorState(active, inactive)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, data, 0o600)
}

func marshalConnectorState(active, inactive []string) ([]byte, error) {
	state := connectorState{
		Version:       activeConnectorStateVersion,
		Names:         normalizeConnectorSet(active),
		InactiveNames: normalizeConnectorSet(inactive),
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if len(state.Names) > 0 {
		state.Name = state.Names[0]
	}
	return json.Marshal(state)
}

func containsConnectorName(names []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, candidate := range names {
		if strings.EqualFold(strings.TrimSpace(candidate), want) {
			return true
		}
	}
	return false
}

func withoutConnectorNames(names, removed []string) []string {
	out := make([]string, 0, len(names))
	for _, candidate := range names {
		if !containsConnectorName(removed, candidate) {
			out = append(out, candidate)
		}
	}
	return normalizeConnectorSet(out)
}

func activeNamesFromState(state connectorState) []string {
	if len(state.Names) > 0 {
		return normalizeConnectorSet(state.Names)
	}
	if trimmed := strings.TrimSpace(state.Name); trimmed != "" {
		return []string{trimmed}
	}
	return nil
}

// normalizeConnectorSet trims, drops empties, de-dupes, and sorts connector
// names into a stable set. Case is preserved to keep the singular
// save/load round-trip contract unchanged.
func normalizeConnectorSet(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ClearActiveConnector removes the state file (used on full teardown
// when guardrails are disabled).
func ClearActiveConnector(dataDir string) {
	_ = RemoveActiveConnectorState(dataDir)
}

// RemoveActiveConnectorState removes the runtime ownership marker and reports
// filesystem failures. ClearActiveConnector retains its historical best-effort
// signature; teardown rollback uses this strict variant so it never silently
// leaves an explicit inactive marker after connector removal failed.
func RemoveActiveConnectorState(dataDir string) error {
	path := filepath.Join(dataDir, activeConnectorFile)
	return withActiveConnectorStateLock(path, func() error {
		return removeActiveConnectorStateFile(path)
	})
}

func withActiveConnectorStateLock(path string, fn func() error) error {
	activeConnectorStateMu.Lock()
	defer activeConnectorStateMu.Unlock()
	// Use a persistent owned lock inode. Removing an advisory lock file on
	// release can split waiters across different inodes and defeat mutual
	// exclusion; withOwnedFileLock also validates ownership and link safety.
	return withOwnedFileLock(path+".lock", fn)
}

func removeActiveConnectorStateFile(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func LoadHookContractLockEntry(dataDir, connectorName string) HookContractLockEntry {
	lock := loadHookContractLock(dataDir)
	if lock.Connectors == nil {
		return HookContractLockEntry{}
	}
	connectorName = normalizeConnectorName(connectorName)
	entry := lock.Connectors[connectorName]
	if protectedSetupSelectionConnectorForOS(connectorName, runtime.GOOS) {
		if _, ok := supersedingProtectedSetupSelection(dataDir, connectorName, entry); ok {
			// An explicit setup action selected and protected newer executable
			// evidence. Treat the previous lock as absent for this one repair so
			// the normal compatibility-drift gate does not block the operation
			// whose purpose is to refresh that lock. The old bytes remain on disk
			// until Setup succeeds and SaveFreshHookContractLockEntry atomically
			// replaces only the selected connector entry.
			return HookContractLockEntry{}
		}
	}
	return entry
}

// LoadProtectedHookContractLockEntries returns the complete validated lock
// roster from the private runtime-state file. Callers use this only for
// reconciliation: a lock-only connector must never be silently ignored when
// the active roster no longer names it. Unlike loadHookContractLock, this
// reader fails closed on malformed, redirected, or insufficiently protected
// state instead of converting it to an empty document.
func LoadProtectedHookContractLockEntries(dataDir string) (map[string]HookContractLockEntry, error) {
	body, exists, err := readRequiredStablePrivateStateFile(
		dataDir,
		hookContractLockFile,
		hookContractLockMaxBytes,
	)
	if err != nil {
		return nil, err
	}
	if !exists {
		return map[string]HookContractLockEntry{}, nil
	}
	var lock hookContractLock
	if err := json.Unmarshal(body, &lock); err != nil {
		return nil, fmt.Errorf("decode hook contract lock: %w", err)
	}
	if lock.Version < 1 || lock.Version > hookContractLockVersion || lock.Connectors == nil {
		return nil, fmt.Errorf("unsupported or incomplete hook contract lock version %d", lock.Version)
	}
	entries := make(map[string]HookContractLockEntry, len(lock.Connectors))
	for rawName, entry := range lock.Connectors {
		name := normalizeConnectorName(rawName)
		if name == "" || name != strings.TrimSpace(rawName) {
			return nil, fmt.Errorf("hook contract lock has non-canonical connector key %q", rawName)
		}
		if _, duplicate := entries[name]; duplicate {
			return nil, fmt.Errorf("hook contract lock has duplicate connector key %q", name)
		}
		if normalizeConnectorName(entry.Connector) != name {
			return nil, fmt.Errorf("hook contract lock entry %q names connector %q", name, entry.Connector)
		}
		entries[name] = entry
	}
	return entries, nil
}

// LoadHookContractLockEntryForMode preserves the permissive legacy loader for
// ordinary per-user setups. Managed enterprise callers instead receive a
// bounded, stable, single-link read error so target-owned sparse files cannot
// exhaust the guardian and malformed state cannot be mistaken for absence.
func LoadHookContractLockEntryForMode(
	dataDir, connectorName string,
	managedEnterprise bool,
) (HookContractLockEntry, error) {
	if !managedEnterprise {
		return LoadHookContractLockEntry(dataDir, connectorName), nil
	}
	lock, err := loadManagedHookContractLock(dataDir)
	if err != nil {
		return HookContractLockEntry{}, err
	}
	if lock.Connectors == nil {
		return HookContractLockEntry{}, nil
	}
	return lock.Connectors[normalizeConnectorName(connectorName)], nil
}

func SaveHookContractLockEntry(dataDir string, entry HookContractLockEntry) error {
	return saveHookContractLockEntry(dataDir, entry, false, false, "", "")
}

// SaveFreshHookContractLockEntry persists the same contract evidence as
// SaveHookContractLockEntry but forces an atomic rewrite when the evidence is
// otherwise unchanged. Gateway boot and explicit connector reconciliation use
// this narrow variant as their durable readiness acknowledgement; rollback
// callers retain idempotent no-op saves.
func SaveFreshHookContractLockEntry(dataDir string, entry HookContractLockEntry) error {
	return saveHookContractLockEntry(dataDir, entry, false, true, "", "")
}

// OpenCodeHookContractLockEntryCurrent compares the persisted OpenCode entry
// with Setup's expected evidence after applying the lock's canonical shared-
// digest split. UpdatedAt is publication metadata and is intentionally ignored.
func OpenCodeHookContractLockEntryCurrent(dataDir string, expected HookContractLockEntry) bool {
	if normalizeConnectorName(expected.Connector) != "opencode" {
		return false
	}
	lock := loadHookContractLock(dataDir)
	stored, ok := lock.Connectors["opencode"]
	if !ok {
		return false
	}
	expected.Connector = "opencode"
	expected.HookScriptDigests = cloneHookScriptDigests(expected.HookScriptDigests)
	expectedShared := takeSharedHookScriptDigests(expected.HookScriptDigests)
	removeSharedHookScriptDigests(expected.HookScriptDigests)
	if len(expected.HookScriptDigests) == 0 {
		// json omitempty canonicalizes a shared-only digest map to nil in the
		// persisted connector entry.
		expected.HookScriptDigests = nil
	}
	stored.UpdatedAt = ""
	expected.UpdatedAt = ""
	// Apply the same JSON representation transform used by persistence so
	// nil and omitted empty fields compare in their canonical on-disk form.
	expectedBody, err := json.Marshal(expected)
	if err != nil {
		return false
	}
	var canonicalExpected HookContractLockEntry
	if err := json.Unmarshal(expectedBody, &canonicalExpected); err != nil {
		return false
	}
	if !reflect.DeepEqual(stored, canonicalExpected) {
		return false
	}
	return len(expectedShared) == 0 || reflect.DeepEqual(lock.SharedHookScriptDigests, expectedShared)
}

func SaveHookContractLockEntryForMode(
	dataDir string,
	entry HookContractLockEntry,
	managedEnterprise bool,
) error {
	return saveHookContractLockEntry(
		dataDir,
		entry,
		managedEnterprise,
		false,
		"",
		"",
	)
}

// SaveRecoveredHookContractLockEntryForMode recreates a missing managed
// target-owned lock with timestamps authenticated by the protected guardian
// authorization ledger. This keeps a deleted user runtime byte-reproducible
// without reading recovery state from the user-controlled profile.
func SaveRecoveredHookContractLockEntryForMode(
	dataDir string,
	entry HookContractLockEntry,
	lockUpdatedAt string,
	entryUpdatedAt string,
) error {
	return saveHookContractLockEntry(
		dataDir,
		entry,
		true,
		false,
		lockUpdatedAt,
		entryUpdatedAt,
	)
}

func saveHookContractLockEntry(
	dataDir string,
	entry HookContractLockEntry,
	managedEnterprise bool,
	forceRefresh bool,
	recoveredLockUpdatedAt string,
	recoveredEntryUpdatedAt string,
) error {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(entry.Connector) == "" {
		return nil
	}
	entry.Connector = normalizeConnectorName(entry.Connector)
	if runtime.GOOS == "windows" && entry.Connector == "hermes" {
		if err := validateHermesWindowsLockPublication(context.Background(), dataDir, entry); err != nil {
			return err
		}
	}
	path := filepath.Join(dataDir, hookContractLockFile)
	return withFileLockMode(path, managedEnterprise, func() error {
		entry.HookScriptDigests = cloneHookScriptDigests(entry.HookScriptDigests)
		lock, err := loadHookContractLockForUpdate(dataDir, managedEnterprise)
		if err != nil {
			return fmt.Errorf("load hook contract lock for update: %w", err)
		}
		if err := validateHookRuntimeStateForContract(
			dataDir,
			entry.Connector,
			entry.HookFailMode,
			managedEnterprise,
		); err != nil {
			return fmt.Errorf("validate hook runtime state for contract: %w", err)
		}
		if lock.Connectors == nil {
			lock.Connectors = map[string]HookContractLockEntry{}
		}
		previousEntry, entryAlreadyExists := lock.Connectors[entry.Connector]
		recoveringMissingEntry := managedEnterprise && !entryAlreadyExists &&
			(recoveredLockUpdatedAt != "" || recoveredEntryUpdatedAt != "")
		if recoveringMissingEntry {
			lockTime, lockErr := time.Parse(time.RFC3339Nano, recoveredLockUpdatedAt)
			entryTime, entryErr := time.Parse(time.RFC3339Nano, recoveredEntryUpdatedAt)
			if lockErr != nil || entryErr != nil || entryTime.After(lockTime) {
				return errors.New(
					"invalid protected managed hook-contract recovery timestamps",
				)
			}
			entry.UpdatedAt = recoveredEntryUpdatedAt
		}
		shared := takeSharedHookScriptDigests(entry.HookScriptDigests)
		expectedShared := len(genericHookScripts) + len(hookHelperScripts)
		if len(shared) > 0 && len(shared) != expectedShared {
			return fmt.Errorf("incomplete shared hook digest set: got %d, want %d", len(shared), expectedShared)
		}
		lockChanged := false
		if len(shared) > 0 {
			if !reflect.DeepEqual(lock.SharedHookScriptDigests, shared) {
				lock.SharedHookScriptDigests = shared
				lockChanged = true
			}
			if lock.Version != hookContractLockVersion {
				lock.Version = hookContractLockVersion
				lockChanged = true
			}
		}
		if len(lock.SharedHookScriptDigests) > 0 {
			for name, peer := range lock.Connectors {
				if removeSharedHookScriptDigests(peer.HookScriptDigests) {
					lock.Connectors[name] = peer
					lockChanged = true
				}
			}
		}
		// Keep native-launcher evidence connector-scoped. Managed Codex and
		// Cursor entries intentionally have no script digests and validate the
		// trusted launcher independently. Mutating those peer entries from a
		// Claude save makes their next sparse save look like a contract change,
		// advancing their timestamps and immutable generations forever.
		removeSharedHookScriptDigests(entry.HookScriptDigests)
		entryChanged := true
		if entryAlreadyExists {
			previousComparison, entryComparison := previousEntry, entry
			previousComparison.UpdatedAt, entryComparison.UpdatedAt = "", ""
			if reflect.DeepEqual(previousComparison, entryComparison) {
				entryChanged = false
				entry.UpdatedAt = previousEntry.UpdatedAt
			}
		}
		if !entryChanged && !lockChanged && !forceRefresh {
			return nil
		}
		// Serialize protected executable authority with the contract-lock write.
		// An ordinary idempotent save is intentionally a no-op: rollback callers
		// must not lose already-persisted authority merely because the upstream
		// executable drifted after that authority was captured. Fresh or changed
		// publications still revalidate the exact selected image and evidence.
		if err := validateOpenCodeWindowsLockPublication(dataDir, entry); err != nil {
			return err
		}
		if err := validateAmpWindowsLockPublication(dataDir, entry); err != nil {
			return err
		}
		nowTime := time.Now().UTC()
		now := ""
		if recoveringMissingEntry {
			now = recoveredLockUpdatedAt
		} else {
			previousTimes := []string{lock.UpdatedAt}
			if entryChanged || forceRefresh {
				previousTimes = append(previousTimes, previousEntry.UpdatedAt)
			}
			now = nextHookContractTimestamp(nowTime, previousTimes...)
			if entryChanged || forceRefresh {
				// The immutable managed runtime uses this connector-scoped
				// timestamp as its lock-entry identity. Generate it at commit
				// time and make it strictly newer than the prior entry even
				// when two real changes occur within the same wall-clock second.
				entry.UpdatedAt = now
			}
		}
		lock.UpdatedAt = now
		lock.Connectors[entry.Connector] = entry
		data, err := json.MarshalIndent(lock, "", "  ")
		if err != nil {
			return err
		}
		return hookRuntimeFileWriter(managedEnterprise)(path, append(data, '\n'), 0o600)
	})
}

func nextHookContractTimestamp(now time.Time, previous ...string) string {
	next := now.UTC()
	for _, raw := range previous {
		parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
		if err == nil && !next.After(parsed) {
			next = parsed.Add(time.Nanosecond)
		}
	}
	return next.Format(time.RFC3339Nano)
}

// ManagedHookContractTimestamps returns the authenticated bounded timestamps
// needed to reproduce the exact managed lock after a target-owned root is
// deleted. Callers persist these values only in administrator-owned state.
func ManagedHookContractTimestamps(
	dataDir string,
	connectorName string,
) (lockUpdatedAt string, entryUpdatedAt string, err error) {
	lock, err := loadManagedHookContractLock(dataDir)
	if err != nil {
		return "", "", err
	}
	entry, ok := lock.Connectors[normalizeConnectorName(connectorName)]
	if !ok {
		return "", "", fmt.Errorf(
			"managed hook contract has no %s entry",
			normalizeConnectorName(connectorName),
		)
	}
	lockTime, err := time.Parse(time.RFC3339Nano, lock.UpdatedAt)
	if err != nil {
		return "", "", fmt.Errorf("invalid managed hook lock timestamp: %w", err)
	}
	entryTime, err := time.Parse(time.RFC3339Nano, entry.UpdatedAt)
	if err != nil {
		return "", "", fmt.Errorf("invalid managed hook entry timestamp: %w", err)
	}
	if entryTime.After(lockTime) {
		return "", "", errors.New(
			"managed hook entry timestamp is newer than its lock",
		)
	}
	return lock.UpdatedAt, entry.UpdatedAt, nil
}

func ClearHookContractLockEntry(dataDir, connectorName string) error {
	return ClearHookContractLockEntryForMode(dataDir, connectorName, false)
}

func ClearHookContractLockEntryForMode(
	dataDir, connectorName string,
	managedEnterprise bool,
) error {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	connectorName = normalizeConnectorName(connectorName)
	path := filepath.Join(dataDir, hookContractLockFile)
	return withFileLockMode(path, managedEnterprise, func() error {
		lock, err := loadHookContractLockForUpdate(dataDir, managedEnterprise)
		if err != nil {
			return fmt.Errorf("load hook contract lock for clear: %w", err)
		}
		_, exists := lock.Connectors[connectorName]
		if exists {
			delete(lock.Connectors, connectorName)
			if len(lock.Connectors) == 0 {
				lock.SharedHookScriptDigests = nil
			}
			previousTimes := []string{lock.UpdatedAt}
			for _, peer := range lock.Connectors {
				previousTimes = append(previousTimes, peer.UpdatedAt)
			}
			lock.UpdatedAt = nextHookContractTimestamp(
				time.Now(),
				previousTimes...,
			)
		}
		hookDir := filepath.Join(dataDir, "hooks")
		if _, statErr := os.Stat(hookDir); os.IsNotExist(statErr) {
			if !exists {
				return nil
			}
			body, marshalErr := json.MarshalIndent(lock, "", "  ")
			if marshalErr != nil {
				return marshalErr
			}
			return hookRuntimeFileWriter(managedEnterprise)(path, append(body, '\n'), 0o600)
		} else if statErr != nil {
			return fmt.Errorf("inspect hook runtime directory: %w", statErr)
		}
		runtimePath := filepath.Join(hookDir, hookConfigSidecarName)
		return withFileLockMode(runtimePath, managedEnterprise, func() error {
			snapshots, err := clearHookConfigSidecarEntryLocked(
				hookDir,
				connectorName,
				managedEnterprise,
			)
			if err != nil {
				return fmt.Errorf("clear hook runtime state for %s: %w", connectorName, err)
			}
			if !exists {
				return nil
			}
			body, err := json.MarshalIndent(lock, "", "  ")
			if err != nil {
				return err
			}
			if err := hookRuntimeFileWriter(managedEnterprise)(path, append(body, '\n'), 0o600); err != nil {
				if restoreErr := restoreHookRuntimeFilesUsing(
					snapshots,
					hookRuntimeFileWriter(managedEnterprise),
				); restoreErr != nil {
					return fmt.Errorf("write cleared hook contract lock: %v (%v)", err, restoreErr)
				}
				return fmt.Errorf("write cleared hook contract lock: %w", err)
			}
			return nil
		})
	})
}

func NewHookContractLockEntry(opts SetupOpts, conn Connector, defenseClawVersion string) HookContractLockEntry {
	entry := newHookContractLockEntry(opts, conn, defenseClawVersion)
	entry.HookScriptDigests = HookScriptDigests(opts, conn)
	return entry
}

// NewHookContractLockEntryForMode uses constant-memory, identity-stable hashing
// for managed target-owned artifacts. The legacy constructor intentionally
// retains its historical missing/error behavior for unmanaged installations.
func NewHookContractLockEntryForMode(
	opts SetupOpts,
	conn Connector,
	defenseClawVersion string,
	managedEnterprise bool,
) (HookContractLockEntry, error) {
	if !managedEnterprise {
		return NewHookContractLockEntry(opts, conn, defenseClawVersion), nil
	}
	entry := newHookContractLockEntry(opts, conn, defenseClawVersion)
	digests, err := managedHookScriptDigests(opts, conn)
	if err != nil {
		return HookContractLockEntry{}, err
	}
	entry.HookScriptDigests = digests
	if runtime.GOOS == "windows" {
		serviceName := strings.TrimSpace(os.Getenv(WindowsGatewayServiceNameEnv))
		if err := ValidateWindowsManagedGatewayServiceName(serviceName); err != nil {
			return HookContractLockEntry{}, fmt.Errorf(
				"managed hook contract gateway service identity: %w",
				err,
			)
		}
		entry.ManagedGatewayServiceName = serviceName
	}
	return entry, nil
}

// ValidateWindowsManagedHookContractGatewayServiceBinding proves that a
// protected managed hook-contract entry belongs to the exact gateway service
// scope selected by the authenticated installer environment OR the policy-
// resolved service name supplied by the caller. This is a post-publication
// verification check: setup's preflight drift check deliberately does not
// call it so a legacy entry without the binding remains repairable by an
// authenticated Install/Repair operation.
//
// When `expectedOverride` is non-empty it takes precedence over
// `WindowsGatewayServiceNameEnv`; runtime processes (Claude policy /
// enforcement loops) resolve the expected name from the protected policy and
// pass it here so a worker without the installer environment can still prove
// the binding matches the active policy.
func ValidateWindowsManagedHookContractGatewayServiceBinding(
	entry HookContractLockEntry,
	expectedOverride ...string,
) error {
	expected := ""
	for _, candidate := range expectedOverride {
		if value := strings.TrimSpace(candidate); value != "" {
			expected = value
			break
		}
	}
	if expected == "" {
		expected = strings.TrimSpace(os.Getenv(WindowsGatewayServiceNameEnv))
	}
	if err := ValidateWindowsManagedGatewayServiceName(expected); err != nil {
		return fmt.Errorf("current managed gateway service identity: %w", err)
	}
	actual := entry.ManagedGatewayServiceName
	if err := ValidateWindowsManagedGatewayServiceName(actual); err != nil {
		return fmt.Errorf("persisted managed gateway service identity: %w", err)
	}
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf(
			"persisted managed gateway service %q does not match current service %q",
			actual,
			expected,
		)
	}
	return nil
}

func newHookContractLockEntry(
	opts SetupOpts,
	conn Connector,
	defenseClawVersion string,
) HookContractLockEntry {
	name := ""
	if conn != nil {
		name = conn.Name()
	}
	resolution := resolveHookContractForOptions(name, opts)
	contract := resolution.Contract
	hookSocket, hookSocketServiceUID := managedPluginHookSocket(opts)
	entry := HookContractLockEntry{
		Connector:              normalizeConnectorName(name),
		RawAgentVersion:        resolution.RawVersion,
		NormalizedAgentVersion: resolution.NormalizedVersion,
		ContractID:             contract.ContractID,
		CompatibilityStatus:    resolution.Status,
		CompatibilityReason:    resolution.Reason,
		HookScriptVersion:      contract.HookScriptVersion,
		Locations:              ResolvedConnectorLocations(opts, conn),
		DefenseClawVersion:     defenseClawVersion,
		// The mode the hooks' runtime records hold (OutageHookFailMode): a
		// per-user render's gateway-outage mode.
		HookFailMode: OutageHookFailMode(opts, conn),
		RegistrationPosture: &HookRegistrationPosture{
			CodexOtelEnvironment:  opts.CodexOtelEnvironment,
			ConfigHome:            opts.ConfigHome,
			ManagedEnterprise:     opts.ManagedEnterprise,
			WorkspaceDir:          opts.WorkspaceDir,
			GuardrailMode:         effectiveHookGuardrailMode(opts.GuardrailMode),
			HILTEnabled:           opts.HILTEnabled,
			InstallCodeGuard:      opts.InstallCodeGuard,
			HookExecutable:        opts.HookExecutable,
			CodexEnforcement:      opts.CodexEnforcement,
			ClaudeCodeEnforcement: opts.ClaudeCodeEnforcement,
			HookSocket:            hookSocket,
			HookSocketServiceUID:  hookSocketServiceUID,
			HookCredentialBinding: hookCredentialBinding(opts),
			ForeignHookGuard:      shellHookForeignGuardBinary(opts, name),
		},
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if entry.Connector == "codex" && opts.CodexNativeReview != nil {
		entry.RegistrationPosture.CodexNativeReviewTeamID = opts.CodexNativeReview.TeamID
		entry.RegistrationPosture.CodexNativeReviewCommandSHA256 = codexNativeReviewCommandSHA256(opts.CodexNativeReview.HookCommand)
	}
	if protectedSetupSelectionConnectorForOS(entry.Connector, runtime.GOOS) {
		executable, digest, ok := setupSelectedAgentExecutableEvidence(opts.AgentExecutable)
		if ok {
			entry.AgentExecutable = executable
			entry.AgentExecutableSource = "setup-selected"
			entry.AgentExecutableSHA256 = digest
		}
	}
	return entry
}

func protectedSetupSelectionConnectorForOS(connectorName, goos string) bool {
	connectorName = normalizeConnectorName(connectorName)
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "windows":
		return connectorName == "codex" || connectorName == "hermes" ||
			connectorName == "opencode" || connectorName == "amp"
	default:
		return false
	}
}

func effectiveHookGuardrailMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "action") {
		return "action"
	}
	return "observe"
}

// HookRuntimeRegistrationCurrent verifies the complete Windows Codex
// registration acknowledgement that setup publishes after the agent-visible
// managed hook matrix is effective. The shared/connector runtime records and
// protected hook-contract lock must all describe the exact current SetupOpts
// and generated artifacts. Missing or ordinary stale evidence is repairable
// and returns false; unsafe, unstable, or malformed protected state returns an
// error so an authenticated hook cannot mutate through an untrusted path.
//
// Other connectors and hosts retain their established registration contract.
// The concrete type check deliberately excludes test/future connectors that
// happen to reuse the name "codex" without owning this Windows evidence.
func HookRuntimeRegistrationCurrent(
	opts SetupOpts,
	conn Connector,
	defenseClawVersion string,
) (bool, error) {
	if !RequiresHookRuntimeRegistrationEvidence(conn) {
		return true, nil
	}
	if strings.TrimSpace(opts.DataDir) == "" || !filepath.IsAbs(opts.DataDir) {
		return false, errors.New("Codex runtime registration requires an absolute data directory") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}

	hookDir := filepath.Join(opts.DataDir, "hooks")
	sharedBody, exists, err := readRequiredStablePrivateStateFile(
		hookDir,
		hookConfigSidecarName,
		hookRuntimeEvidenceMaxBytes,
	)
	if err != nil || !exists {
		return false, err
	}
	var runtimeState hookConfigSidecar
	if err := json.Unmarshal(sharedBody, &runtimeState); err != nil {
		return false, fmt.Errorf("parse Codex hook runtime evidence: %w", err)
	}
	if runtimeState.Version != 2 {
		return false, fmt.Errorf("unsupported Codex hook runtime evidence version %d", runtimeState.Version)
	}
	// The sidecar records the rendered outage mode. A per-user hook can
	// record an explicitly resolved outage mode while its other failures
	// remain closed, so compare the registration with what Setup wrote.
	wantMode := renderedHookFailMode(opts, conn)
	if strings.TrimSpace(runtimeState.GatewayAddr) != strings.TrimSpace(opts.APIAddr) ||
		runtimeState.FailModes["codex"] != wantMode ||
		runtimeState.Managed != opts.ManagedEnterprise {
		return false, nil
	}

	flatBody, exists, err := readRequiredStablePrivateStateFile(
		hookDir,
		hookConfigSidecarName+".codex",
		hookRuntimeEvidenceMaxBytes,
	)
	if err != nil || !exists {
		return false, err
	}
	flatSource := HookFailModeSourceConfig
	if opts.ManagedEnterprise {
		flatSource = ""
	}
	if !hookRuntimeFlatEvidenceCurrent(flatBody, "codex", wantMode, flatSource) {
		return false, nil
	}

	lockBody, exists, err := readRequiredStablePrivateStateFile(
		opts.DataDir,
		hookContractLockFile,
		hookContractLockMaxBytes,
	)
	if err != nil || !exists {
		return false, err
	}
	var lock hookContractLock
	if err := json.Unmarshal(lockBody, &lock); err != nil {
		return false, fmt.Errorf("parse Codex hook contract lock: %w", err)
	}
	if lock.Version < 1 || lock.Version > hookContractLockVersion || lock.Connectors == nil {
		return false, fmt.Errorf("unsupported Codex hook contract lock version %d", lock.Version)
	}
	stored, ok := lock.Connectors["codex"]
	if !ok {
		return false, nil
	}
	if _, err := time.Parse(time.RFC3339, lock.UpdatedAt); err != nil {
		return false, nil
	}
	if _, err := time.Parse(time.RFC3339, stored.UpdatedAt); err != nil {
		return false, nil
	}
	if _, supersedes := supersedingCodexSetupSelection(opts.DataDir, stored); supersedes {
		return false, ErrSetupSelectionSuperseded
	}
	expected, err := NewHookContractLockEntryForMode(
		opts,
		conn,
		defenseClawVersion,
		opts.ManagedEnterprise && runtime.GOOS == "windows",
	)
	if err != nil {
		return false, fmt.Errorf("build current Codex hook contract: %w", err)
	}
	if opts.ManagedEnterprise && runtime.GOOS == "windows" {
		// A legacy entry from a pre-binding build carries an empty
		// ManagedGatewayServiceName. Report "not current" (false, nil) so
		// the caller's authenticated repair path can rewrite the entry with
		// the current service identity; a hard error here would skip repair
		// (healLocked only runs on `return false`), leaving the guard stuck.
		if strings.TrimSpace(stored.ManagedGatewayServiceName) == "" {
			return false, nil
		}
		if err := ValidateWindowsManagedHookContractGatewayServiceBinding(stored); err != nil {
			return false, fmt.Errorf("verify Codex hook contract gateway binding: %w", err)
		}
	}
	expectedShared := takeSharedHookScriptDigests(expected.HookScriptDigests)
	removeSharedHookScriptDigests(expected.HookScriptDigests)
	stored.UpdatedAt = ""
	expected.UpdatedAt = ""
	if !reflect.DeepEqual(stored, expected) || !reflect.DeepEqual(lock.SharedHookScriptDigests, expectedShared) {
		return false, nil
	}
	return true, nil
}

func hookRuntimeFlatEvidenceCurrent(body []byte, connectorName, failMode, source string) bool {
	return bytes.Equal(body, hookRuntimeFlatRecord(
		normalizeConnectorName(connectorName),
		normalizeHookFailMode(failMode),
		source,
	))
}

// RequiresHookRuntimeRegistrationEvidence identifies the concrete Windows
// Codex writer whose readiness contract includes .hookcfg and the protected
// hook-contract lock. A named test double or future connector does not inherit
// this filesystem contract merely by returning "codex" from Name.
func RequiresHookRuntimeRegistrationEvidence(conn Connector) bool {
	if runtime.GOOS != "windows" || conn == nil || normalizeConnectorName(conn.Name()) != "codex" {
		return false
	}
	_, ok := conn.(*CodexConnector)
	return ok
}

func readRequiredStablePrivateStateFile(dataDir, name string, limit int64) ([]byte, bool, error) {
	path := filepath.Join(dataDir, name)
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("inspect protected state %s: %w", path, err)
	}
	body, ok := readStablePrivateStateFile(dataDir, name, limit)
	if !ok {
		return nil, false, fmt.Errorf("protected state is unsafe or changed while reading: %s", path)
	}
	return body, true, nil
}

// setupSelectedAgentExecutableEvidence binds the exact regular executable
// selected by Setup to the versioned hook-contract entry. Runtime policy
// inspection revalidates the protected source, path, product, ACL, and digest;
// this stable hash prevents an in-place replacement from inheriting trust.
func setupSelectedAgentExecutableEvidence(path string) (string, string, bool) {
	path = strings.TrimSpace(path)
	if path == "" || strings.ContainsAny(path, "\x00\r\n") || !filepath.IsAbs(path) {
		return "", "", false
	}
	path = filepath.Clean(path)
	before, err := pathidentity.LstatPinned(path)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return "", "", false
	}
	file, err := os.Open(path)
	if err != nil {
		return "", "", false
	}
	openedBefore, openedBeforeErr := file.Stat()
	if openedBeforeErr != nil || openedBefore.Mode()&os.ModeSymlink != 0 ||
		!openedBefore.Mode().IsRegular() || !os.SameFile(before, openedBefore) {
		_ = file.Close()
		return "", "", false
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, file)
	openedAfter, openedAfterErr := file.Stat()
	closeErr := file.Close()
	after, statErr := os.Lstat(path)
	if copyErr != nil || openedAfterErr != nil || closeErr != nil || statErr != nil ||
		openedAfter.Mode()&os.ModeSymlink != 0 || !openedAfter.Mode().IsRegular() ||
		after.Mode()&os.ModeSymlink != 0 || !after.Mode().IsRegular() ||
		!os.SameFile(before, openedAfter) || !os.SameFile(openedAfter, after) ||
		before.Size() != openedBefore.Size() || openedBefore.Size() != openedAfter.Size() ||
		openedAfter.Size() != after.Size() ||
		!before.ModTime().Equal(openedBefore.ModTime()) ||
		!openedBefore.ModTime().Equal(openedAfter.ModTime()) ||
		!openedAfter.ModTime().Equal(after.ModTime()) {
		return "", "", false
	}
	return path, hex.EncodeToString(hash.Sum(nil)), true
}

func ResolvedConnectorLocations(opts SetupOpts, conn Connector) ConnectorLocations {
	loc := ConnectorLocations{
		WorkspaceDir: strings.TrimSpace(opts.WorkspaceDir),
	}
	if conn == nil {
		return loc
	}
	if hp, ok := conn.(HookCapabilityProvider); ok {
		caps := hp.HookCapabilities(opts)
		loc.HookConfigPaths = uniqueNonEmptyStrings(append(loc.HookConfigPaths, caps.ConfigPath))
		// Each guarded Hermes named profile has a config of its own.
		if conn.Name() == "hermes" && caps.ConfigPath != "" {
			loc.HookConfigPaths = uniqueNonEmptyStrings(append(loc.HookConfigPaths, hermesProfileConfigPaths(opts)...))
		}
	}
	loc.HookScriptPaths = append(loc.HookScriptPaths, hookRuntimeArtifactPaths(opts, conn)...)
	loc.HookScriptPaths = uniqueNonEmptyStrings(loc.HookScriptPaths)

	cp, ok := conn.(ConnectorCapabilityProvider)
	if !ok {
		return loc
	}
	caps := cp.Capabilities(opts)
	loc.HookConfigPaths = uniqueNonEmptyStrings(append(loc.HookConfigPaths, caps.Hooks.ConfigPath))
	loc.TelemetryConfigPaths = uniqueNonEmptyStrings(caps.Telemetry.ConfigPaths)
	loc.Surfaces = map[string]SurfaceLocations{
		"mcp":     surfaceLocations(caps.MCP),
		"skills":  surfaceLocations(caps.Skills),
		"rules":   surfaceLocations(caps.Rules),
		"plugins": surfaceLocations(caps.Plugins),
		"agents":  surfaceLocations(caps.Agents),
	}
	return loc
}

func surfaceLocations(cap SurfaceCapability) SurfaceLocations {
	return SurfaceLocations{
		Supported:      cap.Supported,
		Scope:          cap.Scope,
		ConfigPaths:    canonicalSurfaceStrings(cap.ConfigPaths),
		ReadPaths:      canonicalSurfaceStrings(cap.ReadPaths),
		WritePaths:     canonicalSurfaceStrings(cap.WritePaths),
		InstallTargets: canonicalSurfaceStrings(cap.InstallTargets),
		DiscoveryOnly:  cap.DiscoveryOnly,
		RequiresOptIn:  cap.RequiresOptIn,
		Notes:          append([]string(nil), cap.Notes...),
	}
}

// canonicalSurfaceStrings matches JSON's omitempty representation before a
// HookContractLockEntry is compared with its decoded predecessor. Without the
// nil normalization, a newly resolved empty-but-non-nil path slice compares
// different from the omitted slice read back from disk and needlessly refreshes
// an unrelated connector's custody timestamp during roster reconciliation.
func canonicalSurfaceStrings(values []string) []string {
	values = uniqueNonEmptyStrings(values)
	if len(values) == 0 {
		return nil
	}
	return values
}

func HookContractLockDrifted(previous, current HookContractLockEntry) bool {
	return HookContractCompatibilityDrifted(previous, current)
}

// HookTransportDrifted reports whether the hooks recorded by lock were
// rendered for a different gateway transport than opts now selects: TCP
// against the standalone unix hook socket, another socket path, or another
// trusted service uid. A lock written before the transport was recorded
// counts as TCP, so hooks installed before an upgrade that added the socket
// fail verification and the guardian reinstalls them.
//
// Unix verification does not compare hook bytes, so without this check a
// target protected before the socket was configured would keep posting to
// the TCP port with the shared connector bearer. Like script digests, this
// is a repair signal and is deliberately not part of HookContractLockDrifted.
func HookTransportDrifted(lock HookContractLockEntry, opts SetupOpts) bool {
	wantSocket, wantUID := managedPluginHookSocket(opts)
	haveSocket, haveUID := "", 0
	if posture := lock.RegistrationPosture; posture != nil {
		haveSocket, haveUID = posture.HookSocket, posture.HookSocketServiceUID
	}
	if haveSocket == "" {
		haveUID = 0
	}
	return haveSocket != wantSocket || haveUID != wantUID
}

// hookCredentialBinding is the non-secret record of the per-user
// credentials opts renders: the bound identity and the first 16 bytes of a
// SHA-256 over the credentials. The lock sits in the user's own data
// directory next to credentials the user already holds, so the digest
// discloses nothing new; it only lets verification notice that the
// credentials changed. Empty when opts binds no identity.
func hookCredentialBinding(opts SetupOpts) string {
	identity := strings.TrimSpace(opts.HookCredentialIdentity)
	if identity == "" {
		return ""
	}
	digest := sha256.Sum256([]byte("defenseclaw.hook-credential-binding.v1\x00" + identity + "\x00" +
		strings.TrimSpace(opts.APIToken) + "\x00" + strings.TrimSpace(opts.OTLPPathToken)))
	return identity + ":" + hex.EncodeToString(digest[:16])
}

// HookCredentialDrifted reports whether the hooks recorded by lock were
// rendered with other credentials than opts selects: the connector-scoped
// credential shared by every user (a lock without a binding), another
// user's, or credentials derived from an older key. Like
// HookTransportDrifted it is a repair signal for Unix verification, which
// does not compare hook or agent configuration bytes.
func HookCredentialDrifted(lock HookContractLockEntry, opts SetupOpts) bool {
	have := ""
	if posture := lock.RegistrationPosture; posture != nil {
		have = posture.HookCredentialBinding
	}
	return have != hookCredentialBinding(opts)
}

func cursorHookContractUnchanged(previous, current HookContractLockEntry) bool {
	if normalizeConnectorName(previous.Connector) != "cursor" || normalizeConnectorName(current.Connector) != "cursor" {
		return false
	}
	previousID := strings.TrimSpace(previous.ContractID)
	currentID := strings.TrimSpace(current.ContractID)
	return previousID != "" && previousID == currentID
}

// HookContractCompatibilityDrifted reports only upstream compatibility
// changes: the installed agent version or the selected hook contract changed.
// It deliberately excludes generated hook-script digests.
//
// A digest mismatch means an installed DefenseClaw hook is stale or was
// edited. Connector Setup is the repair path for that state, so rejecting
// startup before Setup runs makes an explicit setup/restart unable to refresh
// the hook. Callers that need the broader integrity signal (for doctor/status)
// should continue to use HookContractLockDrifted.
func HookContractCompatibilityDrifted(previous, current HookContractLockEntry) bool {
	if strings.TrimSpace(previous.Connector) == "" {
		return false
	}
	// A proxy connector has no hook contract, so a new agent version in either
	// direction is no drift: Setup records it in the lock (GAP-0225). Secure
	// Client resolves contracts strictly and keeps the gate of main.
	if proxyConnectorsWithoutHookGate[normalizeConnectorName(previous.Connector)] && !StrictHookContractResolution() {
		return false
	}
	if previous.ContractID != "" && current.ContractID != "" && previous.ContractID != current.ContractID {
		return true
	}
	if cursorHookContractUnchanged(previous, current) {
		// Cursor Desktop (3.x) and Agent CLI (YYYY.MM.DD-hash) share
		// cursor-hooks-v1. Discovery flipping between those binaries is not
		// an upstream contract change and must not block or tear down hooks.
		return false
	}
	previousRaw := stableRawAgentVersionForContract(previous)
	currentRaw := stableRawAgentVersionForContract(current)
	if previousRaw != "" && currentRaw != "" && previousRaw != currentRaw {
		return true
	}
	if previous.NormalizedAgentVersion != "" && current.NormalizedAgentVersion != "" && previous.NormalizedAgentVersion != current.NormalizedAgentVersion {
		return true
	}
	// Hook script digests are intentionally not a boot/reconcile drift gate:
	// changed script bytes are the thing setup/guardian repair is supposed to
	// overwrite. Treat only agent/contract identity changes as contract drift.
	return false
}

// HookContractChangedByDefenseClawRelease reports whether the only
// compatibility drift is a ContractID that DefenseClaw itself now resolves
// differently for the same agent version. Admission refreshes such a lock
// instead of refusing it; any agent version change still drifts.
//
// The writer's DefenseClawVersion is deliberately not compared: a release
// binary always resolves the same contract for the same agent version, so a
// changed contract with an unchanged agent comes from a different contract
// table. A source build (make all) carries the checked-in development version,
// which equals the last release (GAP-1467), so the version string cannot tell
// the two tables apart.
func HookContractChangedByDefenseClawRelease(previous, current HookContractLockEntry) bool {
	if strings.TrimSpace(previous.Connector) == "" || previous.ContractID == "" ||
		current.ContractID == "" || previous.ContractID == current.ContractID {
		return false
	}
	previousRaw := stableRawAgentVersionForContract(previous)
	return previousRaw != "" && previousRaw == stableRawAgentVersionForContract(current) &&
		previous.NormalizedAgentVersion == current.NormalizedAgentVersion
}

// HookContractAgentUpdateAdmitted reports whether drift is an agent update to
// a version that still resolves to a hook contract (tested, or an untested
// newer version with no known problems). Admission refreshes the lock for it
// instead of refusing. A contract change without an agent version change is
// not an update, and Secure Client (strict resolution) refuses every agent
// change as before.
//
// A connector whose hooks are not version-gated (Kiro, HookCompatibilityNotGated)
// has no contract for an update to leave, so its update to a readable version is
// admitted too: a vendor self-update (kiro-cli 2.26.1 -> 2.35.1) must not stop
// the gateway and roll an upgrade back (GAP-2427). An update to a kiro-cli below
// KiroCLIHookFloor, or to a version that could not be read, still drifts.
func HookContractAgentUpdateAdmitted(previous, current HookContractLockEntry) bool {
	if strings.TrimSpace(previous.Connector) == "" || StrictHookContractResolution() {
		return false
	}
	if stableRawAgentVersionForContract(previous) == stableRawAgentVersionForContract(current) &&
		previous.NormalizedAgentVersion == current.NormalizedAgentVersion {
		return false
	}
	if current.CompatibilityStatus == HookCompatibilityNotGated {
		return notGatedAgentUpdateAdmitted(previous, current)
	}
	return current.CompatibilityStatus == HookCompatibilityKnown && strings.TrimSpace(current.ContractID) != ""
}

// notGatedAgentUpdateAdmitted is HookContractAgentUpdateAdmitted for a
// connector without a version-gated contract: neither side names a contract,
// the new version was read, and a kiro-cli is at or above KiroCLIHookFloor.
func notGatedAgentUpdateAdmitted(previous, current HookContractLockEntry) bool {
	name := normalizeConnectorName(current.Connector)
	if !catalogedOnlyConnectorsWithoutHookGate[name] || name != normalizeConnectorName(previous.Connector) ||
		strings.TrimSpace(previous.ContractID) != "" || strings.TrimSpace(current.ContractID) != "" {
		return false
	}
	normalized := strings.TrimSpace(current.NormalizedAgentVersion)
	if normalized == "" {
		return false
	}
	if name == "kiro" && !strings.HasSuffix(strings.TrimSpace(current.RawAgentVersion), KiroIDEVersionSuffix) &&
		compareVersion(normalized, KiroCLIHookFloor) < 0 {
		return false
	}
	return true
}

// AgentUnchangedSinceLock reports whether rawAgentVersion is the agent version
// recorded when a DefenseClaw release last admitted the connector. A refusal
// for an unchanged agent comes from the running release's own contract table,
// not from the agent.
func AgentUnchangedSinceLock(previous HookContractLockEntry, rawAgentVersion string) bool {
	if strings.TrimSpace(previous.Connector) == "" {
		return false
	}
	previousRaw := stableRawAgentVersionForContract(previous)
	current := HookContractLockEntry{Connector: previous.Connector, RawAgentVersion: rawAgentVersion}
	return previousRaw != "" && previousRaw == stableRawAgentVersionForContract(current)
}

// stableRawAgentVersionForContract removes only upstream presentation text
// known to change without a binary change. Amp appends a relative release-age
// annotation to `amp --version` (for example, "..., 2h ago"), so persisting the
// complete raw output as evidence and comparing it byte-for-byte makes an
// unchanged installation look like contract drift as time passes. Keep the
// full RawAgentVersion in the lock, but compare Amp's version+commit prefix.
//
// This is deliberately connector-specific. Other CLIs can carry compatibility
// significance in raw prerelease/build suffixes that the normalized semver
// intentionally drops, so a global "normalized versions match" shortcut would
// weaken their fail-closed upgrade gate.
func stableRawAgentVersionForContract(entry HookContractLockEntry) string {
	raw := strings.TrimSpace(entry.RawAgentVersion)
	if normalizeConnectorName(entry.Connector) != "amp" {
		return raw
	}
	const releasedMarker = " (released "
	marker := strings.Index(raw, releasedMarker)
	if marker <= 0 || !strings.HasSuffix(raw, ")") {
		return raw
	}
	return strings.TrimSpace(raw[:marker])
}

func HookScriptDigests(opts SetupOpts, conn Connector) map[string]string {
	if conn == nil || strings.TrimSpace(opts.DataDir) == "" {
		return nil
	}
	out := map[string]string{}
	for _, path := range hookRuntimeArtifactPaths(opts, conn) {
		// On Windows the paths include the installed hook binary.
		digest, err := digestNativeFileShared(path)
		if err != nil {
			continue
		}
		out[filepath.Base(path)] = digest
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func managedHookScriptDigests(
	opts SetupOpts,
	conn Connector,
) (map[string]string, error) {
	if conn == nil || strings.TrimSpace(opts.DataDir) == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, path := range hookRuntimeArtifactPaths(opts, conn) {
		limit := managedProtectedArtifactMaxBytes
		if pathInsideConnectorDataDir(opts.DataDir, path) {
			limit = managedHookRuntimeArtifactMaxBytes
		}
		digest, exists, err := stableManagedArtifactDigestWith(
			path,
			"managed hook runtime artifact",
			limit,
			"",
			managedArtifactDigestMemoWanted(opts.DataDir, path),
		)
		if err != nil {
			return nil, fmt.Errorf("digest managed hook artifact %s: %w", path, err)
		}
		if !exists {
			continue
		}
		out[filepath.Base(path)] = digest
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// ErrManagedSharedHookScriptDigestMismatch reports that a shared generated
// hook script no longer matches the digest pinned in the protected contract.
// Its text keeps the historical "managed shared hook script digest mismatch".
var ErrManagedSharedHookScriptDigestMismatch = errors.New("managed shared hook script digest mismatch")

// RepublishManagedSharedHookScripts rewrites the shared generated hook scripts
// and helpers under dataDir/hooks from the embedded templates through the
// managed per-user runtime writer, which publishes the canonical descriptor
// and is a no-op for bytes that already match. It is the repair for
// ErrManagedSharedHookScriptDigestMismatch: run it as (or impersonating) the
// target user, then verify again. apiAddr must be the address the contract
// was written with. The shared scripts also depend on the managed profile
// (standalone, Secure Client, Secure Client delivery), which the caller does
// not know, so only the profile whose render matches every pinned digest is
// written; when none matches, nothing is written.
func RepublishManagedSharedHookScripts(dataDir, apiAddr string) error {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" || !filepath.IsAbs(dataDir) {
		return errors.New("managed shared hook data directory is not absolute")
	}
	dataDir = filepath.Clean(dataDir)
	lock, err := loadManagedHookContractLock(dataDir)
	if err != nil {
		return fmt.Errorf("load managed hook contract: %w", err)
	}
	scripts, err := managedSharedHookScriptsMatchingPins(apiAddr, lock.SharedHookScriptDigests)
	if err != nil {
		return err
	}
	hookDir := filepath.Join(dataDir, "hooks")
	if err := writeHookHelpersForMode(hookDir, true); err != nil {
		return err
	}
	writeFile := hookRuntimeFileWriter(true)
	for _, script := range scripts {
		hookPath := filepath.Join(hookDir, script.Name)
		if err := writeFile(hookPath, script.Data, 0o700); err != nil {
			return fmt.Errorf("republish hook %s: %w", script.Name, err)
		}
	}
	emitManagedResilience(managed.MarkerRepair, hookDir, "republished managed shared hook scripts", nil)
	return nil
}

// managedSharedHookScriptsMatchingPins renders the shared inspect-* scripts
// through renderHookScriptSet, as renderHookScripts does, for each managed
// profile and returns the render whose digests equal pins. The shared render
// is what the installer pinned (a standalone render carries the privileged
// host shebang), so a raw template render would match no profile.
func managedSharedHookScriptsMatchingPins(apiAddr string, pins map[string]string) ([]renderedHookFile, error) {
	profiles := []templateData{
		{APIAddr: apiAddr, Managed: true},
		{APIAddr: apiAddr, Managed: true, SecureClient: true},
		{APIAddr: apiAddr, Managed: true, SecureClient: true, SecureClientDelivery: true},
	}
	for _, data := range profiles {
		set, err := renderHookScriptSet(data, data, nil)
		if err != nil {
			return nil, err
		}
		out := make([]renderedHookFile, 0, len(genericHookScripts))
		for _, file := range set[:len(genericHookScripts)] {
			sum := sha256.Sum256(file.Data)
			if pins[file.Name] != "sha256:"+hex.EncodeToString(sum[:]) {
				out = nil
				break
			}
			out = append(out, file)
		}
		if out != nil {
			return out, nil
		}
	}
	return nil, errors.New("no managed shared hook script render matches the contract digests")
}

// VerifyManagedSharedHookScriptDigests verifies the one authenticated digest
// set shared by every connector in a managed target runtime. It is deliberately
// separate from HookContractLockDrifted: compatibility drift should reach the
// repair path, while this check proves that the bytes currently selected by
// the protected contract have not been modified in place.
//
// expectedOwnerSID is required on Windows so each opened artifact is also
// bound to the exact target-owned protected DACL. The platform validator runs
// on the same handle that is hashed; a path-only ACL check would leave a swap
// window between authorization and digesting.
func VerifyManagedSharedHookScriptDigests(dataDir, expectedOwnerSID string) error {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" || !filepath.IsAbs(dataDir) {
		return errors.New("managed shared hook digest data directory is not absolute")
	}
	if runtime.GOOS == "windows" && strings.TrimSpace(expectedOwnerSID) == "" {
		return errors.New("managed shared hook target SID is empty")
	}
	dataDir = filepath.Clean(dataDir)
	lock, err := loadManagedHookContractLockForOwner(dataDir, expectedOwnerSID)
	if err != nil {
		return fmt.Errorf("load authenticated managed hook contract: %w", err)
	}
	expectedNames := append([]string{}, genericHookScripts...)
	expectedNames = append(expectedNames, hookHelperScripts...)
	sort.Strings(expectedNames)
	if len(lock.SharedHookScriptDigests) != len(expectedNames) {
		return fmt.Errorf(
			"managed hook contract has %d shared script digests, want %d",
			len(lock.SharedHookScriptDigests),
			len(expectedNames),
		)
	}
	for _, name := range expectedNames {
		expectedDigest, ok := lock.SharedHookScriptDigests[name]
		if !ok {
			return fmt.Errorf("managed hook contract has no shared script digest for %s", name)
		}
		if !strings.HasPrefix(expectedDigest, "sha256:") ||
			!validLowerHexSHA256(strings.TrimPrefix(expectedDigest, "sha256:")) {
			return fmt.Errorf("managed hook contract has an invalid shared script digest for %s", name)
		}
		path := filepath.Join(dataDir, "hooks", name)
		actualDigest, exists, err := stableManagedArtifactDigestForOwner(
			path,
			"managed shared hook script "+name,
			managedHookRuntimeArtifactMaxBytes,
			expectedOwnerSID,
		)
		if err != nil {
			return fmt.Errorf("verify managed shared hook script %s: %w", path, err)
		}
		if !exists {
			return fmt.Errorf("managed shared hook script is missing: %s", path)
		}
		if actualDigest != expectedDigest {
			// A code-integrity finding: logged with both hashes, and returned
			// as ErrManagedSharedHookScriptDigestMismatch so the caller
			// republishes the generated scripts (RepublishManagedSharedHookScripts)
			// instead of failing the user. This check never re-pins, so it
			// cannot bless modified bytes.
			emitManagedResilience(managed.MarkerBoundary, path,
				"managed shared hook script differs from its contract digest",
				map[string]string{"pinned_sha256": expectedDigest, "live_sha256": actualDigest})
			return fmt.Errorf("%w: %s", ErrManagedSharedHookScriptDigestMismatch, path)
		}
	}
	after, err := loadManagedHookContractLockForOwner(dataDir, expectedOwnerSID)
	if err != nil {
		return fmt.Errorf("reload authenticated managed hook contract: %w", err)
	}
	if !reflect.DeepEqual(lock, after) {
		return errors.New("managed hook contract changed during shared script verification")
	}
	return nil
}

// VerifyManagedConnectorHookScriptDigests checks, without following a link,
// that each per-user hook script of conn the contract lock entry recorded
// (claude-code-hook.sh, for example) is still in opts.DataDir/hooks with the
// recorded bytes. A recorded script that is missing or edited is an error, so
// the guardian's verify reports the drift and its repair rewrites the script:
// the drift check ignores script digests, and the managed Windows verify
// checked only the shared inspect-* scripts, so a deleted
// claude-code-hook.sh stayed missing until another runtime file drifted
// (GAP-2227). A script the lock does not record (a lock an earlier release
// wrote) is not checked.
func VerifyManagedConnectorHookScriptDigests(
	opts SetupOpts,
	conn Connector,
	entry HookContractLockEntry,
	expectedOwnerSID string,
) error {
	if conn == nil || strings.TrimSpace(opts.DataDir) == "" || len(entry.HookScriptDigests) == 0 {
		return nil
	}
	if runtime.GOOS == "windows" && strings.TrimSpace(expectedOwnerSID) == "" {
		return errors.New("managed connector hook script target SID is empty")
	}
	shared := map[string]bool{}
	for _, name := range append(append([]string{}, genericHookScripts...), hookHelperScripts...) {
		shared[name] = true
	}
	for _, path := range hookScriptPathsForConnector(opts, conn) {
		name := filepath.Base(path)
		if shared[name] {
			continue
		}
		want, ok := entry.HookScriptDigests[name]
		if !ok {
			continue
		}
		got, exists, err := stableManagedArtifactDigestForOwner(
			path,
			"managed connector hook script "+name,
			managedHookRuntimeArtifactMaxBytes,
			expectedOwnerSID,
		)
		if err != nil {
			return fmt.Errorf("verify managed connector hook script %s: %w", path, err)
		}
		if !exists {
			return fmt.Errorf("managed connector hook script is missing: %s", path)
		}
		if got != want {
			return fmt.Errorf("managed connector hook script digest mismatch: %s", path)
		}
	}
	return nil
}

func pathInsideConnectorDataDir(dataDir, path string) bool {
	base, err := filepath.Abs(dataDir)
	if err != nil {
		return false
	}
	candidate, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(candidate))
	if err != nil {
		return false
	}
	return rel != ".." &&
		rel != "." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func stableManagedArtifactDigestForOwner(
	path, label string,
	maxBytes int64,
	expectedOwnerSID string,
) (string, bool, error) {
	return stableManagedArtifactDigestWith(path, label, maxBytes, expectedOwnerSID, false)
}

// stableManagedArtifactDigestWith uses the shared ten-minute target memo.
// A guarded file with a full journal stamp, or an attribute-only stamp with
// the ten-minute backstop, needs one read. Other files retain the two-pass
// check against the opened identity (GAP-0438).
func stableManagedArtifactDigestWith(
	path, label string,
	maxBytes int64,
	expectedOwnerSID string,
	memoize bool,
) (string, bool, error) {
	return stableManagedArtifactDigestWithAge(
		path, label, maxBytes, expectedOwnerSID, memoize, managedArtifactDigestMaxAge,
	)
}

func stableManagedArtifactDigestWithAge(
	path, label string,
	maxBytes int64,
	expectedOwnerSID string,
	memoize bool,
	maxAge time.Duration,
) (string, bool, error) {
	if maxBytes <= 0 {
		return "", false, fmt.Errorf("%s has an invalid digest limit", label)
	}
	if memoize {
		lock := managedArtifactDigestPathLock(path)
		lock.Lock()
		defer lock.Unlock()
	}
	expected, err := pathidentity.LstatPinned(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !expected.Mode().IsRegular() {
		return "", true, fmt.Errorf("%s is not a regular non-link file", label)
	}
	if expected.Size() < 0 || expected.Size() > maxBytes {
		return "", true, fmt.Errorf("%s exceeds %d-byte limit", label, maxBytes)
	}
	file, guarded, err := openManagedArtifactForDigest(path, memoize)
	if err != nil {
		return "", true, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", true, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(expected, opened) {
		return "", true, fmt.Errorf("%s changed identity before digest", label)
	}
	if err := validateHookRuntimeOpenedFile(file, label); err != nil {
		return "", true, err
	}
	if err := validateManagedSharedHookOpenedFile(file, expectedOwnerSID); err != nil {
		return "", true, err
	}
	var stamp managedArtifactStamp
	stamped := false
	attributeOnly := false
	fullStampAvailable := false
	if memoize {
		// A memo hit only takes the stamp. Ending the change epoch here
		// would itself move the journal number and end every hit.
		if guarded {
			seenFull, fullOK := managedArtifactStampOf(file)
			fullStampAvailable = fullOK
			if fullOK {
				if digest, ok := rememberedManagedArtifactDigest(path, seenFull, maxAge, false, true); ok {
					current, err := os.Lstat(path)
					if err == nil && current.Mode()&os.ModeSymlink == 0 && current.Mode().IsRegular() &&
						os.SameFile(opened, current) {
						return digest, true, nil
					}
				}
			}
			if seenAttributes, ok := managedArtifactAttributeStampOf(file); ok {
				seenAttributes.USN = 0
				if digest, ok := rememberedManagedArtifactDigest(path, seenAttributes, maxAge, true, fullOK); ok {
					current, err := os.Lstat(path)
					if err == nil && current.Mode()&os.ModeSymlink == 0 && current.Mode().IsRegular() &&
						os.SameFile(opened, current) {
						noticeManagedArtifactDegraded(path)
						return digest, true, nil
					}
				}
			}
		}
		// A full read. It first ends the change epoch of the file on this
		// deny-write handle, so the next change gets a new journal number
		// even while another handle stays open, and takes the full stamp
		// after that. If the journal is unavailable, an attribute-only stamp
		// under the same guarded handle permits one pass with a backstop.
		// Without either guarded stamp, the two-pass check remains.
		forgetManagedArtifactDigest(path)
		if guarded {
			if endManagedArtifactChangeEpoch(file) == nil {
				stamp, stamped = managedArtifactStampOf(file)
				fullStampAvailable = stamped
			}
			if !stamped {
				stamp, stamped = managedArtifactAttributeStampOf(file)
				attributeOnly = stamped
				if stamped {
					stamp.USN = 0
					noticeManagedArtifactDegraded(path)
				}
			}
		}
	}
	hashOnce := func() ([sha256.Size]byte, int64, error) {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return [sha256.Size]byte{}, 0, err
		}
		hash := sha256.New()
		count, err := managedArtifactDigestRead(hash, file, maxBytes)
		if err != nil {
			return [sha256.Size]byte{}, count, err
		}
		if count > maxBytes {
			return [sha256.Size]byte{}, count, fmt.Errorf(
				"%s exceeds %d-byte limit",
				label,
				maxBytes,
			)
		}
		var digest [sha256.Size]byte
		copy(digest[:], hash.Sum(nil))
		return digest, count, nil
	}
	first, firstSize, err := hashOnce()
	if err != nil {
		return "", true, err
	}
	var between os.FileInfo
	var second [sha256.Size]byte
	var secondSize int64
	if !stamped {
		between, err = file.Stat()
		if err != nil {
			return "", true, err
		}
		second, secondSize, err = hashOnce()
		if err != nil {
			return "", true, err
		}
	}
	after, err := file.Stat()
	if err != nil {
		return "", true, err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return "", true, fmt.Errorf("%s changed after open: %w", label, err)
	}
	if current.Mode()&os.ModeSymlink != 0 ||
		!current.Mode().IsRegular() ||
		!os.SameFile(opened, current) ||
		firstSize != opened.Size() ||
		(!stamped && (secondSize != firstSize || between.Size() != opened.Size() ||
			!between.ModTime().Equal(opened.ModTime()) || first != second)) ||
		after.Size() != opened.Size() ||
		!after.ModTime().Equal(opened.ModTime()) {
		return "", true, fmt.Errorf("%s changed during bounded digest", label)
	}
	remember := stamped
	if stamped {
		stampOf := managedArtifactStampOf
		if attributeOnly {
			stampOf = managedArtifactAttributeStampOf
		}
		later, ok := stampOf(file)
		if attributeOnly {
			later.USN = 0
		}
		if !ok || later != stamp {
			if !ok || !managedArtifactStampMovedOnlyInJournal(stamp, later) {
				return "", true, fmt.Errorf("%s changed during bounded digest", label)
			}
			// Only the change-journal number moved: another process ended
			// the change epoch of the file during this read, as its own full
			// read of the shared hook binary does (a status or verify call
			// next to the guardian, GAP-0256). No handle could write the file
			// while this deny-write handle was open, but the stamp no longer
			// names this read, so it is not remembered. The two-pass check
			// that unguarded files get confirms the bytes instead.
			second, secondSize, err := hashOnce()
			if err != nil {
				return "", true, err
			}
			final, err := file.Stat()
			if err != nil {
				return "", true, err
			}
			current, err := os.Lstat(path)
			if err != nil {
				return "", true, fmt.Errorf("%s changed after open: %w", label, err)
			}
			last, ok := stampOf(file)
			if attributeOnly {
				last.USN = 0
			}
			if !ok || second != first || secondSize != firstSize ||
				final.Size() != opened.Size() || !final.ModTime().Equal(opened.ModTime()) ||
				current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() ||
				!os.SameFile(opened, current) ||
				(last != stamp && !managedArtifactStampMovedOnlyInJournal(stamp, last)) {
				return "", true, fmt.Errorf("%s changed during bounded digest", label)
			}
			remember = false
		}
	}
	digest := "sha256:" + hex.EncodeToString(first[:])
	if remember {
		rememberManagedArtifactDigest(path, stamp, digest, attributeOnly, fullStampAvailable)
	}
	return digest, true, nil
}

func sharedHookScriptName(name string) bool {
	for _, candidate := range genericHookScripts {
		if name == candidate {
			return true
		}
	}
	for _, candidate := range hookHelperScripts {
		if name == candidate {
			return true
		}
	}
	return false
}

func cloneHookScriptDigests(digests map[string]string) map[string]string {
	if digests == nil {
		return nil
	}
	cloned := make(map[string]string, len(digests))
	for name, digest := range digests {
		cloned[name] = digest
	}
	return cloned
}

func takeSharedHookScriptDigests(digests map[string]string) map[string]string {
	shared := map[string]string{}
	for name, digest := range digests {
		if sharedHookScriptName(name) {
			shared[name] = digest
		}
	}
	if len(shared) == 0 {
		return nil
	}
	return shared
}

func removeSharedHookScriptDigests(digests map[string]string) bool {
	changed := false
	for name := range digests {
		if sharedHookScriptName(name) {
			delete(digests, name)
			changed = true
		}
	}
	return changed
}

func hookRuntimeArtifactPaths(opts SetupOpts, conn Connector) []string {
	var paths []string
	if provider, ok := conn.(HookRuntimeArtifactProvider); ok {
		paths = append(paths, provider.HookRuntimeArtifacts(opts)...)
	} else {
		paths = append(paths, hookScriptPathsForConnector(opts, conn)...)
		for _, name := range hookHelperScripts {
			paths = append(paths, filepath.Join(opts.DataDir, "hooks", name))
		}
	}
	// Auto-loaded managed plugins are part of the agent-visible enforcement
	// runtime even when the connector also owns a generated data-dir hook.
	// Persist their digests so readiness can bind the canonical config path to
	// the exact bytes Setup published. Providers such as Amp may report the
	// same path through both interfaces; the final normalization deduplicates it.
	paths = append(paths, ManagedPluginArtifacts(conn, opts)...)
	if runtime.GOOS == "windows" && conn != nil {
		name := normalizeConnectorName(conn.Name())
		if name == "claudecode" || name == "codex" || name == "cursor" {
			paths = append(paths, defenseclawHookBinary())
		}
	}
	return uniqueNonEmptyStrings(paths)
}

type protectedSetupExecutableAuthority struct {
	path              string
	digest            string
	rawVersion        string
	normalizedVersion string
	contractID        string
}

// loadProtectedSetupExecutableAuthority is the single receipt-vs-lock
// arbitration boundary for native executable authority. A fresh explicit
// receipt can supersede an older sealed lock; otherwise an existing valid lock
// remains authoritative until another explicit setup publishes its successor.
func loadProtectedSetupExecutableAuthority(dataDir, connectorName string) (protectedSetupExecutableAuthority, bool) {
	connectorName = normalizeConnectorName(connectorName)
	entry, exists := loadProtectedHookContractEntry(dataDir, connectorName)
	if exists {
		if entry.Connector == "" {
			return protectedSetupExecutableAuthority{}, false
		}
		if selection, supersedes := supersedingProtectedSetupSelection(dataDir, connectorName, entry); supersedes {
			return protectedAuthorityFromSelection(connectorName, selection), true
		}
		if !validSetupSelectedAgentExecutableEvidence(entry, connectorName) {
			return protectedSetupExecutableAuthority{}, false
		}
		return protectedSetupExecutableAuthority{
			path:              entry.AgentExecutable,
			digest:            entry.AgentExecutableSHA256,
			rawVersion:        entry.RawAgentVersion,
			normalizedVersion: entry.NormalizedAgentVersion,
			contractID:        entry.ContractID,
		}, true
	}
	selection, ok := loadSetupAgentSelection(dataDir, connectorName)
	if !ok {
		return protectedSetupExecutableAuthority{}, false
	}
	return protectedAuthorityFromSelection(connectorName, selection), true
}

func protectedAuthorityFromSelection(
	connectorName string,
	selection agentSelectionEvidence,
) protectedSetupExecutableAuthority {
	resolution := ResolveHookContract(connectorName, selection.RawVersion)
	return protectedSetupExecutableAuthority{
		path:              selection.Executable,
		digest:            selection.SHA256,
		rawVersion:        selection.RawVersion,
		normalizedVersion: selection.NormalizedVersion,
		contractID:        resolution.Contract.ContractID,
	}
}

func LoadCachedAgentVersion(dataDir, connectorName string) string {
	normalizedName := normalizeConnectorName(connectorName)
	if runtime.GOOS == "windows" && normalizedName == "codex" {
		if entry, exists := loadProtectedCodexContractEntry(dataDir); exists {
			if validCodexAgentExecutableEvidence(entry) {
				return strings.TrimSpace(entry.RawAgentVersion)
			}
			// Once a Codex contract exists it is the only runtime authority.
			// Missing/legacy executable evidence requires an explicit repair and
			// must never fall back to an automatic discovery cache or receipt.
			return ""
		}
		if selection, ok := loadSetupAgentSelection(dataDir, normalizedName); ok {
			return selection.RawVersion
		}
		return ""
	}
	if normalizedName == "hermes" || normalizedName == "opencode" || normalizedName == "amp" {
		if runtime.GOOS == "windows" {
			authority, ok := loadProtectedSetupExecutableAuthority(dataDir, normalizedName)
			if !ok {
				return ""
			}
			return strings.TrimSpace(authority.rawVersion)
		}
		if selection, ok := loadSetupAgentSelection(dataDir, normalizedName); ok {
			return selection.RawVersion
		}
	}
	signal, ok := loadCachedAgentSignal(dataDir, connectorName)
	if !ok {
		return ""
	}
	return strings.TrimSpace(signal.Version)
}

// LoadCachedAgentExecutable is retained as a compatibility name for setup
// callers. On Windows, native executable-inspecting connectors never grant
// authority from agent_discovery.json: an existing install uses its protected,
// version/contract-bound lock entry, while a fresh install may consume the
// short-lived setup-selected receipt. The connector revalidates source,
// product, path, ACL, and digest before launch. Other platforms retain their
// established discovery-cache behavior.
func LoadCachedAgentExecutable(dataDir, connectorName string) string {
	normalizedName := normalizeConnectorName(connectorName)
	if runtime.GOOS == "windows" && normalizedName == "codex" {
		if entry, exists := loadProtectedCodexContractEntry(dataDir); exists {
			if validCodexAgentExecutableEvidence(entry) {
				return strings.TrimSpace(entry.AgentExecutable)
			}
			return ""
		}
		if selection, ok := loadSetupAgentSelection(dataDir, normalizedName); ok {
			return selection.Executable
		}
		return ""
	}
	if normalizedName == "hermes" || normalizedName == "opencode" || normalizedName == "amp" {
		if runtime.GOOS == "windows" {
			authority, ok := loadProtectedSetupExecutableAuthority(dataDir, normalizedName)
			if !ok {
				return ""
			}
			return strings.TrimSpace(authority.path)
		}
		if selection, ok := loadSetupAgentSelection(dataDir, normalizedName); ok {
			return selection.Executable
		}
	}
	signal, ok := loadCachedAgentSignal(dataDir, connectorName)
	if !ok {
		return ""
	}
	return strings.TrimSpace(signal.BinaryPath)
}

func loadProtectedCodexContractEntry(dataDir string) (HookContractLockEntry, bool) {
	entry, fileExists := loadProtectedHookContractEntry(dataDir, "codex")
	if entry.Connector == "" {
		return HookContractLockEntry{}, fileExists
	}
	if _, supersedes := supersedingCodexSetupSelection(dataDir, entry); supersedes {
		// The short-lived receipt is explicit repair authority, not discovery
		// cache authority. Returning exists=false makes the existing callers use
		// that receipt and lets policy validation re-check its exact path, ACL,
		// version, and digest before any hook registration is changed.
		return HookContractLockEntry{}, false
	}
	return entry, true
}

func loadProtectedHookContractEntry(dataDir, connectorName string) (HookContractLockEntry, bool) {
	path := filepath.Join(dataDir, hookContractLockFile)
	_, statErr := os.Lstat(path)
	fileExists := statErr == nil || !os.IsNotExist(statErr)
	data, valid := readStablePrivateStateFile(dataDir, hookContractLockFile, hookContractLockMaxBytes)
	if !valid {
		return HookContractLockEntry{}, fileExists
	}
	var lock hookContractLock
	if err := json.Unmarshal(data, &lock); err != nil || lock.Version < 1 || lock.Version > hookContractLockVersion {
		// The file exists but is malformed/unsupported. Return exists=true so
		// callers fail closed instead of treating it as a fresh installation.
		return HookContractLockEntry{}, true
	}
	entry, ok := lock.Connectors[normalizeConnectorName(connectorName)]
	if !ok {
		return HookContractLockEntry{}, false
	}
	return entry, true
}

// supersedingCodexSetupSelection returns a fresh explicit setup receipt only
// when it can safely replace the existing Windows Codex lock. Invalid or
// expired receipts are rejected by loadSetupAgentSelection. A valid lock keeps
// authority unless the receipt is newer, or was written in the same timestamp
// tick with different evidence. Matching evidence never displaces a freshly
// persisted lock, which hands authority back to hook_contract_lock.json as soon
// as Setup succeeds.
// ErrSetupSelectionSuperseded reports that an explicit setup action recorded a
// newer agent selection than the running gateway's registration owner. A
// setup command that restarts the gateway writes it just before the handoff.
var ErrSetupSelectionSuperseded = errors.New("newer explicit Codex setup selection supersedes the active registration owner")

func supersedingCodexSetupSelection(
	dataDir string,
	entry HookContractLockEntry,
) (agentSelectionEvidence, bool) {
	return supersedingProtectedSetupSelection(dataDir, "codex", entry)
}

// supersedingProtectedSetupSelection lets an explicit, short-lived Windows
// setup action refresh protected executable evidence without allowing passive
// discovery to displace the last sealed lock.
func supersedingProtectedSetupSelection(
	dataDir string,
	connectorName string,
	entry HookContractLockEntry,
) (agentSelectionEvidence, bool) {
	connectorName = normalizeConnectorName(connectorName)
	selection, ok := loadSetupAgentSelection(dataDir, connectorName)
	if !ok {
		return agentSelectionEvidence{}, false
	}
	if !validSetupSelectedAgentExecutableEvidence(entry, connectorName) {
		return selection, true
	}

	selectedAt, selectedErr := time.Parse(time.RFC3339, selection.SelectedAt)
	lockedAt, lockedErr := time.Parse(time.RFC3339, entry.UpdatedAt)
	if selectedErr != nil {
		return agentSelectionEvidence{}, false
	}
	lockedReceiptTick := lockedAt.Truncate(time.Second)
	if lockedErr != nil || selectedAt.After(lockedReceiptTick) {
		return selection, true
	}
	if selectedAt.Equal(lockedReceiptTick) && !protectedSelectionMatchesLock(selection, entry) {
		return selection, true
	}
	return agentSelectionEvidence{}, false
}

func protectedSelectionMatchesLock(selection agentSelectionEvidence, entry HookContractLockEntry) bool {
	return strings.TrimSpace(selection.RawVersion) == strings.TrimSpace(entry.RawAgentVersion) &&
		strings.TrimSpace(selection.NormalizedVersion) == strings.TrimSpace(entry.NormalizedAgentVersion) &&
		sameCodexExecutablePath(selection.Executable, entry.AgentExecutable) &&
		strings.EqualFold(selection.SHA256, entry.AgentExecutableSHA256)
}

func validCodexAgentExecutableEvidence(entry HookContractLockEntry) bool {
	return validSetupSelectedAgentExecutableEvidence(entry, "codex")
}

func validSetupSelectedAgentExecutableEvidence(entry HookContractLockEntry, connectorName string) bool {
	connectorName = normalizeConnectorName(connectorName)
	if entry.Connector != connectorName ||
		entry.AgentExecutableSource != "setup-selected" ||
		strings.ContainsAny(entry.AgentExecutable, "\x00\r\n") ||
		!filepath.IsAbs(entry.AgentExecutable) ||
		filepath.Clean(entry.AgentExecutable) != entry.AgentExecutable ||
		!validLowerHexSHA256(entry.AgentExecutableSHA256) ||
		entry.NormalizedAgentVersion == "" || entry.ContractID == "" {
		return false
	}
	resolution := ResolveHookContract(connectorName, entry.RawAgentVersion)
	return resolution.Status == HookCompatibilityKnown &&
		resolution.NormalizedVersion == entry.NormalizedAgentVersion &&
		resolution.Contract.ContractID == entry.ContractID &&
		entry.CompatibilityStatus == resolution.Status
}

func loadSetupAgentSelection(dataDir, connectorName string) (agentSelectionEvidence, bool) {
	connectorName = normalizeConnectorName(connectorName)
	data, exists := readStablePrivateStateFile(dataDir, agentSelectionFile, agentSelectionMaxBytes)
	if !exists {
		return agentSelectionEvidence{}, false
	}
	var receipt agentSelectionReceipt
	if err := json.Unmarshal(data, &receipt); err != nil ||
		receipt.SchemaVersion != agentSelectionSchemaVersion ||
		receipt.Selections == nil {
		return agentSelectionEvidence{}, false
	}
	if _, err := time.Parse(time.RFC3339, receipt.UpdatedAt); err != nil {
		return agentSelectionEvidence{}, false
	}
	selection, ok := receipt.Selections[connectorName]
	if !ok || selection.Connector != connectorName ||
		selection.Source != "setup-selected" ||
		strings.ContainsAny(selection.Executable, "\x00\r\n") ||
		!filepath.IsAbs(selection.Executable) ||
		filepath.Clean(selection.Executable) != selection.Executable ||
		!validLowerHexSHA256(selection.SHA256) ||
		strings.TrimSpace(selection.RawVersion) == "" ||
		strings.TrimSpace(selection.NormalizedVersion) == "" {
		return agentSelectionEvidence{}, false
	}
	selectedAt, selectedErr := time.Parse(time.RFC3339, selection.SelectedAt)
	expiresAt, expiresErr := time.Parse(time.RFC3339, selection.ExpiresAt)
	now := time.Now().UTC()
	if selectedErr != nil || expiresErr != nil || selectedAt.After(now.Add(agentSelectionClockSkew)) ||
		!expiresAt.After(now) || !expiresAt.After(selectedAt) ||
		expiresAt.Sub(selectedAt) > agentSelectionMaxLifetime {
		return agentSelectionEvidence{}, false
	}
	resolution := ResolveHookContract(connectorName, selection.RawVersion)
	if resolution.Status != HookCompatibilityKnown ||
		resolution.NormalizedVersion != selection.NormalizedVersion {
		return agentSelectionEvidence{}, false
	}
	return selection, true
}

func readStablePrivateStateFile(dataDir, name string, limit int64) ([]byte, bool) {
	if strings.TrimSpace(dataDir) == "" || !filepath.IsAbs(dataDir) || filepath.Base(name) != name {
		return nil, false
	}
	path := filepath.Join(dataDir, name)
	before, err := pathidentity.LstatPinned(path)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() > limit {
		return nil, false
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
		return nil, false
	}
	if err := hookAPIValidateDirectory(filepath.Clean(dataDir)); err != nil {
		return nil, false
	}
	if err := hookAPIValidateOwner(path, before); err != nil {
		return nil, false
	}
	file, err := openConnectorStateFileWithRetry(path)
	if err != nil {
		return nil, false
	}
	openedBefore, openedBeforeErr := file.Stat()
	if openedBeforeErr != nil || openedBefore.Mode()&os.ModeSymlink != 0 ||
		!openedBefore.Mode().IsRegular() || !os.SameFile(before, openedBefore) {
		_ = file.Close()
		return nil, false
	}
	data, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	openedAfter, openedAfterErr := file.Stat()
	closeErr := file.Close()
	after, statErr := os.Lstat(path)
	if readErr != nil || openedAfterErr != nil || closeErr != nil || statErr != nil || int64(len(data)) > limit ||
		openedAfter.Mode()&os.ModeSymlink != 0 || !openedAfter.Mode().IsRegular() ||
		after.Mode()&os.ModeSymlink != 0 || !after.Mode().IsRegular() ||
		!os.SameFile(before, openedAfter) || !os.SameFile(openedAfter, after) ||
		before.Size() != openedBefore.Size() || openedBefore.Size() != openedAfter.Size() ||
		openedAfter.Size() != after.Size() ||
		!before.ModTime().Equal(openedBefore.ModTime()) ||
		!openedBefore.ModTime().Equal(openedAfter.ModTime()) ||
		!openedAfter.ModTime().Equal(after.ModTime()) {
		return nil, false
	}
	return data, true
}

func validLowerHexSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, char := range value {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

type cachedAgentSignal struct {
	Version    string `json:"version"`
	BinaryPath string `json:"binary_path"`
	Installed  *bool  `json:"installed"`
	Error      string `json:"error"`
	// Identity names the executable the version was read from (the Python
	// _executable_identity: path, size, times, file id, change time).
	Identity []json.RawMessage `json:"identity"`
}

// cachedAgentIdentityFields is the length of a recorded executable identity.
const cachedAgentIdentityFields = 6

// unidentifiedCachedVersionError is the reason recorded for a cached version
// that names no executable. It reads as "not probed" to the refusal text.
const unidentifiedCachedVersionError = "version not probed: the cached version records no executable identity"

// agentVersionProbeErrorMaxBytes bounds the discovery error a refusal quotes.
const agentVersionProbeErrorMaxBytes = 400

// AgentVersionProbeCause is why the last agent discovery found a connector's
// agent binary but recorded no version. Each cause has its own next step, so
// a refusal does not tell a user with a slow or untrusted install to fix PATH
// (GAP-2479). The texts it matches are the ones
// cli/defenseclaw/inventory/agent_discovery.py records.
type AgentVersionProbeCause int

const (
	// AgentVersionProbeUnreadable: the version could not be read for another
	// recorded reason (version metadata, an unidentified Kiro surface).
	AgentVersionProbeUnreadable AgentVersionProbeCause = iota
	// AgentVersionProbeDidNotRun: the binary ran and failed or printed no
	// version (a node script with no node on PATH exits 127).
	AgentVersionProbeDidNotRun
	// AgentVersionProbeTimedOut: the binary did not answer within the probe
	// budget (a cold first start or a busy host).
	AgentVersionProbeTimedOut
	// AgentVersionProbeUntrustedPath: discovery did not run the binary
	// because it is outside the trusted install prefixes.
	AgentVersionProbeUntrustedPath
	// AgentVersionProbeNotProbed: the command that wrote the cache set up
	// other connectors only, so it did not run this agent.
	AgentVersionProbeNotProbed
)

// classifyAgentVersionProbeError reads the whole recorded error (one entry
// per binary candidate, joined by "; "). A timed-out candidate is the one
// discovery selects, so it wins; a trusted candidate that ran and failed wins
// over one that was not run.
func classifyAgentVersionProbeError(detail string) AgentVersionProbeCause {
	switch {
	case strings.Contains(detail, "version probe timed out"):
		return AgentVersionProbeTimedOut
	case strings.Contains(detail, "version not probed"):
		return AgentVersionProbeNotProbed
	case strings.Contains(detail, "version probe exited"),
		strings.Contains(detail, "version probe failed"),
		strings.Contains(detail, "version probe returned empty stdout"):
		return AgentVersionProbeDidNotRun
	case strings.Contains(detail, "not in a trusted install prefix"):
		return AgentVersionProbeUntrustedPath
	default:
		return AgentVersionProbeUnreadable
	}
}

// CachedAgentVersionProbeError returns what the last agent discovery recorded
// when it found the connector's agent binary but could not read its version,
// and why (for example "version probe exited 127: /usr/bin/env: node: No
// such file or directory" for a node script with no node on PATH). A refusal
// of the unversioned agent then names that cause and its own next step
// instead of an agent "holding its settings" (GAP-1167, GAP-2479). It returns
// "" when the cache has a version, records no binary, or records no error.
func CachedAgentVersionProbeError(dataDir, connectorName string) (string, AgentVersionProbeCause) {
	signal, ok := loadCachedAgentSignal(dataDir, connectorName)
	if !ok || strings.TrimSpace(signal.Version) != "" || strings.TrimSpace(signal.BinaryPath) == "" {
		return "", AgentVersionProbeUnreadable
	}
	detail := strings.Join(strings.Fields(signal.Error), " ")
	cause := classifyAgentVersionProbeError(detail)
	if len(detail) <= agentVersionProbeErrorMaxBytes {
		return detail, cause
	}
	cut := agentVersionProbeErrorMaxBytes
	for cut > 0 && !utf8.RuneStart(detail[cut]) {
		cut--
	}
	return detail[:cut] + "...", cause
}

// CachedAgentNotFound reports whether the last agent discovery recorded in
// agent_discovery.json looked for the connector's agent and found no binary.
// A missing cache or entry, or a binary whose version could not be read,
// returns false, so callers keep their default until discovery has positively
// found nothing. init and every setup that picks a connector refresh the cache.
func CachedAgentNotFound(dataDir, connectorName string) bool {
	signal, ok := loadCachedAgentSignal(dataDir, connectorName)
	return ok && signal.Installed != nil && !*signal.Installed && strings.TrimSpace(signal.BinaryPath) == ""
}

// LoadCachedOpenClawSignal is the OpenClaw version and executable the last
// discovery cached, from one read of the cache so the two belong together
// ("" for what it does not record). OpenClaw takes both from the discovery
// cache on every platform (LoadCachedAgentVersion, LoadCachedAgentExecutable).
func LoadCachedOpenClawSignal(dataDir string) (version, binaryPath string) {
	signal, ok := loadCachedAgentSignal(dataDir, "openclaw")
	if !ok {
		return "", ""
	}
	return strings.TrimSpace(signal.Version), strings.TrimSpace(signal.BinaryPath)
}

func loadCachedAgentSignal(dataDir, connectorName string) (cachedAgentSignal, bool) {
	if strings.TrimSpace(dataDir) == "" {
		return cachedAgentSignal{}, false
	}
	// Read as the other connector state files are: on Windows os.ReadFile
	// does not share delete, so while the gateway read the cache (the
	// OpenClaw install policy watch looks every 30 seconds) a discovery's
	// atomic replace of it failed with access denied and the CLI dropped
	// that scan (GAP-1242). A read that fails is no cached signal: no
	// version, never a version that changes anything.
	data, err := readConnectorStateFile(filepath.Join(dataDir, "agent_discovery.json"))
	if err != nil {
		return cachedAgentSignal{}, false
	}
	var payload struct {
		Agents map[string]cachedAgentSignal `json:"agents"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return cachedAgentSignal{}, false
	}
	if payload.Agents == nil {
		return cachedAgentSignal{}, false
	}
	name := normalizeConnectorName(connectorName)
	signal, ok := payload.Agents[name]
	if !ok {
		return cachedAgentSignal{}, false
	}
	// The Kiro hook floor is judged from this version alone, so a version that
	// names no executable (a cache written before discovery recorded one) is
	// never admitted: the file may have changed to one below the floor since.
	// It reads as not probed until discovery reads the agent again and rewrites
	// the entry with its identity. Python judges the identity against the file.
	if name == "kiro" && strings.TrimSpace(signal.Version) != "" && len(signal.Identity) != cachedAgentIdentityFields {
		signal.Version = ""
		signal.Error = unidentifiedCachedVersionError
	}
	return signal, true
}

func loadHookContractLock(dataDir string) hookContractLock {
	if strings.TrimSpace(dataDir) == "" {
		return hookContractLock{Version: 1, Connectors: map[string]HookContractLockEntry{}}
	}
	data, err := readConnectorStateFile(filepath.Join(dataDir, hookContractLockFile))
	if err != nil {
		return hookContractLock{Version: 1, Connectors: map[string]HookContractLockEntry{}}
	}
	var lock hookContractLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return hookContractLock{Version: 1, Connectors: map[string]HookContractLockEntry{}}
	}
	if lock.Connectors == nil {
		lock.Connectors = map[string]HookContractLockEntry{}
	}
	if lock.Version == 0 {
		lock.Version = 1
	}
	return lock
}

func loadHookContractLockForUpdate(
	dataDir string,
	managedEnterprise bool,
) (hookContractLock, error) {
	empty := hookContractLock{Version: 1, Connectors: map[string]HookContractLockEntry{}}
	if strings.TrimSpace(dataDir) == "" {
		return empty, nil
	}
	if managedEnterprise {
		return loadManagedHookContractLock(dataDir)
	}
	data, err := readConnectorStateFile(filepath.Join(dataDir, hookContractLockFile))
	if os.IsNotExist(err) {
		return empty, nil
	}
	if err != nil {
		return hookContractLock{}, err
	}
	var lock hookContractLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return hookContractLock{}, err
	}
	if lock.Version == 0 {
		lock.Version = 1
	}
	if lock.Version < 1 || lock.Version > hookContractLockVersion {
		return hookContractLock{}, fmt.Errorf("unsupported hook contract lock version %d", lock.Version)
	}
	if lock.Connectors == nil {
		lock.Connectors = map[string]HookContractLockEntry{}
	}
	return lock, nil
}

func loadManagedHookContractLock(dataDir string) (hookContractLock, error) {
	return loadManagedHookContractLockForOwner(dataDir, "")
}

func loadManagedHookContractLockForOwner(
	dataDir,
	expectedOwnerSID string,
) (hookContractLock, error) {
	empty := hookContractLock{Version: 1, Connectors: map[string]HookContractLockEntry{}}
	if strings.TrimSpace(dataDir) == "" {
		return empty, nil
	}
	path := filepath.Join(dataDir, hookContractLockFile)
	data, exists, err := readStableManagedRuntimeFileForOwner(
		path,
		"managed hook contract lock",
		true,
		managedHookContractLockMaxBytes,
		expectedOwnerSID,
	)
	if err != nil {
		return hookContractLock{}, err
	}
	if !exists {
		return empty, nil
	}
	var lock hookContractLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return hookContractLock{}, err
	}
	if lock.Version == 0 {
		lock.Version = 1
	}
	if lock.Version < 1 || lock.Version > hookContractLockVersion {
		return hookContractLock{}, fmt.Errorf(
			"unsupported hook contract lock version %d",
			lock.Version,
		)
	}
	if lock.Connectors == nil {
		lock.Connectors = map[string]HookContractLockEntry{}
	}
	return lock, nil
}
