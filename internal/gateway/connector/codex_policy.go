// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
)

// validateCodexManagedAgentExecutable enforces the managed-executable trust
// rule shared by every platform: reject a symlink or non-regular file, then
// require the trusted-file ancestor walk. Keeping one definition here (rather
// than one per build tag) prevents the two managed-executable rules from
// drifting apart.
func validateCodexManagedAgentExecutable(path string, managedEnterprise bool) error {
	if !managedEnterprise {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect selected managed Codex executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("selected managed Codex executable is not a regular file: %s", path)
	}
	if err := managed.ValidateTrustedFilePath(path, "selected managed Codex executable"); err != nil {
		return fmt.Errorf("selected managed Codex executable is untrusted: %w", err)
	}
	return nil
}

const (
	codexPolicyInspectionTimeout = 20 * time.Second
	codexPolicyMessageLimit      = 2 << 20
)

// codexEffectivePolicy is intentionally narrow. DefenseClaw does not try to
// reimplement Codex's layered requirements merger: when a selected Codex
// executable is available, configRequirements/read is the authority for
// system, cloud, legacy managed-config, and MDM composition.
type codexEffectivePolicy struct {
	AllowManagedHooksOnly *bool
	Source                string
	// SourceKind names the policy tier for reports (file, mdm-device,
	// mdm-user, server) where it is known.
	SourceKind string
}

// codexPolicyInspector is replaceable only by package tests. Production uses
// the selected Codex binary and its stable app-server RPC.
var codexPolicyInspector = inspectCodexEffectivePolicy

var codexSystemRequirementsPathForInspection = codexSystemRequirementsPath

var codexSystemRequirementsFileOpen = os.Open

var codexAppServerCommand = func(ctx context.Context, executable string) *exec.Cmd {
	return newCodexAppServerCommand(ctx, executable)
}

// codexAppServerAfterStart runs once the app-server has started; tests use
// it to let a fixture exit before the first request.
var codexAppServerAfterStart = func() {}

// codexAppServerExitWait bounds the wait, after a request could not be
// written, for the app-server's output to close.
const codexAppServerExitWait = 2 * time.Second

// errCodexAppServerNoAnswer marks a Codex app-server that closed its output
// before it answered: it exited at startup and said nothing about the policy.
var errCodexAppServerNoAnswer = errors.New("the Codex app-server exited before answering")

// codexPolicyWarningOutput receives the policy fallback warning; tests replace it.
var codexPolicyWarningOutput io.Writer = os.Stderr

const codexPolicyNoAnswerHint = "if a Codex session is open (for example one that ran out of disk space), quit it, then run: defenseclaw-gateway restart"

// enforceCodexUserHookPolicy prevents Setup from reporting success when Codex
// will ignore the hook source DefenseClaw is about to write. Connector Setup
// uses config.toml and must reject a managed-only policy. Managed Windows
// enrollment publishes machine requirements through the enterprise installer.
func enforceCodexUserHookPolicy(ctx context.Context, opts SetupOpts) error {
	policy, err := codexPolicyInspector(ctx, opts)
	if err != nil {
		// An app-server that ran out of time on a busy host says nothing
		// about the policy, and this runs before Setup writes anything: keep
		// the working hooks and let the gateway retry (GAP-1714).
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return fmt.Errorf("inspect effective Codex managed requirements: %w (%w)", err, ErrAgentVersionProbeTimeout)
		}
		if errors.Is(err, errCodexAppServerNoAnswer) && ctx.Err() == nil {
			return codexPolicyAfterAppServerNoAnswer(opts, err)
		}
		// A Secure Client macOS machine-policy read that fails is logged and
		// treated as absent; the user's hooks stay.
		if opts.ManagedEnterprise && opts.SecureClientHookDelivery &&
			agentPolicyReadTolerated("codex", "requirements", policy.Source, err) {
			return nil
		}
		return fmt.Errorf("inspect effective Codex managed requirements: %w", err)
	}
	return refuseCodexManagedHooksOnly(opts, policy)
}

func refuseCodexManagedHooksOnly(opts SetupOpts, policy codexEffectivePolicy) error {
	if policy.AllowManagedHooksOnly != nil && *policy.AllowManagedHooksOnly {
		reportAgentPolicyBlocksUserHooks("codex", policy.SourceKind, "allow_managed_hooks_only", policy.Source)
		return fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			"Codex user hooks are prohibited by allow_managed_hooks_only from %s; deploy the DefenseClaw hook through the administrator-managed Codex requirements source",
			policy.Source,
		)
	}
	return nil
}

// codexPolicyAfterAppServerNoAnswer handles a Codex app-server that exited
// before it answered. An open Codex session that ran out of disk space leaves
// Codex's state runtime unusable for new Codex processes until it is quit,
// and that aborted the whole gateway start, so every agent stayed fail-closed
// (GAP-1973, GAP-1983). When an earlier setup already admitted these per-user
// Codex hooks through the full effective-requirements read, the documented
// system requirements source decides and the gateway keeps enforcing, with a
// warning. Otherwise Setup refuses before it changes anything and says what
// to do.
func codexPolicyAfterAppServerNoAnswer(opts SetupOpts, cause error) error {
	previous := LoadHookContractLockEntry(opts.DataDir, "codex")
	executable := filepath.Clean(strings.TrimSpace(opts.AgentExecutable))
	if opts.ManagedEnterprise || strings.TrimSpace(opts.DataDir) == "" || previous.Connector == "" ||
		(previous.AgentExecutable != "" && filepath.Clean(previous.AgentExecutable) != executable) {
		return setupRefusedUnchanged{err: fmt.Errorf(
			"inspect effective Codex managed requirements: %w; %s", cause, codexPolicyNoAnswerHint)}
	}
	policy, err := inspectCodexSystemRequirementsForMode(false)
	if err != nil {
		return setupRefusedUnchanged{err: fmt.Errorf(
			"inspect effective Codex managed requirements: %w; system requirements fallback: %v; %s",
			cause, err, codexPolicyNoAnswerHint)}
	}
	if err := refuseCodexManagedHooksOnly(opts, policy); err != nil {
		return err
	}
	fmt.Fprintf(codexPolicyWarningOutput,
		"[guardrail] WARNING: connector codex: could not read Codex's effective managed requirements (%v); kept enforcing the hooks an earlier setup admitted, checked against %s; %s\n",
		cause, policy.Source, codexPolicyNoAnswerHint)
	return nil
}

func inspectCodexEffectivePolicy(ctx context.Context, opts SetupOpts) (codexEffectivePolicy, error) {
	executable := strings.TrimSpace(opts.AgentExecutable)
	if executable != "" && runtime.GOOS != "windows" {
		// An answer the guardian obtained as the user before dropping its
		// euid is used as is; no child is started inside that drop.
		if policy, ok := codexPreinspectedPolicy(executable, codexHomeDir()); ok {
			return codexAttributePolicy(policy), nil
		}
		if codexPolicySpawnUnsafe() {
			executable = ""
		}
	}
	if executable != "" {
		if runtime.GOOS == "windows" {
			validated, err := validateCodexPolicyExecutable(opts)
			if err != nil {
				return codexEffectivePolicy{}, err
			}
			executable = validated
		} else {
			// Preserve the established macOS/Linux discovery contract. Those
			// installers do not create the Windows-only protected selection
			// receipt, but the executable must still be an absolute clean path.
			if strings.ContainsAny(executable, "\x00\r\n") || !filepath.IsAbs(executable) {
				return codexEffectivePolicy{}, fmt.Errorf("selected Codex executable is not absolute: %q", executable)
			}
			executable = filepath.Clean(executable)
		}
		if err := validateCodexManagedAgentExecutable(executable, opts.ManagedEnterprise); err != nil {
			return codexEffectivePolicy{Source: executable}, err
		}
		policy, err := inspectCodexPolicyWithAppServer(ctx, executable, codexHomeDir())
		if err != nil {
			return codexEffectivePolicy{Source: executable}, fmt.Errorf("%s configRequirements/read: %w", executable, err)
		}
		return codexAttributePolicy(policy), nil
	}

	if runtime.GOOS == "windows" && !opts.ManagedEnterprise {
		if _, exists := loadProtectedCodexContractEntry(opts.DataDir); exists {
			return codexEffectivePolicy{}, errors.New( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
				"Codex hook contract is missing valid setup-selected executable evidence; run connector repair",
			)
		}
		if path := filepath.Join(opts.DataDir, agentSelectionFile); strings.TrimSpace(opts.DataDir) != "" {
			if _, err := os.Lstat(path); err == nil || !os.IsNotExist(err) {
				return codexEffectivePolicy{}, errors.New( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
					"Codex setup selection receipt is invalid or expired; rerun fresh trusted setup discovery",
				)
			}
		}

		// A native Windows registration is executable-specific: setup must first
		// select, hash, and protect the exact codex.exe that will own the hook
		// contract. Falling back to a generic system-requirements read here would
		// let Setup publish a lock with no executable evidence, which the next
		// reconcile must correctly reject. Refuse before any registration mutation.
		return codexEffectivePolicy{}, errors.New( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			"Codex policy inspection requires a fresh setup-selected native executable; rerun trusted connector setup or repair",
		)
	}

	// Tests, pre-provisioning, and older Codex installs may not have a runnable
	// app-server path. In that case still honor the documented system source.
	// This fallback deliberately does not claim to have inspected cloud policy.
	return codexPlatformManagedPolicy(inspectCodexSystemRequirementsForMode(opts.ManagedEnterprise))
}

func validateCodexPolicyExecutable(opts SetupOpts) (string, error) {
	executable := strings.TrimSpace(opts.AgentExecutable)
	if strings.ContainsAny(executable, "\x00\r\n") || !filepath.IsAbs(executable) {
		return "", fmt.Errorf("selected Codex executable is not absolute: %q", executable)
	}
	executable = filepath.Clean(executable)
	name := strings.ToLower(filepath.Base(executable))
	extension := strings.ToLower(filepath.Ext(name))
	product := strings.TrimSuffix(name, extension)
	if product != "codex" {
		return "", fmt.Errorf("selected Codex executable has unexpected product name: %s", executable)
	}
	if runtime.GOOS == "windows" {
		if extension != ".exe" {
			return "", fmt.Errorf(
				"selected Codex policy executable is not a native Windows .exe image: %s",
				executable,
			)
		}
	}

	expectedPath := ""
	expectedVersion := ""
	expectedDigest := ""
	if entry, exists := loadProtectedCodexContractEntry(opts.DataDir); exists {
		if !validCodexAgentExecutableEvidence(entry) {
			return "", errors.New("Codex hook contract has invalid setup-selected executable evidence") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		expectedPath = entry.AgentExecutable
		expectedVersion = entry.RawAgentVersion
		expectedDigest = entry.AgentExecutableSHA256
	} else if selection, ok := loadSetupAgentSelection(opts.DataDir, "codex"); ok {
		expectedPath = selection.Executable
		expectedVersion = selection.RawVersion
		expectedDigest = selection.SHA256
	} else {
		return "", errors.New("Codex policy inspection requires protected setup-selected executable evidence") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	if !sameCodexExecutablePath(executable, expectedPath) {
		return "", fmt.Errorf("selected Codex executable does not match protected evidence: %s", executable)
	}
	if strings.TrimSpace(opts.AgentVersion) != strings.TrimSpace(expectedVersion) {
		return "", fmt.Errorf("selected Codex executable evidence is bound to a different agent version (%w)", ErrCodexExecutableChanged)
	}

	info, err := os.Lstat(executable)
	if err != nil {
		return "", fmt.Errorf("inspect selected Codex executable: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("selected Codex executable is not a regular non-link file: %s", executable)
	}
	if err := hookAPIValidateAgentDirectory(filepath.Dir(executable)); err != nil {
		return "", agentInstallNotTrusted(fmt.Errorf("validate selected Codex executable ancestry: %w", err))
	}
	if err := hookAPIValidateOwner(executable, info); err != nil {
		return "", agentInstallNotTrusted(fmt.Errorf("validate selected Codex executable ACL: %w", err))
	}
	stablePath, digest, ok := setupSelectedAgentExecutableEvidence(executable)
	if !ok || !sameCodexExecutablePath(stablePath, executable) {
		return "", fmt.Errorf("selected Codex executable changed during validation: %s", executable)
	}
	if digest != expectedDigest {
		return "", fmt.Errorf("selected Codex executable digest does not match protected evidence: %s (%w)", executable, ErrCodexExecutableChanged)
	}
	return executable, nil
}

// ErrCodexExecutableChanged marks Codex executable evidence that no longer
// matches the executable setup sealed: Codex updated itself (or was
// replaced) since setup. The gateway does not run an executable it did not
// admit, so the next step is setup again, which admits the new version; the
// error says so instead of only "run doctor" (GAP-1884). It is an
// ErrAgentExecutableChanged refusal, so a gateway start stops only Codex
// (GAP-0249).
var ErrCodexExecutableChanged = newAgentExecutableChanged("codex", "Codex")

func sameCodexExecutablePath(left, right string) bool {
	left = filepath.Clean(strings.TrimSpace(left))
	right = filepath.Clean(strings.TrimSpace(right))
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func inspectCodexSystemRequirements() (codexEffectivePolicy, error) {
	return inspectCodexSystemRequirementsForMode(false)
}

func inspectCodexSystemRequirementsForMode(managedEnterprise bool) (codexEffectivePolicy, error) {
	path, err := codexSystemRequirementsPathForInspection()
	if err != nil {
		return codexEffectivePolicy{}, fmt.Errorf("resolve Codex system requirements path: %w", err)
	}
	raw, exists, err := readCodexSystemRequirements(path, managedEnterprise)
	if err != nil {
		return codexEffectivePolicy{Source: path}, fmt.Errorf("read %s: %w", path, err)
	}
	if !exists {
		return codexEffectivePolicy{Source: path}, nil
	}
	if len(raw) > codexPolicyMessageLimit {
		return codexEffectivePolicy{Source: path}, fmt.Errorf("%s exceeds %d bytes", path, codexPolicyMessageLimit)
	}
	var requirements struct {
		AllowManagedHooksOnly *bool `toml:"allow_managed_hooks_only"`
	}
	if err := parseCodexTOML(raw, &requirements); err != nil {
		return codexEffectivePolicy{Source: path}, fmt.Errorf("parse %s: %w", path, err)
	}
	return codexEffectivePolicy{
		AllowManagedHooksOnly: requirements.AllowManagedHooksOnly,
		Source:                path,
	}, nil
}

// readLegacyCodexSystemRequirements is the exact unmanaged reader used before
// Windows enterprise mode existed. It intentionally follows links and reads
// the complete file; the caller applies the historical post-read size check.
func readLegacyCodexSystemRequirements(path string) ([]byte, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func readBoundedCodexSystemRequirements(path string) ([]byte, bool, error) {
	info, err := pathidentity.LstatPinned(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("requirements source is not a regular file")
	}
	if info.Size() > codexPolicyMessageLimit {
		return nil, false, fmt.Errorf("exceeds %d bytes", codexPolicyMessageLimit)
	}
	file, err := codexSystemRequirementsFileOpen(path)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || openedInfo.Size() > codexPolicyMessageLimit {
		return nil, false, fmt.Errorf("requirements source changed identity, type, or exceeds %d bytes", codexPolicyMessageLimit)
	}
	raw, err := io.ReadAll(io.LimitReader(file, codexPolicyMessageLimit+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > codexPolicyMessageLimit {
		return nil, false, fmt.Errorf("exceeds %d bytes", codexPolicyMessageLimit)
	}
	return raw, true, nil
}

type codexRPCEnvelope struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type codexRequirementsReadResult struct {
	Requirements *struct {
		AllowManagedHooksOnly *bool `json:"allowManagedHooksOnly"`
	} `json:"requirements"`
}

type codexRPCEvent struct {
	Envelope codexRPCEnvelope
	Err      error
}

func inspectCodexPolicyWithAppServer(parent context.Context, executable, codexHome string) (policy codexEffectivePolicy, retErr error) {
	return inspectCodexPolicyWithAppServerPrepared(parent, executable, codexHome, nil)
}

// inspectCodexPolicyWithAppServerPrepared lets the caller adjust the child
// (its credentials and environment) before it starts.
func inspectCodexPolicyWithAppServerPrepared(
	parent context.Context,
	executable, codexHome string,
	prepare func(*exec.Cmd),
) (policy codexEffectivePolicy, err error) {
	ctx, cancel := context.WithTimeout(parent, codexPolicyInspectionTimeout)
	defer cancel()
	resultJSON, err := callCodexAppServer(ctx, executable, codexHome, prepare, "configRequirements/read", map[string]any{}, false)
	if err != nil {
		return policy, err
	}
	var result codexRequirementsReadResult
	if err := json.Unmarshal(resultJSON, &result); err != nil {
		return policy, fmt.Errorf("decode configRequirements/read result: %w", err)
	}
	policy.Source = fmt.Sprintf("Codex app-server %s effective requirements", executable)
	if result.Requirements != nil {
		policy.AllowManagedHooksOnly = result.Requirements.AllowManagedHooksOnly
	}
	return policy, nil
}

func callCodexAppServer(ctx context.Context, executable, codexHome string, prepare func(*exec.Cmd), method string, params any, experimental bool) (json.RawMessage, error) {
	cmd := codexAppServerCommand(ctx, executable)
	if prepare != nil {
		prepare(cmd)
	}
	baseEnv := cmd.Env
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	cmd.Env = replaceProcessEnv(baseEnv, "CODEX_HOME", codexHome)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("open stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("open stdout: %w", err)
	}
	stderr := &boundedDiagnosticBuffer{limit: 64 << 10}
	cmd.Stderr = stderr
	cleanup, err := startCodexAppServerTree(cmd)
	if err != nil {
		return nil, fmt.Errorf("start app-server: %w", err)
	}
	defer func() {
		_ = stdin.Close()
		cleanup()
	}()
	codexAppServerAfterStart()

	events := make(chan codexRPCEvent, 3)
	go decodeCodexRPC(stdout, events)

	// A request the app-server never read (a broken pipe: it exited at
	// startup, for example because its runtime is not on PATH) is the same
	// as a closed response stream. It names the program and what it said,
	// not a write error with the wrong next step (GAP-0620).
	sendFailed := func(request string, err error) error {
		closed, stop := context.WithTimeout(ctx, codexAppServerExitWait)
		defer stop()
		if _, waitErr := waitCodexRPC(closed, events, 1); errors.Is(waitErr, errCodexAppServerNoAnswer) {
			return withCodexStderr(fmt.Errorf("%s app-server exited before it read %s: %w (%w)",
				executable, request, err, errCodexAppServerNoAnswer), stderr.String())
		}
		return fmt.Errorf("send %s: %w", request, err)
	}

	encoder := json.NewEncoder(stdin)
	initialize := map[string]any{
		"clientInfo": map[string]string{"name": "defenseclaw", "title": "DefenseClaw", "version": "1"},
	}
	if experimental {
		initialize["capabilities"] = map[string]bool{"experimentalApi": true}
	}
	if err := encoder.Encode(map[string]any{
		"method": "initialize",
		"id":     1,
		"params": initialize,
	}); err != nil {
		return nil, sendFailed("initialize", err)
	}
	if _, err := waitCodexRPC(ctx, events, 1); err != nil {
		return nil, withCodexStderr(err, stderr.String())
	}
	if err := encoder.Encode(map[string]any{"method": "initialized"}); err != nil {
		return nil, sendFailed("initialized", err)
	}
	if err := encoder.Encode(map[string]any{
		"method": method,
		"id":     2,
		"params": params,
	}); err != nil {
		return nil, sendFailed(method, err)
	}
	envelope, err := waitCodexRPC(ctx, events, 2)
	if err != nil {
		return nil, withCodexStderr(err, stderr.String())
	}
	return envelope.Result, nil
}

func decodeCodexRPC(reader io.Reader, events chan<- codexRPCEvent) {
	defer close(events)
	limited := &io.LimitedReader{R: reader, N: codexPolicyMessageLimit + 1}
	decoder := json.NewDecoder(limited)
	seen := map[int]bool{}
	for {
		var envelope codexRPCEnvelope
		if err := decoder.Decode(&envelope); err != nil {
			if limited.N <= 0 {
				err = fmt.Errorf("app-server response exceeds %d bytes", codexPolicyMessageLimit)
			}
			events <- codexRPCEvent{Err: err}
			return
		}
		var id int
		if err := json.Unmarshal(envelope.ID, &id); err != nil || (id != 1 && id != 2) || seen[id] {
			continue
		}
		seen[id] = true
		events <- codexRPCEvent{Envelope: envelope}
	}
}

func waitCodexRPC(
	ctx context.Context,
	events <-chan codexRPCEvent,
	wantID int,
) (codexRPCEnvelope, error) {
	for {
		select {
		case <-ctx.Done():
			return codexRPCEnvelope{}, fmt.Errorf("timed out waiting for response %d: %w", wantID, ctx.Err())
		case event, ok := <-events:
			if !ok {
				return codexRPCEnvelope{}, fmt.Errorf("app-server response stream closed (%w)", errCodexAppServerNoAnswer)
			}
			if event.Err != nil {
				if errors.Is(event.Err, io.EOF) || errors.Is(event.Err, io.ErrUnexpectedEOF) {
					return codexRPCEnvelope{}, fmt.Errorf("read app-server response: %w (%w)", event.Err, errCodexAppServerNoAnswer)
				}
				return codexRPCEnvelope{}, fmt.Errorf("read app-server response: %w", event.Err)
			}
			envelope := event.Envelope
			var id int
			if err := json.Unmarshal(envelope.ID, &id); err != nil {
				return codexRPCEnvelope{}, fmt.Errorf("decode app-server response id: %w", err)
			}
			if id != wantID {
				return codexRPCEnvelope{}, fmt.Errorf("received app-server response %d while waiting for %d", id, wantID)
			}
			if envelope.Error != nil {
				return codexRPCEnvelope{}, fmt.Errorf(
					"RPC %d failed (%d): %s",
					wantID,
					envelope.Error.Code,
					envelope.Error.Message,
				)
			}
			if len(envelope.Result) == 0 {
				return codexRPCEnvelope{}, fmt.Errorf("RPC %d returned no result", wantID)
			}
			return envelope, nil
		}
	}
}

func replaceProcessEnv(env []string, key, value string) []string {
	replaced := make([]string, 0, len(env)+1)
	for _, item := range env {
		separator := strings.IndexByte(item, '=')
		name := item
		if separator >= 0 {
			name = item[:separator]
		}
		matches := name == key
		if runtime.GOOS == "windows" {
			matches = strings.EqualFold(name, key)
		}
		if matches {
			continue
		}
		replaced = append(replaced, item)
	}
	return append(replaced, key+"="+value)
}

func withCodexStderr(err error, stderr string) error {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" {
		return err
	}
	return fmt.Errorf("%w (stderr: %s)", err, stderr)
}

type boundedDiagnosticBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
	limit  int
}

func (w *boundedDiagnosticBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	original := len(p)
	remaining := w.limit - w.buffer.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = w.buffer.Write(p)
	}
	return original, nil
}

func (w *boundedDiagnosticBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buffer.String()
}
