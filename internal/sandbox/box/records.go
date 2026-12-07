// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

const (
	recordVersion  = 1
	maxRecordBytes = 64 << 10
	boxRecordsDir  = "box-records"
)

// record contains only non-secret state needed to recover one Box sandbox.
// The helper credential and rendered launch files remain in its private tree.
type record struct {
	// persisted is process-local: only the caller whose creating intent
	// was saved successfully may publish a layout for this record.
	persisted        bool
	Version          int               `json:"version"`
	Name             string            `json:"name"`
	ID               string            `json:"id"`
	Harness          string            `json:"harness"`
	Phase            string            `json:"phase"`
	Project          string            `json:"project"`
	Pack             string            `json:"pack"`
	Profile          string            `json:"profile"`
	Mode             string            `json:"mode"`
	Options          *boxCreateOptions `json:"options,omitempty"`
	RepoPolicyDigest string            `json:"repo_policy_digest,omitempty"`
	// PendingPolicyDigest is committed only when a restart becomes ready.
	// A failed or interrupted restart keeps the policy of the prior stop.
	PendingPolicyDigest string    `json:"pending_policy_digest,omitempty"`
	Restarting          bool      `json:"restarting,omitempty"`
	Tier                string    `json:"tier"`
	CreatedAt           time.Time `json:"created_at"`
	StartedAt           time.Time `json:"started_at"`
	BindingID           string    `json:"binding_id"`
	// ScopeInvocation binds this record to one systemd scope invocation.
	ScopeInvocation string `json:"scope_invocation"`
	// ScopeNonce is saved before launch and copied into the systemd unit
	// description, covering a crash before InvocationID can be saved.
	ScopeNonce string `json:"scope_nonce"`
}

func validBoxID(id string) bool {
	if len(id) != 15 || !strings.HasPrefix(id, "bx-") {
		return false
	}
	for _, c := range id[3:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validScopeInvocation(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (r record) valid(name string) bool {
	return r.Version == recordVersion && r.Name == name && openshell.ValidSandboxName(name) &&
		validBoxID(r.ID) && (r.Harness == "claudecode" || r.Harness == "codex") &&
		(r.Phase == "creating" || r.Phase == "ready" || r.Phase == "stopped" || r.Phase == "error" || r.Phase == "uncertain") &&
		(!r.Restarting || r.Phase == "creating" || r.Phase == "ready" || r.Phase == "error" || r.Phase == "uncertain") &&
		(r.PendingPolicyDigest == "" || r.Restarting && sandboxapi.ValidRepoPolicyDigest(r.PendingPolicyDigest)) &&
		filepath.IsAbs(r.Project) && filepath.Clean(r.Project) == r.Project &&
		(r.Mode == "mount" || r.Mode == "copy") && r.Tier == "user" && !r.CreatedAt.IsZero() &&
		(r.Phase != "ready" || (!r.StartedAt.IsZero() && validScopeInvocation(r.ScopeInvocation) && validScopeInvocation(r.ScopeNonce))) &&
		(r.ScopeInvocation == "" || validScopeInvocation(r.ScopeInvocation)) &&
		(r.ScopeNonce == "" || validScopeInvocation(r.ScopeNonce)) &&
		(r.Phase != "uncertain" || (validScopeInvocation(r.ScopeNonce) && r.ScopeInvocation == ""))
}

type recordStore struct {
	dataDir string
	dir     string
	// afterSave injects a post-publication failure in recovery tests.
	afterSave func(*record) error
}

func newRecordStore(dataDir string) recordStore {
	return recordStore{dataDir: dataDir, dir: filepath.Join(dataDir, "sandbox", boxRecordsDir)}
}

func (s recordStore) path(name string) (string, error) {
	if !openshell.ValidSandboxName(name) {
		return "", fmt.Errorf("box record: invalid sandbox name %q", name)
	}
	return filepath.Join(s.dir, name+".json"), nil
}

// privateDirectoryChain rejects a linked ancestor before a read or write can
// follow it into another user's state. Only the data and Box state dirs need
// owner-only protection; system ancestors such as /home remain shareable.
func (s recordStore) privateParentChain() error {
	for path := s.dataDir; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("box records: linked path component %s", filepath.Base(path))
		}
		if parent := filepath.Dir(path); parent == path {
			break
		}
	}
	for _, path := range []string{s.dataDir, filepath.Join(s.dataDir, "sandbox")} {
		if err := safefile.ValidatePrivateDirectory(path); err != nil {
			return fmt.Errorf("box records: directory is not private: %w", err)
		}
	}
	return nil
}

func (s recordStore) privateDirectoryChain() error {
	if err := s.privateParentChain(); err != nil {
		return err
	}
	if err := safefile.ValidatePrivateDirectory(s.dir); err != nil {
		return fmt.Errorf("box records: directory is not private: %w", err)
	}
	return nil
}

type recordLoad struct {
	records         []*record
	bindingIndexes  map[string]bindingIndex
	bindingIndexErr error
	failedNames     map[string]bool
	unavailable     bool
	errs            []error
	// An unreadable inventory cannot prove that an unrelated backend owns a
	// name. A failed scope with a fully read inventory can be quarantined by
	// its recorded name instead.
	inventorySound   bool
	otherUnavailable bool
	// scopeAttemptFailed limits retries after a delegated scope could not
	// be proved stopped. A damaged directory alone should retry promptly.
	scopeAttemptFailed bool
	scopedUncertain    map[string]bool
	// stoppedScopes is populated only by this process's successful scope
	// reconciliation, never by decoding a private record from disk.
	stoppedScopes map[string]scopeIdentity
}

func (loaded *recordLoad) globalUnavailable() {
	loaded.unavailable = true
	loaded.otherUnavailable = true
}

type scopeIdentity struct {
	id         string
	nonce      string
	invocation string
}

// canonicalObject applies the same exact-key, unique-key and non-null rule
// to every persisted object level. A later typed decode checks value types.
func canonicalObject(data []byte, allowed, required map[string]bool, validate func(string, json.RawMessage) bool) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(allowed))
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return false
		}
		key, ok := keyToken.(string)
		if !ok || !allowed[key] || seen[key] {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) ||
			validate != nil && !validate(key, value) {
			return false
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return false
	}
	for key := range required {
		if !seen[key] {
			return false
		}
	}
	var trailing any
	return errors.Is(dec.Decode(&trailing), io.EOF)
}

func canonicalOptionsJSON(data []byte) bool {
	allowed := map[string]bool{
		"safe": true, "yolo": true, "unmask": true, "host_ports": true,
		"no_mcp": true, "learn": true, "cpu": true, "memory": true, "process_tree": true,
	}
	if !canonicalObject(data, allowed, nil, func(key string, value json.RawMessage) bool {
		if key != "unmask" && key != "host_ports" {
			return true
		}
		var elements []json.RawMessage
		if err := json.Unmarshal(value, &elements); err != nil || elements == nil {
			return false
		}
		for _, element := range elements {
			if bytes.Equal(bytes.TrimSpace(element), []byte("null")) {
				return false
			}
		}
		return true
	}) {
		return false
	}
	var options boxCreateOptions
	return json.Unmarshal(data, &options) == nil
}

func canonicalRecordJSON(data []byte) bool {
	required := map[string]bool{
		"version": true, "name": true, "id": true, "harness": true, "phase": true,
		"project": true, "pack": true, "profile": true, "mode": true, "tier": true,
		"created_at": true, "started_at": true, "binding_id": true, "scope_invocation": true, "scope_nonce": true,
	}
	allowed := make(map[string]bool, len(required)+4)
	for key := range required {
		allowed[key] = true
	}
	allowed["options"] = true
	allowed["repo_policy_digest"] = true
	allowed["pending_policy_digest"] = true
	allowed["restarting"] = true
	return canonicalObject(data, allowed, required, func(key string, value json.RawMessage) bool {
		return key != "options" || canonicalOptionsJSON(value)
	})
}

// loadAll keeps a valid filename reserved even when its content cannot be
// trusted. A missing records directory is empty; a damaged one holds every
// name until it is repaired.
func (s recordStore) loadAll() recordLoad {
	if _, err := os.Lstat(s.dir); errors.Is(err, fs.ErrNotExist) {
		if err := s.privateParentChain(); err != nil {
			return recordLoad{unavailable: true, errs: []error{err}}
		}
		return recordLoad{failedNames: map[string]bool{}}
	} else if err != nil {
		return recordLoad{unavailable: true, errs: []error{err}}
	}
	if err := s.privateDirectoryChain(); err != nil {
		return recordLoad{unavailable: true, errs: []error{err}}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return recordLoad{unavailable: true, errs: []error{err}}
	}
	out := recordLoad{failedNames: map[string]bool{}}
	ids := map[string]string{}
	for _, entry := range entries {
		name, hasSuffix := strings.CutSuffix(entry.Name(), ".json")
		if !hasSuffix || !openshell.ValidSandboxName(name) {
			continue
		}
		path := filepath.Join(s.dir, entry.Name())
		if entry.IsDir() {
			out.failedNames[name] = true
			out.errs = append(out.errs, fmt.Errorf("box record %s is a directory", name))
			continue
		}
		if err := safefile.ValidatePrivateFile(path); err != nil {
			out.failedNames[name] = true
			out.errs = append(out.errs, fmt.Errorf("box record %s is not private: %w", name, err))
			continue
		}
		data, err := safefile.ReadRegularFileBounded(path, maxRecordBytes)
		if err != nil {
			out.failedNames[name] = true
			out.errs = append(out.errs, fmt.Errorf("box record %s: %w", name, err))
			continue
		}
		if !canonicalRecordJSON(data) {
			out.failedNames[name] = true
			out.errs = append(out.errs, fmt.Errorf("box record %s has invalid keys", name))
			continue
		}
		var r record
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		decodeErr := dec.Decode(&r)
		var trailing any
		if decodeErr == nil && !errors.Is(dec.Decode(&trailing), io.EOF) {
			decodeErr = errors.New("trailing JSON")
		}
		if decodeErr != nil || !r.valid(name) {
			out.failedNames[name] = true
			out.errs = append(out.errs, fmt.Errorf("box record %s is malformed", name))
			continue
		}
		if other := ids[r.ID]; other != "" {
			out.failedNames[name], out.failedNames[other] = true, true
			out.errs = append(out.errs, fmt.Errorf("box records %s and %s claim one id", other, name))
			for i, prior := range out.records {
				if prior.Name == other {
					out.records = append(out.records[:i], out.records[i+1:]...)
					break
				}
			}
			continue
		}
		ids[r.ID] = name
		out.records = append(out.records, &r)
	}
	sort.Slice(out.records, func(i, j int) bool { return out.records[i].Name < out.records[j].Name })
	return out
}

func (s recordStore) save(r *record) error {
	if r == nil || !r.valid(r.Name) {
		return errors.New("box record: invalid state")
	}
	path, err := s.path(r.Name)
	if err != nil {
		return err
	}
	if err := s.privateParentChain(); err != nil {
		return err
	}
	if err := os.Mkdir(s.dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := s.privateDirectoryChain(); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(data)+1 > maxRecordBytes {
		return errors.New("box record: state exceeds the recovery read limit")
	}
	if err := safefile.WritePrivate(path, append(data, '\n')); err != nil {
		return err
	}
	if s.afterSave != nil {
		return s.afterSave(r)
	}
	return nil
}
