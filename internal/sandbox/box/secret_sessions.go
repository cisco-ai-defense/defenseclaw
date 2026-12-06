//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// Secret values stay in this process. A restarted daemon requires a new
// StartRequest credential before it can begin another session.
type activeSecretSession struct {
	name       string
	id         string
	token      string
	generation uint64
	values     map[string]string
}

type secretState struct {
	secretMu sync.Mutex
	secrets  map[string]activeSecretSession
	sequence uint64
	disabled bool
}

func newSecretState() secretState {
	return secretState{secrets: make(map[string]activeSecretSession)}
}

func (r *Runtime) helperCredentialPath(id string) string {
	return filepath.Join(r.boxRoot, id, "private", "helper.cred")
}

// beginSecretSession installs one fresh helper capability for a Box start.
// The caller must revoke it on every failed launch and after Stop/Delete.
// An audit sink is required before any value can be served.
func (r *Runtime) beginSecretSession(name string, values map[string]string) (string, error) {
	if r.auditSecret == nil || len(values) == 0 {
		return "", errors.New("box secret source: an audited credential plan is required")
	}
	r.mu.Lock()
	rec := r.records[name]
	r.mu.Unlock()
	if rec == nil || !validBoxID(rec.ID) {
		return "", errors.New("box secret source: sandbox record is unavailable")
	}
	for key, value := range values {
		if !credplan.ValidEnvName(key) || !credplan.ValidSecretValue(value) {
			return "", errors.New("box secret source: credential plan is invalid")
		}
	}
	r.secretMu.Lock()
	defer r.secretMu.Unlock()
	if r.disabled {
		return "", errors.New("box secret source: runtime is closing")
	}
	if _, exists := r.secrets[rec.ID]; exists {
		return "", errors.New("box secret source: sandbox session is already active")
	}
	if r.sequence == ^uint64(0) {
		return "", errors.New("box secret source: session generation exhausted")
	}
	file := r.helperCredentialPath(rec.ID)
	privateDir := filepath.Dir(file)
	if !noLinkedComponents(privateDir) {
		return "", errors.New("box secret source: linked directory refused")
	}
	if err := os.MkdirAll(privateDir, 0o700); err != nil {
		return "", fmt.Errorf("box secret source: private directory: %w", err)
	}
	for _, dir := range []string{r.boxRoot, filepath.Dir(privateDir), privateDir} {
		if err := safefile.ValidatePrivateDirectory(dir); err != nil {
			return "", fmt.Errorf("box secret source: private directory: %w", err)
		}
	}
	var random [32]byte
	if _, err := io.ReadFull(r.randomSource, random[:]); err != nil {
		return "", errors.New("box secret source: random capability unavailable")
	}
	token := sandboxapi.BoxHelperTokenPrefix + base64.RawURLEncoding.EncodeToString(random[:])
	if r.masterToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(r.masterToken)) == 1 {
		return "", errors.New("box secret source: helper capability conflicts with the gateway credential")
	}
	if err := safefile.WritePrivate(file, []byte(token)); err != nil {
		return "", fmt.Errorf("box secret source: write helper credential: %w", err)
	}
	if err := safefile.ValidatePrivateFile(file); err != nil {
		return "", fmt.Errorf("box secret source: helper credential is not private: %w", err)
	}
	copyValues := make(map[string]string, len(values))
	for key, value := range values {
		copyValues[key] = value
	}
	r.sequence++
	r.secrets[rec.ID] = activeSecretSession{name: name, id: rec.ID, token: token, generation: r.sequence,
		values: copyValues}
	return file, nil
}

// disableSecretSessions cuts every helper off before Run waits for slow
// lifecycle locks. A lookup that began before this call rechecks its
// generation after the audit and cannot return a value afterward.
func (r *Runtime) disableSecretSessions() {
	r.secretMu.Lock()
	r.disabled = true
	clear(r.secrets)
	r.secretMu.Unlock()
}

// revokeSecretSession disables the callback before removing the helper file.
// A stale file left by a failed removal can never authorize a callback.
func (r *Runtime) revokeSecretSession(id string) error {
	if !validBoxID(id) {
		return errors.New("box secret source: invalid sandbox id")
	}
	r.secretMu.Lock()
	defer r.secretMu.Unlock()
	delete(r.secrets, id)
	file := r.helperCredentialPath(id)
	if !noLinkedComponents(filepath.Dir(file)) {
		return errors.New("box secret source: linked directory refused")
	}
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("box secret source: remove helper credential: %w", err)
	}
	return nil
}

// ResolveBoxSecret checks a bearer against exactly one active Box and one
// declared name. The audit record is committed before the value is returned.
// It records an admitted lookup attempt: a concurrent revocation may still
// withhold the value after the audit succeeds.
func (r *Runtime) ResolveBoxSecret(ctx context.Context, token, id, name string) (string, bool, error) {
	if !validBoxID(id) || !credplan.ValidEnvName(name) || len(name) > 128 {
		return "", false, nil
	}
	r.secretMu.Lock()
	session, ok := r.secrets[id]
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(session.token)) != 1 {
		r.secretMu.Unlock()
		return "", false, nil
	}
	value, ok := session.values[name]
	if !ok {
		r.secretMu.Unlock()
		return "", false, nil
	}
	r.secretMu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if err := r.auditSecret(ctx, session.name, session.id, name); err != nil {
		return "", false, err
	}
	r.secretMu.Lock()
	defer r.secretMu.Unlock()
	current, ok := r.secrets[id]
	if !ok || current.generation != session.generation ||
		subtle.ConstantTimeCompare([]byte(token), []byte(current.token)) != 1 {
		return "", false, nil
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	return value, true, nil
}
