//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestBoxSecretSessionRejectsGatewayMasterAlias(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000001")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	random := bytes.Repeat([]byte{0x42}, 32)
	master := sandboxapi.BoxHelperTokenPrefix + base64.RawURLEncoding.EncodeToString(random)
	rt, err := New(Options{DataDir: store.dataDir, MasterToken: master,
		AuditSecret: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	rt.randomSource = bytes.NewReader(random)
	if _, err := rt.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": "fixture-model-secret"}); err == nil {
		t.Fatal("a helper capability equal to the gateway master credential was minted")
	}
	if _, err := os.Lstat(rt.helperCredentialPath(rec.ID)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("conflicting helper capability reached disk")
	}
}

func TestBoxSecretSessionCannotRestartAfterRuntimeShutdown(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("held", "bx-000000000101")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir,
		AuditSecret: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	r.disableSecretSessions()
	if _, err := r.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": "fixture-value"}); err == nil {
		t.Fatal("helper session was minted after runtime shutdown")
	}
	if _, err := os.Lstat(r.helperCredentialPath(rec.ID)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("helper credential file was published after shutdown: %v", err)
	}
}

func TestBoxModelCredentialLivesUntilSessionRevocation(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000024")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	r, err := New(Options{DataDir: store.dataDir,
		AuditSecret: func(context.Context, string, string, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	const value = "fixture-model-value"
	file, err := r.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": value})
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	r.secretMu.Lock()
	_, active := r.secrets[rec.ID]
	r.secretMu.Unlock()
	if !active {
		t.Fatal("active Box session was not registered")
	}
	got, ok, err := r.ResolveBoxSecret(context.Background(), string(token), rec.ID, "ANTHROPIC_API_KEY")
	if err != nil || !ok || got != value {
		t.Fatalf("active Box credential expired mid-session: ok=%t err=%v", ok, err)
	}
	if err := r.revokeSecretSession(rec.ID); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := r.ResolveBoxSecret(context.Background(), string(token), rec.ID, "ANTHROPIC_API_KEY"); err != nil || ok || got != "" {
		t.Fatal("revoked Box credential answered")
	}
}

func TestBoxSecretRevocationDoesNotWaitForAuditAndWithholdsLateValue(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000029")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	r, err := New(Options{DataDir: store.dataDir,
		AuditSecret: func(context.Context, string, string, string) error {
			close(entered)
			<-release
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	file, err := r.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": "fixture-value"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		value string
		ok    bool
		err   error
	}
	resolved := make(chan answer, 1)
	go func() {
		value, ok, err := r.ResolveBoxSecret(context.Background(), string(token), rec.ID, "ANTHROPIC_API_KEY")
		resolved <- answer{value, ok, err}
	}()
	<-entered
	revoked := make(chan error, 1)
	go func() { revoked <- r.revokeSecretSession(rec.ID) }()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		close(release)
		<-revoked
		t.Fatal("Box credential revocation waited for the audit sink")
	}
	close(release)
	got := <-resolved
	if got.err != nil || got.ok || got.value != "" {
		t.Fatalf("revoked Box credential was delivered after audit: ok=%t err=%v", got.ok, got.err)
	}
}

func TestBoxAuditedLookupCannotCrossReplacementSession(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000031")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var audits atomic.Int32
	r, err := New(Options{DataDir: store.dataDir, AuditSecret: func(context.Context, string, string, string) error {
		if audits.Add(1) == 1 {
			close(entered)
			<-release
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	// Repeat the random source to make the second session's bearer equal
	// to the first. The generation must still withhold its old lookup.
	r.randomSource = bytes.NewReader(bytes.Repeat([]byte{0x42}, 64))
	firstFile, err := r.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": "first-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(firstFile)
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		value string
		ok    bool
		err   error
	}
	old := make(chan answer, 1)
	go func() {
		value, ok, err := r.ResolveBoxSecret(context.Background(), string(token), rec.ID, "ANTHROPIC_API_KEY")
		old <- answer{value, ok, err}
	}()
	<-entered
	if err := r.revokeSecretSession(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": "second-fixture"}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if got := <-old; got.err != nil || got.ok || got.value != "" {
		t.Fatalf("old audited lookup crossed a replacement session: %+v", got)
	}
	if value, ok, err := r.ResolveBoxSecret(context.Background(), string(token), rec.ID, "ANTHROPIC_API_KEY"); err != nil || !ok || value != "second-fixture" {
		t.Fatalf("replacement session did not answer its own lookup: ok=%t err=%v", ok, err)
	}
}

func TestBoxSecretSessionIsScopedAuditedAndRevoked(t *testing.T) {
	store := testRecordStore(t)
	rec := testRecord("alpha", "bx-000000000001")
	if err := store.save(rec); err != nil {
		t.Fatal(err)
	}
	audits := 0
	auditFails := false
	var logs, auditRows bytes.Buffer
	newRuntime := func() *Runtime {
		t.Helper()
		rt, err := New(Options{DataDir: store.dataDir,
			Logf: func(format string, args ...any) {
				_, _ = fmt.Fprintf(&logs, format, args...)
			},
			AuditSecret: func(_ context.Context, name, id, key string) error {
				if name != rec.Name || id != rec.ID || key != "ANTHROPIC_API_KEY" {
					t.Fatal("secret audit scope changed")
				}
				if auditFails {
					return errors.New("audit unavailable")
				}
				audits++
				_, _ = fmt.Fprintf(&auditRows, "%s %s %s\n", name, id, key)
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	rt := newRuntime()
	if _, err := rt.beginSecretSession(rec.Name, nil); err == nil {
		t.Fatal("absent model credential plan was accepted")
	}
	const value = "fixture-model-secret"
	file, err := rt.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": value})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(file) != "helper.cred" || filepath.Base(filepath.Dir(file)) != "private" ||
		filepath.Base(filepath.Dir(filepath.Dir(file))) != rec.ID ||
		safefile.ValidatePrivateFile(file) != nil {
		t.Fatal("helper credential file is not private under the intended Box")
	}
	tokenBytes, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	token := string(tokenBytes)
	for _, tc := range []struct {
		name, token, id, key string
		want                 bool
	}{
		{"valid", token, rec.ID, "ANTHROPIC_API_KEY", true},
		{"other bearer", "dcbx_other", rec.ID, "ANTHROPIC_API_KEY", false},
		{"other box", token, "bx-000000000002", "ANTHROPIC_API_KEY", false},
		{"other name", token, rec.ID, "OPENAI_API_KEY", false},
	} {
		got, ok, err := rt.ResolveBoxSecret(context.Background(), tc.token, tc.id, tc.key)
		if err != nil || ok != tc.want || (ok && got != value) || (!ok && got != "") {
			t.Fatalf("%s: answer=%t error=%v", tc.name, ok, err)
		}
	}
	if audits != 1 {
		t.Fatalf("audited answers=%d, want one", audits)
	}
	auditFails = true
	if got, ok, err := rt.ResolveBoxSecret(context.Background(), token, rec.ID, "ANTHROPIC_API_KEY"); err == nil || ok || got != "" {
		t.Fatal("audit failure disclosed a credential")
	}
	auditFails = false
	if got, ok, err := rt.ResolveBoxSecret(context.Background(), token, rec.ID, "ANTHROPIC_API_KEY"); err != nil || !ok || got != value {
		t.Fatal("active helper credential became unavailable")
	}
	if err := rt.revokeSecretSession(rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("revoked helper credential remains on disk")
	}
	if got, ok, err := rt.ResolveBoxSecret(context.Background(), token, rec.ID, "ANTHROPIC_API_KEY"); err != nil || ok || got != "" {
		t.Fatal("revoked helper credential answered")
	}

	// A daemon restart never reconstructs a credential plan from disk. The
	// caller supplies the model key anew and receives a fresh capability.
	restarted := newRuntime()
	if got, ok, err := restarted.ResolveBoxSecret(context.Background(), token, rec.ID, "ANTHROPIC_API_KEY"); err != nil || ok || got != "" {
		t.Fatal("daemon restart resurrected the old capability")
	}
	newFile, err := restarted.beginSecretSession(rec.Name, map[string]string{"ANTHROPIC_API_KEY": value})
	if err != nil || newFile != file {
		t.Fatalf("recredential after restart: error=%v", err)
	}
	newToken, err := os.ReadFile(newFile)
	if err != nil || string(newToken) == token {
		t.Fatal("restart reused the helper capability")
	}
	if err := filepath.WalkDir(store.dataDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(value)) {
			return errors.New("raw model credential was persisted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(logs.Bytes(), []byte(value)) || bytes.Contains(auditRows.Bytes(), []byte(value)) {
		t.Fatal("raw model credential appeared in a runtime log or audit row")
	}
}
