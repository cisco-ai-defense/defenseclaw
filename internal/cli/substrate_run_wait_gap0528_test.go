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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/attach"
	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxcli"
)

type cancelAtFullPoolNote struct {
	cancel         context.CancelFunc
	retained       func() bool
	sawNote        bool
	retainedAtNote bool
}

func (w *cancelAtFullPoolNote) Write(p []byte) (int, error) {
	if strings.Contains(string(p), attach.ClusterFullMessage) {
		w.sawNote = true
		w.retainedAtNote = w.retained()
		w.cancel()
	}
	return len(p), nil
}

// GAP-0528: run on a full pool printed an error at once and returned;
// connect waits with "The cluster is full. Waiting for room (Ctrl-C to
// stop)...". A run now waits the same way and starts by itself when room
// appears; Ctrl-C stops the wait with the no-worker message and nothing is
// left behind.
func TestGAP0528RunWaitsForRoomLikeConnect(t *testing.T) {
	oldWait, oldPoll := substrateRunWorkerWait, substrateRunWorkerPoll
	t.Cleanup(func() { substrateRunWorkerWait, substrateRunWorkerPoll = oldWait, oldPoll })
	substrateRunWorkerWait, substrateRunWorkerPoll = time.Minute, 10*time.Millisecond

	var creates, fullFor atomic.Int32
	// afterRefusal runs inside the fake's handler, once the n-th refusal is
	// written: the Ctrl-C below is sent from the wait itself, never from a
	// wall-clock timer (rel-1-0-10 GAP-1452: a 50 ms timer fired before the
	// first request on a loaded box and the run saw a cancelled context, not
	// the cluster-full answer it asserts).
	var afterRefusal atomic.Pointer[func(n int32)]
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"POST actors": func(w http.ResponseWriter, r *http.Request) {
			n := creates.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n <= fullFor.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"Service Unavailable","reason":"no_free_worker"}`))
				if hook := afterRefusal.Load(); hook != nil {
					(*hook)(n)
				}
				return
			}
			var req api.CreateRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.Actor{Atespace: "eng-web", Name: req.Name, Profile: req.Profile})
		},
		"GET actors": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"actors":[]}`))
		},
	}}
	useFakeAdmin(t, f)
	spec, err := sandboxcli.ResolveHarness("claude")
	if err != nil {
		t.Fatal(err)
	}
	s, _ := substrateOpen(nil, nil)
	target := substrateRunTarget{spec: spec, connName: spec.Name, profile: "eng", template: "claude"}
	try := func(ctx context.Context, cmd *cobra.Command) func() (int, error) {
		return func() (int, error) {
			_, err := substrateCreate(ctx, cmd, s, target, &substrateRunFlags{}, api.CreateRequest{Name: "fix"}, "")
			return 0, err
		}
	}

	// Room appears after two refusals: one wait message, then started.
	fullFor.Store(2)
	var errb strings.Builder
	cmd := &cobra.Command{}
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(&errb)
	if _, err := substrateRunWaitingForWorker(t.Context(), cmd, try(t.Context(), cmd)); err != nil {
		t.Fatalf("the run did not start once room appeared: %v", err)
	}
	if creates.Load() != 3 || strings.Count(errb.String(), "The cluster is full. Waiting for room (Ctrl-C to stop)...") != 1 {
		t.Fatalf("creates %d, stderr %q", creates.Load(), errb.String())
	}

	// Ctrl-C during the wait: the no-worker message, no actor made.
	creates.Store(0)
	fullFor.Store(1 << 20)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cancelAfterSecondRefusal := func(n int32) {
		if n == 2 {
			cancel()
		}
	}
	afterRefusal.Store(&cancelAfterSecondRefusal)
	errb.Reset()
	// The wait watches ctx; the requests keep the test context, so the cancel
	// is seen between tries and never as a cancelled request.
	_, err = substrateRunWaitingForWorker(ctx, cmd, try(t.Context(), cmd))
	if err == nil || !strings.Contains(err.Error(), "no free worker") {
		t.Fatalf("Ctrl-C during the wait: %v", err)
	}
	if creates.Load() != 2 {
		t.Fatalf("Ctrl-C after the second refusal: %d creates, want 2 (the wait stopped between tries)", creates.Load())
	}
}

func TestRunRefusesOversizeBeforeCreate(t *testing.T) {
	var creates atomic.Int32
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET launcher": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"workspace_max_bytes":1048576}`))
		},
		"POST actors": func(w http.ResponseWriter, _ *http.Request) {
			creates.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		},
	}})
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	project, err := os.MkdirTemp(home, "dc-upload-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(project)
	dir := filepath.Join(project, "assets")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "image"), make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetErr(new(strings.Builder))
	spec, err := sandboxcli.ResolveHarness("claude")
	if err != nil {
		t.Fatal(err)
	}
	target := substrateRunTarget{spec: spec, connName: spec.Name, profile: "eng", template: "claude"}
	_, err = substrateCreate(t.Context(), cmd, s, target, &substrateRunFlags{}, api.CreateRequest{}, project)
	if creates.Load() != 0 || err == nil || !strings.Contains(err.Error(), "assets/") || !strings.Contains(err.Error(), "--exclude") {
		t.Fatalf("creates %d, error %v", creates.Load(), err)
	}
}

// A run on a full pool tries the create again every few seconds, and every
// try staged the copy again and printed its Upload line again (ten copies on
// a pool that stayed full, and a Ctrl-C at the wait could land in a copy
// being made). A single run stages the folder once: one Upload line, one
// read of the upload limit.
func TestRunOnAFullPoolStagesTheFolderOnce(t *testing.T) {
	oldWait, oldPoll := substrateRunWorkerWait, substrateRunWorkerPoll
	t.Cleanup(func() { substrateRunWorkerWait, substrateRunWorkerPoll = oldWait, oldPoll })
	substrateRunWorkerWait, substrateRunWorkerPoll = time.Minute, 10*time.Millisecond

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var creates, limits atomic.Int32
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET launcher": func(w http.ResponseWriter, _ *http.Request) {
			limits.Add(1)
			_, _ = w.Write([]byte(`{"workspace_max_bytes":1048576}`))
		},
		"POST actors": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if creates.Add(1) == 4 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"Bad Request"}`))
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"Service Unavailable","reason":"no_free_worker"}`))
			if creates.Load() == 3 {
				cancel()
			}
		},
		"GET actors": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"actors":[]}`))
		},
	}})
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	project, err := os.MkdirTemp(home, "dc-upload-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(project)
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := sandboxcli.ResolveHarness("claude")
	if err != nil {
		t.Fatal(err)
	}
	target := substrateRunTarget{spec: spec, connName: spec.Name, profile: "eng", template: "claude"}
	var errb strings.Builder
	cmd := &cobra.Command{}
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(&errb)
	// As runSubstrateRun sets it for a run that is not a batch.
	f := &substrateRunFlags{stageOnce: true}
	defer func() {
		if f.staged != nil {
			f.staged.Close()
		}
	}()
	_, err = substrateRunWaitingForWorker(ctx, cmd, func() (int, error) {
		_, cerr := substrateCreate(t.Context(), cmd, s, target, f, api.CreateRequest{Name: "fix"}, project)
		return 0, cerr
	})
	if err == nil || !strings.Contains(err.Error(), "no free worker") {
		t.Fatalf("a pool that stays full: %v", err)
	}
	if creates.Load() != 3 {
		t.Fatalf("creates %d, want 3", creates.Load())
	}
	if n := strings.Count(errb.String(), "Upload: "); n != 1 || limits.Load() != 1 {
		t.Fatalf("%d Upload lines and %d upload-limit reads over 3 tries, want 1 and 1; stderr %q", n, limits.Load(), errb.String())
	}
	if f.staged == nil {
		t.Fatal("the full-pool refusal discarded the staged copy needed for retry")
	}
	// The next result is not retryable. It must release the retained stage
	// before the run could spend time attached to an agent.
	_, err = substrateCreate(t.Context(), cmd, s, target, f, api.CreateRequest{Name: "fix"}, project)
	if err == nil || f.staged != nil {
		t.Fatalf("non-retryable create: error %v, staged copy retained %t", err, f.staged != nil)
	}
}

func TestRunCommandStagesOnceWithoutCallerSettingIt(t *testing.T) {
	oldWait, oldPoll := substrateRunWorkerWait, substrateRunWorkerPoll
	t.Cleanup(func() { substrateRunWorkerWait, substrateRunWorkerPoll = oldWait, oldPoll })
	substrateRunWorkerWait, substrateRunWorkerPoll = time.Minute, 10*time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var creates, limits atomic.Int32
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET launcher": func(w http.ResponseWriter, _ *http.Request) {
			limits.Add(1)
			_, _ = w.Write([]byte(`{"workspace_max_bytes":1048576}`))
		},
		"POST actors": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"Service Unavailable","reason":"no_free_worker"}`))
			if creates.Add(1) == 3 {
				cancel()
			}
		},
		"GET actors": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"actors":[]}`))
		},
	}})
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(project); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	var errb strings.Builder
	cmd.SetErr(&errb)
	f := &substrateRunFlags{}
	err = runSubstrateRun(cmd, f, []string{"claude"})
	if err == nil || creates.Load() != 3 || limits.Load() != 1 || strings.Count(errb.String(), "Upload: ") != 1 {
		t.Fatalf("run: err=%v creates=%d limits=%d upload lines=%d", err, creates.Load(), limits.Load(), strings.Count(errb.String(), "Upload: "))
	}
	if f.staged != nil {
		t.Fatal("the run returned with a retained stage")
	}
}

func TestRunClearsRetainedStageAfterFullPoolWaitStops(t *testing.T) {
	oldWait, oldPoll := substrateRunWorkerWait, substrateRunWorkerPoll
	t.Cleanup(func() { substrateRunWorkerWait, substrateRunWorkerPoll = oldWait, oldPoll })
	substrateRunWorkerWait, substrateRunWorkerPoll = time.Minute, 10*time.Millisecond
	data := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", data)
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET launcher": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"workspace_max_bytes":1048576}`))
		},
		"POST actors": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"Service Unavailable","reason":"no_free_worker"}`))
		},
		"GET actors": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"actors":[]}`))
		},
	}})
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(project); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &substrateRunFlags{}
	note := &cancelAtFullPoolNote{cancel: cancel, retained: func() bool { return f.staged != nil }}
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(note)
	err = runSubstrateRun(cmd, f, []string{"claude"})
	var full substrateNoWorkerError
	if !errors.As(err, &full) || !note.sawNote || !note.retainedAtNote {
		t.Fatalf("full-pool wait: error=%v note=%t retained at note=%t", err, note.sawNote, note.retainedAtNote)
	}
	if f.staged != nil {
		t.Fatal("a stopped wait returned with its staged upload pointer retained")
	}
	if matches, err := filepath.Glob(filepath.Join(data, "substrate", "hostcopies", ".preflight-*", "upload.tar")); err != nil || len(matches) != 0 {
		t.Fatalf("stopped wait retained upload archives: count=%d error=%v", len(matches), err)
	}
}
