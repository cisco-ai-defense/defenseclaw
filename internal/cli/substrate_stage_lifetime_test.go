// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/workspace"
	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxcli"
)

func TestRunDiscardsUploadStageBeforeLaterSetup(t *testing.T) {
	data := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", data)
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET launcher": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"workspace_max_bytes":1048576}`))
		},
		"POST actors": func(w http.ResponseWriter, r *http.Request) {
			var req api.CreateRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(api.Actor{Atespace: "eng-web", Name: req.Name, Profile: req.Profile})
		},
	}})
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := sandboxcli.ResolveHarness("claude")
	if err != nil {
		t.Fatal(err)
	}
	target := substrateRunTarget{spec: spec, connName: spec.Name, profile: "eng", template: "claude"}
	f := &substrateRunFlags{stageOnce: true}
	defer func() {
		if f.staged != nil {
			f.staged.Close()
		}
	}()
	archives := func() (int, error) {
		matches, err := filepath.Glob(filepath.Join(data, "substrate", "hostcopies", ".preflight-*", "upload.tar"))
		return len(matches), err
	}
	cmd := &cobra.Command{}
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(new(strings.Builder))
	type stageState struct {
		retained bool
		archives int
		err      error
	}
	afterUpload := make(chan stageState, 1)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	finished := make(chan error, 1)
	go func() {
		_, createErr := substrateCreateWith(t.Context(), cmd, s, target, f,
			api.CreateRequest{Name: "stage-boundary", BatchID: "batch"}, project,
			func(_ context.Context, _ *cobra.Command, _ *substrateSession, _ api.Actor, prepared *workspace.PreparedUpload) error {
				if f.staged != prepared {
					return fmt.Errorf("prepared upload was not retained through the send")
				}
				if runtime.GOOS == "windows" {
					n, err := archives()
					if err != nil || n != 1 {
						return fmt.Errorf("Windows staged archives during send = %d, want 1: %v", n, err)
					}
				}
				return nil
			},
			func(context.Context, *cobra.Command, *substrateSession, api.Actor) {
				n, scanErr := archives()
				afterUpload <- stageState{retained: f.staged != nil, archives: n, err: scanErr}
				<-release
			})
		finished <- createErr
	}()
	select {
	case state := <-afterUpload:
		if state.err != nil || state.retained || state.archives != 0 {
			t.Errorf("while later setup is paused: retained=%t archives=%d error=%v", state.retained, state.archives, state.err)
		}
	case err := <-finished:
		t.Fatalf("run returned before later setup: %v", err)
	case <-time.After(2 * time.Minute):
		t.Fatal("run did not reach later setup")
	}
	close(release)
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("run after later setup: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("run did not finish after later setup")
	}
}
