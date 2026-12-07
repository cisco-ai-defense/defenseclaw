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

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/backend"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// SandboxController is the sandbox service behind the sandbox REST API
// (/api/v1/sandbox/...): today the OpenShell manager
// (internal/sandbox/openshell/manager), served unwrapped while it is the only
// backend. Errors are *sandboxapi.Error; anything else is reported as
// internal.
type SandboxController = backend.Controller

// SetSandboxController wires (or, with nil, detaches) the sandbox manager.
// Replacing it waits for handlers still using the previous one.
func (a *APIServer) SetSandboxController(c SandboxController) {
	if a == nil {
		return
	}
	a.sandboxCtlMu.Lock()
	a.sandboxCtl = c
	a.sandboxCtlMu.Unlock()
}

// leaseSandboxController pins the current controller for one handler.
func (a *APIServer) leaseSandboxController() (SandboxController, func()) {
	if a == nil {
		return nil, func() {}
	}
	a.sandboxCtlMu.RLock()
	return a.sandboxCtl, a.sandboxCtlMu.RUnlock
}

// sandboxRequestBodyMaxBytes bounds sandbox API request bodies.
const sandboxRequestBodyMaxBytes = 256 << 10

// registerSandboxRoutes mounts the sandbox REST API on the main mux. It
// sits behind the same master-token and CSRF middleware as every other
// route.
func (a *APIServer) registerSandboxRoutes(mux *http.ServeMux) {
	mux.Handle(sandboxapi.PathPrefix, a.sandboxAPIHandler())
}

// sandboxPolicyConfirmKey marks a Get the caller asked to answer with the
// running sandbox's policy confirmed first (sandboxapi.QueryConfirm).
type sandboxPolicyConfirmKey struct{}

func withSandboxPolicyConfirm(ctx context.Context) context.Context {
	return context.WithValue(ctx, sandboxPolicyConfirmKey{}, true)
}

// sandboxPolicyConfirmAsked reports a Get withSandboxPolicyConfirm marked.
func sandboxPolicyConfirmAsked(ctx context.Context) bool {
	asked, _ := ctx.Value(sandboxPolicyConfirmKey{}).(bool)
	return asked
}

// sandboxAPIHandler is the sandbox API's own router.
func (a *APIServer) sandboxAPIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+sandboxapi.PathStatus, a.handleSandboxStatus)
	mux.HandleFunc("GET "+sandboxapi.PathSecret, a.handleSandboxSecret)
	mux.HandleFunc("GET "+sandboxapi.PathSandboxes, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		list, err := c.List(ctx)
		if list == nil {
			list = []sandboxapi.Sandbox{}
		}
		return map[string]any{"sandboxes": list}, err
	}))
	mux.HandleFunc("POST "+sandboxapi.PathSandboxes, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		var req sandboxapi.CreateRequest
		if err := decodeSandboxBody(r, &req, false); err != nil {
			return nil, err
		}
		backend, err := a.checkedSandboxBackend(req.Backend, c)
		if err != nil {
			return nil, err
		}
		if required, ok := c.(interface{ SandboxIngressRequired(string) bool }); ok &&
			required.SandboxIngressRequired(backend) && !a.SandboxIngressLive() {
			return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "shared sandbox ingress is unavailable")
		}
		req.Backend = backend
		return c.Create(ctx, req)
	}))
	mux.HandleFunc("GET "+sandboxapi.PathSandboxes+"/{name}", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		if r.URL.Query().Get(sandboxapi.QueryConfirm) == sandboxapi.ConfirmPolicy {
			ctx = withSandboxPolicyConfirm(ctx)
		}
		return c.Get(ctx, r.PathValue("name"))
	}))
	mux.HandleFunc("GET "+sandboxapi.PathSandboxes+"/{name}/logs", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		lines, err := sandboxapi.ParseRunLogLines(r.URL.Query())
		if err != nil {
			return nil, err
		}
		return c.RunLog(ctx, r.PathValue("name"), lines)
	}))
	mux.HandleFunc("GET "+sandboxapi.PathSandboxes+"/{name}/destinations", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		return c.Destinations(ctx, r.PathValue("name"))
	}))
	mux.HandleFunc("GET "+sandboxapi.PathSandboxes+"/{name}/processes", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		return c.Processes(ctx, r.PathValue("name"))
	}))
	mux.HandleFunc("DELETE "+sandboxapi.PathSandboxes+"/{name}", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		var req sandboxapi.DeleteRequest
		if err := decodeSandboxBody(r, &req, true); err != nil {
			return nil, err
		}
		return c.Delete(ctx, r.PathValue("name"), req)
	}))
	mux.HandleFunc("POST "+sandboxapi.PathSandboxes+"/{name}/{verb}", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		name := r.PathValue("name")
		switch r.PathValue("verb") {
		case "stop":
			var req sandboxapi.StopRequest
			if err := decodeSandboxBody(r, &req, true); err != nil {
				return nil, err
			}
			if req.DiscardUnsynced {
				// The user accepted the loss of what the MicroVM has not
				// synced: only then does a stop go ahead after a failed sync.
				ctx = sandboxapi.WithDiscardUnsynced(ctx)
			}
			return c.Stop(ctx, name)
		case "start":
			var req sandboxapi.StartRequest
			if err := decodeSandboxBody(r, &req, true); err != nil {
				return nil, err
			}
			return c.Start(ctx, name, req)
		case "undo":
			var req sandboxapi.UndoRequest
			if err := decodeSandboxBody(r, &req, true); err != nil {
				return nil, err
			}
			return c.Undo(ctx, name, req)
		case "accept":
			var req sandboxapi.AcceptRequest
			if err := decodeSandboxBody(r, &req, true); err != nil {
				return nil, err
			}
			return c.Accept(ctx, name, req)
		case "review":
			var req sandboxapi.ReviewRequest
			if err := decodeSandboxBody(r, &req, true); err != nil {
				return nil, err
			}
			return c.Review(ctx, name, req)
		case "workspace":
			var req sandboxapi.WorkspaceReport
			if err := decodeSandboxBody(r, &req, false); err != nil {
				return nil, err
			}
			if err := c.ReportWorkspace(ctx, name, req); err != nil {
				return nil, err
			}
			return map[string]string{"status": "recorded"}, nil
		case "disk":
			var req sandboxapi.DiskReport
			if err := decodeSandboxBody(r, &req, false); err != nil {
				return nil, err
			}
			if err := c.ReportDisk(ctx, name, req); err != nil {
				return nil, err
			}
			return map[string]string{"status": "recorded"}, nil
		case "discover":
			var req struct{}
			if err := decodeSandboxBody(r, &req, true); err != nil {
				return nil, err
			}
			return c.Discover(ctx, name)
		default:
			return nil, sandboxapi.Errorf(sandboxapi.CodeNotFound, "unknown sandbox action %q", r.PathValue("verb"))
		}
	}))
	mux.HandleFunc("GET "+sandboxapi.PathApprovals, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		list, err := c.Approvals(ctx, r.URL.Query().Get("sandbox"))
		if list == nil {
			list = []sandboxapi.Approval{}
		}
		return map[string]any{"approvals": list}, err
	}))
	mux.HandleFunc("POST "+sandboxapi.PathApprovals+"/{id}", a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		var d sandboxapi.ApprovalDecision
		if err := decodeSandboxBody(r, &d, false); err != nil {
			return nil, err
		}
		return c.DecideApproval(ctx, r.PathValue("id"), d)
	}))
	mux.HandleFunc("POST "+sandboxapi.PathEgressUnblock, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		var req sandboxapi.UnblockRequest
		if err := decodeSandboxBody(r, &req, false); err != nil {
			return nil, err
		}
		ctx, err := a.sandboxContextForName(ctx, req.Sandbox, c)
		if err != nil {
			return nil, err
		}
		return c.Unblock(ctx, req)
	}))
	mux.HandleFunc("POST "+sandboxapi.PathPolicyDecision, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		var req sandboxapi.PolicyDecisionRequest
		if err := decodeSandboxBody(r, &req, false); err != nil {
			return nil, err
		}
		ctx, err := a.sandboxContextForName(ctx, req.Sandbox, c)
		if err != nil {
			return nil, err
		}
		return c.PolicyDecision(ctx, req)
	}))
	mux.HandleFunc("GET "+sandboxapi.PathPolicyRendered, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			return nil, sandboxapi.Errorf(sandboxapi.CodeInvalid, "name the sandbox: ?name=<sandbox>")
		}
		return c.RenderedPolicy(ctx, name)
	}))
	mux.HandleFunc("GET "+sandboxapi.PathPolicyExplain, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		req := sandboxapi.ParseExplainQuery(r.URL.Query())
		if req.Sandbox == "" || strings.TrimSpace(req.Backend) != "" {
			backend, err := a.checkedSandboxBackend(req.Backend, c)
			if err != nil {
				return nil, err
			}
			req.Backend = backend
		}
		ex, err := c.Explain(ctx, req)
		if ex != nil && ex.Backend == "" {
			if req.Sandbox != "" {
				return nil, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "the owning sandbox backend did not identify its explanation")
			} else {
				ex.Backend = req.Backend
			}
		}
		return ex, err
	}))
	mux.HandleFunc("POST "+sandboxapi.PathPolicyTest, a.sandboxCall(func(ctx context.Context, c SandboxController, r *http.Request) (any, error) {
		var req sandboxapi.PolicyTestRequest
		if err := decodeSandboxBody(r, &req, false); err != nil {
			return nil, err
		}
		ctx, err := a.sandboxContextForName(ctx, req.Sandbox, c)
		if err != nil {
			return nil, err
		}
		return c.PolicyTest(ctx, req)
	}))
	mux.HandleFunc("POST "+sandboxapi.PathReady, a.handleSandboxReady)
	mux.HandleFunc("GET "+sandboxapi.PathActivity, a.handleSandboxActivity)
	mux.HandleFunc(sandboxapi.PathPrefix, func(w http.ResponseWriter, r *http.Request) {
		writeSandboxError(w, sandboxapi.Errorf(sandboxapi.CodeNotFound, sandboxapi.RouteMissingPrefix+"%s %s", r.Method, r.URL.Path))
	})
	return mux
}

// sandboxCall adapts one controller call to a JSON handler.
func (a *APIServer) sandboxCall(fn func(context.Context, SandboxController, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, release := a.leaseSandboxController()
		defer release()
		if c == nil {
			writeSandboxError(w, a.sandboxDisabledError())
			return
		}
		out, err := fn(r.Context(), c, r)
		if err != nil {
			writeSandboxError(w, err)
			return
		}
		a.writeJSON(w, http.StatusOK, out)
	}
}

func (a *APIServer) sandboxDisabledError() *sandboxapi.Error {
	if cfg := a.runtimeConfigSnapshot(); cfg != nil && cfg.Sandbox.Enabled {
		return sandboxapi.Errorf(sandboxapi.CodeUnavailable, "the sandbox subsystem is not running; see `defenseclaw sandbox doctor`")
	}
	st := sandboxapi.Status{GatewayElsewhere: sandboxGatewayElsewhere()}
	return sandboxapi.Errorf(sandboxapi.CodeDisabled, "%s", st.OffMessage())
}

// sandboxGatewayElsewhere is openshell.AnotherAccountsGateway, asked at most
// every 30 s: every sandbox call while sandboxes are off names it, and the
// TUI polls the status. A variable for tests.
var sandboxGatewayElsewhere = func() func() string {
	var (
		mu   sync.Mutex
		at   time.Time
		held string
	)
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		if at.IsZero() || time.Since(at) > 30*time.Second {
			held, at = openshell.AnotherAccountsGateway(), time.Now()
		}
		return held
	}
}()

func (a *APIServer) handleSandboxStatus(w http.ResponseWriter, r *http.Request) {
	backendQuery := r.URL.Query()["backend"]
	if len(backendQuery) > 1 || len(backendQuery) == 1 && strings.TrimSpace(backendQuery[0]) == "" {
		writeSandboxError(w, sandboxapi.Errorf(sandboxapi.CodeInvalid, "status needs one named backend"))
		return
	}
	c, release := a.leaseSandboxController()
	defer release()
	if c == nil {
		if len(backendQuery) != 0 {
			writeSandboxError(w, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "no sandbox backend is registered"))
			return
		}
		cfg := a.runtimeConfigSnapshot()
		st := &sandboxapi.Status{Reason: a.sandboxDisabledError().Message}
		if cfg != nil {
			st.Enabled = cfg.Sandbox.Enabled
		}
		if !st.Enabled {
			st.GatewayElsewhere = sandboxGatewayElsewhere()
		}
		a.stampSandboxBackends(st, cfg)
		st.IngressAddr = a.SandboxIngressAddr()
		st.DaemonUID = daemonUID()
		a.writeJSON(w, http.StatusOK, st)
		return
	}
	cfg := a.runtimeConfigSnapshot()
	configured, selected, _ := selectedRegisteredSandboxBackend(cfg, c)
	if len(backendQuery) == 1 {
		var err error
		selected, err = checkedSandboxBackendWithConfig(cfg, backendQuery[0], c)
		if err != nil {
			writeSandboxError(w, err)
			return
		}
		configured = selected
	}
	// An explicit run can still use a registered backend. Keep its live
	// status, including containment and listener facts, visible to the CLI.
	if selected == "" {
		reason := configuredBackendUnregistered(configured)
		if configured == "" {
			reason = "the configured sandbox backend is invalid"
		}
		st := &sandboxapi.Status{Reason: reason}
		if cfg != nil {
			st.Enabled = cfg.Sandbox.Enabled
		}
		a.writeSandboxStatusOf(w, st, nil, configured, cfg, c)
		return
	}
	var st *sandboxapi.Status
	var err error
	if selector, ok := c.(interface {
		StatusForBackend(context.Context, string) (*sandboxapi.Status, error)
	}); ok {
		st, err = selector.StatusForBackend(r.Context(), selected)
	} else {
		st, err = c.Status(r.Context())
	}
	if st != nil && selected != configured && st.Reason == "" {
		st.Reason = configuredBackendUnregistered(configured)
	}
	a.writeSandboxStatusOf(w, st, err, configured, cfg, c)
}

// configuredBackendUnregistered is the status reason for a configured
// backend this daemon has not registered, worded by the shared backend text.
func configuredBackendUnregistered(configured string) string {
	if configured == sandboxbackend.Box {
		return "the configured sandbox backend cannot run sandboxes: " + sandboxapi.UnregisteredBackendReason(configured)
	}
	return "the configured sandbox backend is " + sandboxapi.UnregisteredBackendReason(configured)
}

func (a *APIServer) writeSandboxStatusOf(w http.ResponseWriter, st *sandboxapi.Status, err error, selected string, cfg *config.Config, controller ...SandboxController) {
	if err != nil {
		writeSandboxError(w, err)
		return
	}
	if st == nil {
		writeSandboxError(w, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "sandbox status is unavailable"))
		return
	}
	a.stampSandboxBackends(st, cfg, controller...)
	if selected != "" {
		st.Backend = selected
	}
	st.DaemonUID = daemonUID()
	st.DockerGroupMissing = openshell.DockerGroupMissingInProcess()
	a.writeJSON(w, http.StatusOK, st)
}

// sandboxReadier is a controller that readies OpenShell for a first run: a
// managed computer's sandbox daemon (managedSandboxController.Ready).
type sandboxReadier interface {
	Ready(ctx context.Context, req sandboxapi.ReadyRequest) (*sandboxapi.Status, error)
}

// handleSandboxReady serves POST ready: the controller readies OpenShell and
// answers the status after it. A controller with nothing to ready (the
// per-user gateway drives the user's own OpenShell) answers the status.
func (a *APIServer) handleSandboxReady(w http.ResponseWriter, r *http.Request) {
	c, release := a.leaseSandboxController()
	defer release()
	if c == nil {
		writeSandboxError(w, a.sandboxDisabledError())
		return
	}
	var req sandboxapi.ReadyRequest
	if err := decodeSandboxBody(r, &req, true); err != nil {
		writeSandboxError(w, err)
		return
	}
	cfg := a.runtimeConfigSnapshot()
	backend, err := checkedSandboxBackendWithConfig(cfg, req.Backend, c)
	if err != nil {
		writeSandboxError(w, err)
		return
	}
	req.Backend = backend
	var st *sandboxapi.Status
	if rc, ok := c.(sandboxReadier); ok {
		st, err = rc.Ready(r.Context(), req)
	} else {
		st, err = c.Status(r.Context())
	}
	a.writeSandboxStatusOf(w, st, err, req.Backend, cfg, c)
}

// daemonUID is the uid this process runs as, for the sandbox doctor's
// same-user check; nil where there is none (Windows).
func daemonUID() *int {
	uid := os.Getuid()
	if uid < 0 {
		return nil
	}
	return &uid
}

// handleSandboxActivity serves the activity feed: buffered events as JSON,
// or with ?follow=true (or Accept: text/event-stream) a server-sent event
// stream that first replays what is buffered after ?since / Last-Event-ID.
func (a *APIServer) handleSandboxActivity(w http.ResponseWriter, r *http.Request) {
	q, err := sandboxapi.ParseActivityQuery(r.URL.Query(), r.Header.Get("Last-Event-ID"))
	if err != nil {
		writeSandboxError(w, err)
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		q.Follow = true
	}
	c, release := a.leaseSandboxController()
	if c == nil {
		release()
		writeSandboxError(w, a.sandboxDisabledError())
		return
	}
	if !q.Follow {
		events := c.ActivitySince(q.Since, q.Sandbox)
		release()
		if events == nil {
			events = []sandboxapi.ActivityEvent{}
		}
		a.writeJSON(w, http.StatusOK, map[string]any{"events": events})
		return
	}
	backlog, events, cancel, ok := c.SubscribeActivity(q.Since, q.Sandbox)
	// The subscription outlives the lease: holding it for the whole stream
	// would block a controller swap until every client disconnects.
	release()
	if !ok {
		if cancel == nil {
			writeSandboxError(w, sandboxapi.Errorf(sandboxapi.CodeUnavailable, "sandbox activity feed is unavailable"))
			return
		}
		writeSandboxError(w, &sandboxapi.Error{Code: sandboxapi.CodeUnavailable, Message: "too many activity streams are open", Status: http.StatusTooManyRequests})
		return
	}
	defer cancel()
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	for _, ev := range backlog {
		if sandboxapi.WriteEvent(w, ev) != nil {
			return
		}
	}
	if _, err := io.WriteString(w, sandboxapi.Heartbeat); err != nil {
		return
	}
	_ = rc.Flush()
	ticker := time.NewTicker(sandboxapi.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-events:
			if !open {
				return
			}
			if sandboxapi.WriteEvent(w, ev) != nil {
				return
			}
			if rc.Flush() != nil {
				return
			}
		case <-ticker.C:
			if _, err := io.WriteString(w, sandboxapi.Heartbeat); err != nil {
				return
			}
			if rc.Flush() != nil {
				return
			}
		}
	}
}

// decodeSandboxBody decodes a JSON body strictly. optional accepts an empty
// body (the zero value).
func decodeSandboxBody(r *http.Request, out any, optional bool) error {
	body := http.MaxBytesReader(nil, r.Body, sandboxRequestBodyMaxBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) && optional {
			return nil
		}
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return &sandboxapi.Error{Code: sandboxapi.CodeInvalid, Message: "request body too large", Status: http.StatusRequestEntityTooLarge}
		}
		return sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid JSON body: %v", err)
	}
	if dec.More() {
		return sandboxapi.Errorf(sandboxapi.CodeInvalid, "invalid JSON body: trailing data")
	}
	return nil
}

func writeSandboxError(w http.ResponseWriter, err error) {
	e := sandboxapi.AsError(err)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		e = &sandboxapi.Error{Code: sandboxapi.CodeUnavailable, Message: "the request was cancelled or timed out", Detail: err.Error(),
			Status: http.StatusGatewayTimeout}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.HTTPStatus())
	_ = json.NewEncoder(w).Encode(e)
}
