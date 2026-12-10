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
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gatewaylog"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/manager"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
	"github.com/defenseclaw/defenseclaw/internal/vault"
)

// The sandbox ingress is a second listener, on 127.0.0.1:<ingress_port>,
// that OpenShell sandboxes reach as host.openshell.internal. The
// host-networked OpenShell supervisor relays every sandbox connection, so
// all of it arrives from loopback: loopback therefore grants nothing here.
//
// The listener serves only what a sandboxed harness needs: its connector's
// hook route, the Codex notify bridge, the shared inspect endpoints and
// OTLP-HTTP ingest. Every request must carry a sandbox binding credential
// as "Authorization: Bearer dcsb_..." (OpenShell substitutes the real value
// for the placeholder the workload sees). The master gateway token, the
// connector hook tokens and the OTLP path tokens are never accepted, and a
// binding credential is refused by the main API listener in turn.
//
// Middleware, outermost first:
//
//	authenticate  credential -> binding (401); a credential anywhere but
//	              the Authorization header is refused (400); binding +
//	              FSView into ctx
//	trace, request ID (always minted), correlation (identity from the
//	              binding's host user)
//	authorize     route allowlist and connector match (404/403),
//	              per-binding limiter with separate hook, delivery
//	              receipt and OTLP slots (429), in-flight tracking
//	metrics, CSRF, body limit (OTLP far below the host receiver's cap)
//	idempotency   replay of a retried hook post by key
//	mux           hook / notify / inspect / OTLP handlers

const (
	// This fixed, unauthenticated response identifies a sandbox ingress
	// listener to the local managed daemon when a port bind fails. It carries
	// no account, sandbox or process state.
	sandboxIngressIdentityPath   = "/.well-known/defenseclaw-sandbox-ingress"
	sandboxIngressIdentityHeader = "X-DefenseClaw-Sandbox-Ingress"
	sandboxIngressIdentityValue  = "1"
	// SandboxHookIdempotencyHeader carries a retry-stable key on sandbox hook
	// posts. OpenShell's relay occasionally drops a response after the
	// gateway processed the request; the hook retries once with the same key
	// and receives the original verdict instead of a second evaluation.
	SandboxHookIdempotencyHeader = "X-DefenseClaw-Hook-Idempotency-Key"
	// sandboxIdempotentReplayHeader marks a replayed response.
	sandboxIdempotentReplayHeader = "X-DefenseClaw-Idempotent-Replay"

	defaultSandboxIdempotencyTTL = 2 * time.Minute
	// defaultSandboxOTLPMaxBodyBytes caps one sandbox OTLP upload. The
	// receiver buffers the whole body before decoding, so with the
	// limiter's OTLP slots this bounds the memory sandbox telemetry can pin.
	// Harness exporters batch far below it.
	defaultSandboxOTLPMaxBodyBytes int64 = 4 << 20
)

// sandboxIngressShutdownTimeout bounds graceful shutdown. A variable so
// tests can shorten it.
var sandboxIngressShutdownTimeout = 5 * time.Second

// sandboxInspectPaths are the inspect endpoints a binding with
// RouteInspect may call.
var sandboxInspectPaths = []string{
	"/api/v1/inspect/tool",
	"/api/v1/inspect/request",
	"/api/v1/inspect/response",
	"/api/v1/inspect/tool-response",
}

// sandboxOTLPPaths are the header-authenticated OTLP-HTTP signal routes. The
// legacy /otlp/<source>/<token>/ path form is not served: it puts a
// credential in the URL and exists only for exporters that cannot set
// headers, which no sandboxed harness needs.
var sandboxOTLPPaths = []string{"/v1/logs", "/v1/metrics", "/v1/traces"}

// sandboxIdentityHeaders are dropped from every sandbox request. Handlers
// that read identity straight from headers must see only what the binding
// establishes.
var sandboxIdentityHeaders = []string{
	llmEventUserIDHeader, llmEventUserNameHeader,
	"X-User-Id", "X-User-ID", "X-User", "X-User-Name", "X-Username",
}

// SandboxIngressConfig configures the sandbox ingress listener. The sidecar
// supplies it from openshell configuration; this package reads no config
// keys itself.
type SandboxIngressConfig struct {
	// Addr is the loopback host:port to listen on, e.g. 127.0.0.1:18971.
	Addr string
	// Bindings authenticates sandbox credentials. Required.
	Bindings sandboxauth.Matcher
	// Limiter bounds each binding. Nil uses sandboxauth defaults.
	Limiter *sandboxauth.Limiter
	// InFlight counts open requests per binding for quiescence-aware policy
	// batching. Nil creates one; SandboxIngressInFlight returns it.
	InFlight *sandboxauth.InFlight
	// IdempotencyTTL is how long a completed hook response stays
	// replayable. Zero uses two minutes.
	IdempotencyTTL time.Duration
	// FS is the host filesystem FSView reads through. Nil uses the OS.
	FS sandboxauth.FS
	// OTLPMaxBodyBytes caps one OTLP upload. Zero uses 4 MiB; it may not
	// exceed the host receiver's cap.
	OTLPMaxBodyBytes int64
	// OnRequest observes every admitted request after authorization, before
	// its handler runs: the sandbox manager's hook-coverage signal. It runs
	// on the request goroutine and must not block.
	OnRequest func(binding sandboxauth.Binding, route sandboxauth.Route)
	// AdmitBoxBinding checks a matched Box binding against the live Box
	// inventory before any request reaches a hook handler. Nil refuses Box
	// bindings; OpenShell bindings keep their existing admission path.
	// The callback must be nonblocking and must compare the exact binding ID.
	AdmitBoxBinding func(binding sandboxauth.Binding) bool
	// OnHookDecision observes every hook verdict reached for a sandbox
	// binding. It must not block.
	OnHookDecision func(SandboxHookDecision)
	// OnModelAPIError is told of a model API that rejected a sandbox's key
	// (HTTP 401), as the harness's own telemetry reports it
	// (sandboxModelAPIErrorTap). It must not block.
	OnModelAPIError func(SandboxHookDecision)
	// OnListening is told once RunSandboxIngress holds its socket: until
	// then another program may be the one listening on the ingress port.
	OnListening func()
	// EgressUnblock reports whether the sandbox's egress proxy reaches host
	// because the user unblocked it, and the unblock's scope ("sandbox" or
	// "always"). A sandbox verdict decided only by destination rules for
	// hosts it reports is an allow (liftUnblockedDestinations). Nil lifts
	// nothing. It runs on the request goroutine and must not block.
	EgressUnblock func(binding sandboxauth.Binding, host string) (scope string, ok bool)
	// EgressRefusals returns the destinations the sandbox's egress proxy
	// refused a CONNECT to shortly before, that its agent has not been told
	// of, and marks them told. The post-tool hook of a shell or fetch tool
	// call adds them to its context (addSandboxEgressRefusals): the 403
	// body of a refused CONNECT never reaches the agent. Nil tells nothing.
	// It runs on the request goroutine and must not block. In forwarding
	// mode it must not mark them told: the forwarder sends them with each
	// hook call (sandboxrelay.EgressRefusalsHeader), the managed gateway
	// tells the agent, and EgressRefusalsTold marks the ones its answer
	// told of.
	EgressRefusals func(binding sandboxauth.Binding) []SandboxEgressRefusal
	// EgressRefusalsTold marks told, in forwarding mode, the refusals the
	// managed gateway's answer told the agent of. It must not block.
	EgressRefusalsTold func(binding sandboxauth.Binding, told []SandboxEgressRefusal)
	// OnHookFailure observes every authenticated hook or inspect post the
	// ingress answered with a status outside 2xx. Sandbox hooks fail closed
	// on such an answer, so the harness did not do what the hook was about.
	// A hook DefenseClaw failed evaluating (a recovered panic) is answered
	// with a block and reported too, with status 500. A replayed answer to
	// a retried post is not reported again. It runs on the request
	// goroutine and must not block.
	OnHookFailure func(SandboxHookFailure)
	// Relay selects forwarding mode, a standalone managed host's per-user
	// sandbox daemon: after the ingress middleware (binding auth, the
	// credential check, CSRF, body limit, idempotency) every admitted hook,
	// notify, inspect and OTLP call goes to the managed gateway's hook
	// socket and nothing is evaluated here (sandboxRelayForwarder).
	// Registration is then required: the managed registration of a
	// binding's sandbox; a binding without one is refused.
	Relay        sandboxrelay.Client
	Registration func(sandboxauth.Binding) (string, bool)
	// OnGeneration is told the policy generation each relayed answer
	// carries (sandboxrelay.GenerationHeader) and the registration it is
	// for, before the answer goes to the sandbox. It must not block.
	OnGeneration func(registration string, generation uint64)
	// Vault is the account's vault that sandbox hook calls capture secrets
	// into (sandbox_vault_capture.go); nil captures nothing. It is set from
	// sandbox.vault.auto_capture.
	Vault *vault.Store
}

// SandboxHookDecision is one hook verdict for a sandbox binding.
type SandboxHookDecision struct {
	BindingID   string
	SandboxName string
	Connector   string
	// Event is the harness hook event; Tool the tool it concerns.
	Event string
	Tool  string
	// ToolUseID is the harness's per-call ID (Claude Code, Codex and Cursor
	// tool_use_id, OpenCode callID, Amp toolUseID): it pairs a call's
	// pre-tool event with its post-tool event.
	ToolUseID string
	// SessionID and ToolInput are the call's session and tool input (empty
	// when the event carries none). They name a call whose hooks send no
	// per-call ID the gateway reads (Kiro CLI, Copilot CLI, Devin CLI).
	SessionID string
	ToolInput json.RawMessage
	// ResultStatus is the status field a post-tool event reports (Amp's
	// tool.result: done, error or cancelled).
	ResultStatus string
	// Action is the verdict (allow, block, alert, confirm).
	Action     string
	WouldBlock bool
	Severity   string
	// Reason is the plain reason the agent was given (see
	// sandboxVerdictReason): rule metadata, never matched content.
	Reason string
	// ModelError and ModelStatus are the model API failure a turn-ending
	// hook event reports (sandboxModelError): the error class of Claude
	// Code's StopFailure ("authentication_failed") and the HTTP status its
	// message names. Empty for every other event.
	ModelError  string
	ModelStatus int
	// AlertsLow reports that the guardrail profile which decided the call
	// alerts at LOW itself (manager.HookDecision.AlertsLow).
	AlertsLow bool
	// CallRef is manager.ContentRef of SessionID, Tool and ToolInput, set
	// for a relayed call's verdict trailer (the tool input itself never
	// crosses back to the daemon).
	CallRef string
}

// SandboxHookFailure is one authenticated sandbox hook or inspect post the
// ingress answered with an error status.
type SandboxHookFailure struct {
	BindingID   string
	SandboxName string
	Connector   string
	// Route is the route class of the post (hook or inspect).
	Route sandboxauth.Route
	// Status is the HTTP status of the answer, or 500 for a hook
	// DefenseClaw failed evaluating and answered with a fail-closed block.
	Status int
}

type sandboxIngressState struct {
	// life ends when the ingress stops serving (RunSandboxIngressOn).
	lifeMu  sync.Mutex
	life    context.Context
	serving atomic.Bool

	addr     string
	bindings sandboxauth.Matcher
	limiter  *sandboxauth.Limiter
	inFlight *sandboxauth.InFlight
	idem     *hookIdempotencyCache
	fs       sandboxauth.FS
	// otlpMaxBytes is the OTLP request body cap.
	otlpMaxBytes int64
	// onRequest, onHookDecision and onHookFailure are the manager's
	// observers.
	onRequest       func(sandboxauth.Binding, sandboxauth.Route)
	admitBoxBinding func(sandboxauth.Binding) bool
	onHookDecision  func(SandboxHookDecision)
	// onModelAPIError is SandboxIngressConfig.OnModelAPIError.
	onModelAPIError func(SandboxHookDecision)
	onListening     func()
	onHookFailure   func(SandboxHookFailure)
	// egressUnblock is the manager's unblock lookup
	// (SandboxIngressConfig.EgressUnblock).
	egressUnblock func(sandboxauth.Binding, string) (string, bool)
	// egressRefusals is the manager's refusal lookup
	// (SandboxIngressConfig.EgressRefusals).
	egressRefusals func(sandboxauth.Binding) []SandboxEgressRefusal
	// egressRefusalsTold is SandboxIngressConfig.EgressRefusalsTold.
	egressRefusalsTold func(sandboxauth.Binding, []SandboxEgressRefusal)
	// relay, registration and onGeneration are forwarding mode
	// (SandboxIngressConfig.Relay).
	relay        sandboxrelay.Client
	registration func(sandboxauth.Binding) (string, bool)
	onGeneration func(string, uint64)
	// vault is SandboxIngressConfig.Vault.
	vault *vault.Store
	// authFailures bounds auth-failure telemetry. Every sandbox shares one
	// source address, so a flood of bad credentials cannot be told apart
	// per caller; it still gets 401, just not one event per request.
	authFailures *rate.Limiter

	handlerOnce sync.Once
	handler     http.Handler
}

// SetSandboxIngress configures (or, with a zero config, removes) the
// sandbox ingress listener. It validates the address and binding source
// but opens no socket; RunSandboxIngress does.
func (a *APIServer) SetSandboxIngress(cfg SandboxIngressConfig) error {
	if a == nil {
		return errors.New("sandbox ingress: nil API server")
	}
	if cfg.Addr == "" && cfg.Bindings == nil {
		a.sandboxIngressMu.Lock()
		a.sandboxIngress = nil
		a.sandboxIngressMu.Unlock()
		return nil
	}
	if cfg.Bindings == nil {
		return errors.New("sandbox ingress: a binding store is required")
	}
	if err := validateSandboxIngressAddr(cfg.Addr, a.addr); err != nil {
		return err
	}
	if cfg.Relay != nil && cfg.Registration == nil {
		return errors.New("sandbox ingress: forwarding mode needs the registration lookup")
	}
	otlpMaxBytes := cfg.OTLPMaxBodyBytes
	switch {
	case otlpMaxBytes == 0:
		otlpMaxBytes = defaultSandboxOTLPMaxBodyBytes
	case otlpMaxBytes < 0 || otlpMaxBytes > otlpRequestBodyMaxBytes:
		return fmt.Errorf("sandbox ingress: OTLP body cap must be between 1 and %d bytes", otlpRequestBodyMaxBytes)
	}
	st := &sandboxIngressState{
		addr:            cfg.Addr,
		bindings:        cfg.Bindings,
		limiter:         cfg.Limiter,
		inFlight:        cfg.InFlight,
		fs:              cfg.FS,
		otlpMaxBytes:    otlpMaxBytes,
		authFailures:    rate.NewLimiter(10, 20),
		onRequest:       cfg.OnRequest,
		admitBoxBinding: cfg.AdmitBoxBinding,
		onHookDecision:  cfg.OnHookDecision,
		onModelAPIError: cfg.OnModelAPIError,
		onListening:     cfg.OnListening,
		onHookFailure:   cfg.OnHookFailure,
		egressUnblock:   cfg.EgressUnblock,
		egressRefusals:  cfg.EgressRefusals,
		relay:           cfg.Relay,

		egressRefusalsTold: cfg.EgressRefusalsTold,
		registration:       cfg.Registration,
		onGeneration:       cfg.OnGeneration,
		vault:              cfg.Vault,
	}
	if st.limiter == nil {
		st.limiter = sandboxauth.NewLimiter(sandboxauth.DefaultLimiterConfig())
	}
	if st.inFlight == nil {
		st.inFlight = sandboxauth.NewInFlight(nil)
	}
	ttl := cfg.IdempotencyTTL
	if ttl <= 0 {
		ttl = defaultSandboxIdempotencyTTL
	}
	st.idem = newHookIdempotencyCache(ttl, nil)
	a.sandboxIngressMu.Lock()
	a.sandboxIngress = st
	a.sandboxIngressMu.Unlock()
	return nil
}

// SandboxIngressAddr returns the configured ingress address, or "".
func (a *APIServer) SandboxIngressAddr() string {
	if st := a.sandboxIngressState(); st != nil {
		return st.addr
	}
	return ""
}

// SandboxIngressLive reports a listener this server currently owns. A
// configured address alone does not prove that hooks can reach this daemon.
func (a *APIServer) SandboxIngressLive() bool {
	if st := a.sandboxIngressState(); st != nil {
		return st.serving.Load()
	}
	return false
}

// SandboxIngressInFlight returns the in-flight tracker the ingress updates,
// or nil when the ingress is not configured.
func (a *APIServer) SandboxIngressInFlight() *sandboxauth.InFlight {
	if st := a.sandboxIngressState(); st != nil {
		return st.inFlight
	}
	return nil
}

// ForgetSandboxBinding drops per-binding limiter, in-flight and
// idempotency state after the binding is revoked.
func (a *APIServer) ForgetSandboxBinding(bindingID string) {
	st := a.sandboxIngressState()
	if st == nil {
		return
	}
	st.limiter.Forget(bindingID)
	st.inFlight.Forget(bindingID)
	st.idem.forget(bindingID)
}

// SandboxIngressHandler returns the ingress handler chain, for in-process
// use and tests. The route table is built on first use from the connector
// registry, so call it after SetConnectorRegistry.
func (a *APIServer) SandboxIngressHandler() (http.Handler, error) {
	st := a.sandboxIngressState()
	if st == nil {
		return nil, errors.New("sandbox ingress is not configured")
	}
	st.handlerOnce.Do(func() { st.handler = a.newSandboxIngressHandler(st) })
	return st.handler, nil
}

// RunSandboxIngress serves the ingress until ctx ends, then shuts it down
// gracefully. It returns an error when the ingress is not configured or the
// address cannot be bound.
func (a *APIServer) RunSandboxIngress(ctx context.Context) error {
	st := a.sandboxIngressState()
	if st == nil {
		return errors.New("sandbox ingress is not configured")
	}
	if _, err := a.SandboxIngressHandler(); err != nil {
		return err
	}
	ln, err := listenWithRetry(ctx, st.addr, 30*time.Second)
	if err != nil {
		return fmt.Errorf("sandbox ingress: listen %s: %w", st.addr, err)
	}
	return a.RunSandboxIngressOn(ctx, ln)
}

// RunSandboxIngressOn is RunSandboxIngress on a listener the caller bound
// (the managed sandbox daemon binds its ports itself, at the first create).
// It owns ln and closes it.
func (a *APIServer) RunSandboxIngressOn(ctx context.Context, ln net.Listener) error {
	defer func() { _ = ln.Close() }()
	st := a.sandboxIngressState()
	if st == nil {
		_ = ln.Close()
		return errors.New("sandbox ingress is not configured")
	}
	a.startPendingHookRecovery(ctx)
	st.setLife(ctx)
	handler, err := a.SandboxIngressHandler()
	if err != nil {
		_ = ln.Close()
		return err
	}
	if err := ctx.Err(); err != nil {
		_ = ln.Close()
		return err
	}
	st.serving.Store(true)
	defer st.serving.Store(false)
	srv := &http.Server{
		Addr:    st.addr,
		Handler: handler,
		// Hooks may legitimately wait on a verdict (judge, approvals), so
		// there is no write timeout; slow or idle clients are still bounded.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		// Request contexts keep ctx's values but not its cancellation:
		// stopping the ingress must let running hooks finish their verdicts
		// during the shutdown grace period instead of failing them at once.
		BaseContext: func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
	}
	if st.onListening != nil {
		st.onListening()
	}
	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "[sandbox-ingress] listening on %s\n", ln.Addr())
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("sandbox ingress: serve %s: %w", st.addr, err)
		}
		return nil
	case <-ctx.Done():
		st.serving.Store(false)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), sandboxIngressShutdownTimeout)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		if err != nil {
			// Requests still running after the grace period are cut off;
			// closing their connections cancels their contexts.
			_ = srv.Close()
		}
		// Serve may not have taken the listener yet when Shutdown ran:
		// close it here and wait, so the port is free on return.
		_ = ln.Close()
		<-errCh
		if err != nil {
			return fmt.Errorf("sandbox ingress: shutdown %s: %w", st.addr, err)
		}
		return nil
	}
}

func (a *APIServer) sandboxIngressState() *sandboxIngressState {
	if a == nil {
		return nil
	}
	a.sandboxIngressMu.RLock()
	defer a.sandboxIngressMu.RUnlock()
	return a.sandboxIngress
}

// validateSandboxIngressAddr requires a loopback IP literal and an explicit
// port distinct from the main API address. DefenseClaw never listens for
// sandboxes beyond loopback; OpenShell relays host.openshell.internal there.
func validateSandboxIngressAddr(addr, mainAddr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("sandbox ingress: address %q must be host:port: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("sandbox ingress: address %q must be a loopback IP literal", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("sandbox ingress: address %q has an invalid port", addr)
	}
	if n != 0 && listenAddrsMayClash(ip, n, mainAddr) {
		return fmt.Errorf("sandbox ingress: address %q clashes with the main API address %q", addr, mainAddr)
	}
	return nil
}

// listenAddrsMayClash reports whether the main API listen address other may
// occupy the ingress socket ip:port. It errs toward a clash, so a bad pair
// is refused at configuration time instead of failing only after
// listenWithRetry's bind budget:
//
//   - an empty host (":18970") or an unspecified IP binds every address;
//   - "localhost" binds loopback, which is all the ingress ever uses;
//   - any other hostname resolves to addresses unknown here, so the same
//     port alone counts as a clash.
func listenAddrsMayClash(ip net.IP, port int, other string) bool {
	host, otherPort, err := net.SplitHostPort(strings.TrimSpace(other))
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(otherPort)
	if err != nil {
		if p, err = net.LookupPort("tcp", otherPort); err != nil {
			return false
		}
	}
	if p != port {
		return false
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return true
	}
	if otherIP := net.ParseIP(host); otherIP != nil {
		return otherIP.IsUnspecified() || otherIP.Equal(ip)
	}
	if strings.EqualFold(host, "localhost") {
		return ip.IsLoopback()
	}
	return true
}

// sandboxIngressRoute is the route class and connector of one exact path.
type sandboxIngressRoute struct {
	class     sandboxauth.Route
	connector string
}

type sandboxRouteContextKey struct{}

func withSandboxIngressRoute(ctx context.Context, route sandboxauth.Route) context.Context {
	return context.WithValue(ctx, sandboxRouteContextKey{}, route)
}

func sandboxIngressRouteFrom(ctx context.Context) (sandboxauth.Route, bool) {
	route, ok := ctx.Value(sandboxRouteContextKey{}).(sandboxauth.Route)
	return route, ok
}

// sandboxHookOutcome is what a hook handler tells the ingress about its
// answer beyond the status: whether it blocked the call because DefenseClaw
// failed evaluating it (a recovered panic). Such an answer is a 200 block,
// but it is a hook failure all the same (OnHookFailure).
type sandboxHookOutcome struct {
	failedClosed atomic.Bool
}

type sandboxHookOutcomeKey struct{}

func withSandboxHookOutcome(ctx context.Context) (context.Context, *sandboxHookOutcome) {
	outcome := &sandboxHookOutcome{}
	return context.WithValue(ctx, sandboxHookOutcomeKey{}, outcome), outcome
}

// markSandboxHookFailedClosed records that the request's hook answer is a
// fail-closed block. A request without an outcome (host traffic) is left
// alone.
func markSandboxHookFailedClosed(ctx context.Context) {
	if outcome, ok := ctx.Value(sandboxHookOutcomeKey{}).(*sandboxHookOutcome); ok {
		outcome.failedClosed.Store(true)
	}
}

func (a *APIServer) newSandboxIngressHandler(st *sandboxIngressState) http.Handler {
	mux, exact := a.sandboxIngressMux()
	var reg *AgentRegistry
	if a.scannerCfg != nil {
		reg = InstallSharedAgentRegistry(a.scannerCfg.Agent.ID, a.scannerCfg.Agent.Name)
	} else {
		reg = InstallSharedAgentRegistry("", "")
	}
	var h http.Handler = mux
	if st.relay != nil {
		// Forwarding mode: nothing is evaluated on a managed host's daemon.
		h = a.sandboxRelayForwarder(st)
	}
	// A harness's telemetry and notify bodies can carry the prompt: mask
	// capturable credentials before anything relays or stores them.
	h = a.sandboxVaultMaskMiddleware(st, h)
	h = sandboxModelAPIErrorTap(st, h)
	h = st.idem.middleware(h)
	h = apiBodyLimitMiddleware(h, apiRequestBodyMaxBytes, st.otlpMaxBytes)
	h = a.apiCSRFProtect(h)
	h = a.metricsMiddleware(h)
	h = a.sandboxIngressAuthorize(st, exact, h)
	h = CorrelationMiddleware(reg)(h)
	h = sandboxRequestIDMiddleware(h)
	h = inboundTraceContextMiddleware(h)
	authenticated := a.sandboxIngressAuthenticate(st, h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && r.URL.Path == sandboxIngressIdentityPath {
			w.Header().Set(sandboxIngressIdentityHeader, sandboxIngressIdentityValue)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		authenticated.ServeHTTP(w, r)
	})
}

// sandboxIngressMux registers the only handlers the ingress serves and
// returns the exact hook/notify path table. Plugin connectors are excluded:
// a sandbox can only run a reviewed builtin harness.
func (a *APIServer) sandboxIngressMux() (*http.ServeMux, map[string]sandboxIngressRoute) {
	mux := http.NewServeMux()
	exact := make(map[string]sandboxIngressRoute)
	reg := a.connectorRegistry
	if reg == nil {
		reg = sharedDefaultRegistry()
	}
	for _, name := range reg.Names() {
		if !connector.IsKnownBuiltinConnector(name) {
			continue
		}
		conn, ok := reg.Get(name)
		if !ok {
			continue
		}
		if endpoint, ok := conn.(connector.HookEndpoint); ok {
			factory, registered := connectorHookHandlerByName[name]
			path := endpoint.HookAPIPath()
			if registered && path != "" {
				if _, dup := exact[path]; !dup {
					mux.Handle(path, http.HandlerFunc(factory(a)))
					exact[path] = sandboxIngressRoute{class: sandboxauth.RouteHook, connector: name}
				}
			}
		}
		if endpoint, ok := conn.(connector.NotifyEndpoint); ok && name == "codex" {
			path := endpoint.NotifyAPIPath()
			if _, dup := exact[path]; path != "" && !dup {
				mux.HandleFunc(path, a.handleCodexNotify)
				exact[path] = sandboxIngressRoute{class: sandboxauth.RouteNotify, connector: name}
			}
		}
	}
	mux.HandleFunc("/api/v1/inspect/tool", a.handleInspectTool)
	mux.HandleFunc("/api/v1/inspect/request", a.handleInspectRequest)
	mux.HandleFunc("/api/v1/inspect/response", a.handleInspectResponse)
	mux.HandleFunc("/api/v1/inspect/tool-response", a.handleInspectToolResponse)
	mux.HandleFunc("/v1/logs", a.handleOTLPLogs)
	mux.HandleFunc("/v1/metrics", a.handleOTLPMetrics)
	mux.HandleFunc("/v1/traces", a.handleOTLPTraces)
	return mux, exact
}

// sandboxBearer extracts the one Authorization bearer credential. Anything
// ambiguous (several Authorization headers, another scheme) is refused.
func sandboxBearer(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(strings.TrimSpace(values[0]), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

func (a *APIServer) sandboxIngressAuthenticate(st *sandboxIngressState, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := sandboxBearer(r)
		if !ok {
			a.sandboxIngressAuthFailure(st, r, gatewaylog.ErrCodeAuthMissingToken, "missing_token")
			writeSandboxIngressError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		binding, err := st.bindings.Match(token)
		if err != nil {
			a.sandboxIngressAuthFailure(st, r, gatewaylog.ErrCodeAuthInvalidToken, "invalid_token")
			writeSandboxIngressError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if sandboxCredentialOutsideAuthorization(r) {
			// OpenShell substitutes the real credential for its placeholder in
			// every header and in the query string. A header or query value
			// that carries it would be echoed back (request IDs) or persisted
			// to audit sinks, handing the workload the credential it must only
			// ever see as a placeholder.
			a.sandboxIngressAuthFailure(st, r, gatewaylog.ErrCodeAuthInvalidToken, "invalid_token")
			writeSandboxIngressError(w, http.StatusBadRequest,
				"sandbox credentials are accepted only in the Authorization header")
			return
		}
		if strings.HasPrefix(binding.SandboxID, "box:") &&
			(st.admitBoxBinding == nil || !st.admitBoxBinding(binding)) {
			writeSandboxIngressError(w, http.StatusForbidden, "sandbox binding is unavailable")
			return
		}
		view := sandboxauth.NewFSView(binding, st.fs)
		// Keep the confined view on the hook request: guards can read an
		// available before-document here even when a sender predates kit facts.
		ctx := sandboxauth.WithRequest(r.Context(), binding, view)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// sandboxCredentialOutsideAuthorization reports whether anything the
// request carries besides its single Authorization header holds sandbox
// credential material: another header's name or value, the host, the path
// or the query. Percent-encoded and Basic-encoded forms count too.
func sandboxCredentialOutsideAuthorization(r *http.Request) bool {
	return sandboxCredentialOutsideAuthorizationWith(r, "", containsSandboxCredential, containsSandboxCredentialHeaderName)
}

// The main API permits its configured master credential in its two legacy
// header slots even if that credential happens to have a sandbox prefix.
// Ingress passes an empty master and never makes this exception.
func sandboxCredentialOutsideAuthorizationExceptMaster(r *http.Request, master string) bool {
	return sandboxCredentialOutsideAuthorizationWith(r, master, containsMainAPISecretCredential, containsMainAPISecretCredentialHeaderName)
}

func sandboxCredentialOutsideAuthorizationWith(r *http.Request, master string, containsValue, containsName func(string) bool) bool {
	for name, values := range r.Header {
		if name == "Authorization" {
			continue
		}
		// Header names arrive canonicalised, which changes letter case.
		if containsName(name) {
			return true
		}
		for _, value := range values {
			if master != "" && (strings.EqualFold(name, "X-DefenseClaw-Token") || strings.EqualFold(name, "X-DC-Auth")) &&
				constantTimeStringMatch(bearerValue(value), master) {
				continue
			}
			if containsValue(value) {
				return true
			}
		}
	}
	return containsValue(r.Host) ||
		containsValue(r.RequestURI) ||
		containsValue(r.URL.Path) ||
		containsValue(r.URL.RawPath) ||
		containsValue(r.URL.RawQuery)
}

func containsSandboxCredential(s string) bool {
	return containsCredentialPrefix(s, sandboxauth.TokenPrefix) || containsBoxHelperCredential(s)
}

func containsSandboxCredentialHeaderName(name string) bool {
	return containsCredentialPrefix(strings.ToLower(name), sandboxauth.TokenPrefix) ||
		containsBoxHelperCredentialHeaderName(name)
}

// sandboxRequestIDMiddleware is requestIDMiddleware with every
// client-supplied request ID dropped, so the ID is always minted. The
// request ID is echoed in a response header and persisted to every audit
// sink; a sandbox must not choose what either carries.
func sandboxRequestIDMiddleware(next http.Handler) http.Handler {
	inner := requestIDMiddleware(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range clientRequestIDHeaders {
			r.Header.Del(name)
		}
		inner.ServeHTTP(w, r)
	})
}

func (a *APIServer) sandboxIngressAuthFailure(st *sandboxIngressState, r *http.Request, code gatewaylog.ErrorCode, reason string) {
	if !st.authFailures.Allow() {
		return
	}
	a.emitHTTPAuthFailure(r.Context(), r, "sandbox-ingress", code, reason)
}

// sandboxIngressAuthorize admits an authenticated request only on a route
// its binding lists, for its own connector, within its budget.
func (a *APIServer) sandboxIngressAuthorize(
	st *sandboxIngressState,
	exact map[string]sandboxIngressRoute,
	next http.Handler,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		binding, ok := sandboxauth.FromContext(r.Context())
		if !ok {
			writeSandboxIngressError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		route, known := classifySandboxIngressRequest(r, exact, binding)
		if !known {
			writeSandboxIngressError(w, http.StatusNotFound, "not found")
			return
		}
		observed := st.onHookFailure != nil && sandboxRouteFailsClosed(route.class)
		var sw *sandboxStatusRecorder
		if observed {
			sw = &sandboxStatusRecorder{ResponseWriter: w}
			w = sw
		}
		if err := binding.Authorize(route.class, route.connector); err != nil {
			writeSandboxIngressError(w, http.StatusForbidden, err.Error())
			if observed {
				st.observeHookFailure(binding, route, sw, false)
			}
			return
		}
		if st.idem.replayExisting(w, r, binding, route.class) {
			if observed {
				st.observeHookFailure(binding, route, sw, false)
			}
			return
		}
		// A delivery receipt confirms an answer the hook budget already
		// admitted: it takes the receipt bucket (GAP-0490).
		var release func()
		var err error
		pendingHook := route.class == sandboxauth.RouteHook && !claimsSandboxHookReceipt(r)
		switch {
		case route.class == sandboxauth.RouteHook && claimsSandboxHookReceipt(r):
			release, err = st.limiter.AcquireReceipt(binding)
		case pendingHook:
			release, err = st.limiter.AcquirePendingHook(binding)
		default:
			release, err = st.limiter.Acquire(binding, route.class)
		}
		if err != nil {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			reason, message := sandboxHookRefusal(err)
			writeHookRateLimited(w, reason, message)
			if observed {
				st.observeHookFailure(binding, route, sw, false)
			}
			return
		}
		defer release()
		if route.class == sandboxauth.RouteHook {
			// The client can no longer use a receipt after disconnecting.
			// Durable audit completion may continue, but it must not hold the
			// binding's admission slot against the next hook.
			stop := context.AfterFunc(r.Context(), release)
			defer stop()
		}
		end := st.inFlight.Begin(binding.ID)
		defer end()
		if st.onRequest != nil {
			st.onRequest(binding, route.class)
		}

		for _, header := range sandboxIdentityHeaders {
			r.Header.Del(header)
		}
		ctx := withSandboxIngressRoute(r.Context(), route.class)
		if pendingHook {
			ctx = withSandboxHookBudgetCharge(ctx, func(receipt bool) error {
				return st.limiter.ChargeHookBody(binding, receipt)
			})
		}
		ctx, outcome := withSandboxHookOutcome(ctx)
		switch route.class {
		case sandboxauth.RouteHook, sandboxauth.RouteNotify:
			ctx = withAuthenticatedHookConnector(ctx, binding.Connector)
		case sandboxauth.RouteInspect:
			ctx = withAuthenticatedInspectConnector(ctx, binding.Connector)
		case sandboxauth.RouteOTLP:
			// The authenticated source is the binding's connector; the
			// receiver attributes by this header.
			r.Header.Set(otelSourceHeader, binding.Connector)
		}
		ctx = PromoteSessionIfAuthenticated(ctx)
		// Session promotion re-resolves the agent identity from the
		// registry; restore the binding's host user on top of it.
		ctx = contextWithSandboxUser(ctx, binding)
		next.ServeHTTP(w, r.WithContext(ctx))
		// A panicking handler never gets here: the server drops its
		// connection, which the hook sees as a transport failure.
		if observed {
			st.observeHookFailure(binding, route, sw, outcome.failedClosed.Load())
		}
	})
}

// sandboxRouteFailsClosed reports whether the sandbox hooks posting to a
// route class fail closed on an error answer: the connector hooks and the
// inspect scripts do; the Codex notify bridge and the OTLP exporters are
// advisory.
func sandboxRouteFailsClosed(route sandboxauth.Route) bool {
	return route == sandboxauth.RouteHook || route == sandboxauth.RouteInspect
}

// observeHookFailure reports an authenticated hook or inspect post answered
// outside 2xx, or with a fail-closed block (failedClosed, reported as 500),
// unless the answer replays the first answer to a retried post.
func (st *sandboxIngressState) observeHookFailure(binding sandboxauth.Binding, route sandboxIngressRoute, sw *sandboxStatusRecorder, failedClosed bool) {
	if sw.Header().Get(sandboxIdempotentReplayHeader) != "" {
		return
	}
	status := sw.finalStatus()
	if status >= 200 && status < 300 {
		if !failedClosed {
			return
		}
		status = http.StatusInternalServerError
	}
	st.onHookFailure(SandboxHookFailure{
		BindingID: binding.ID, SandboxName: binding.SandboxName, Connector: binding.Connector,
		Route: route.class, Status: status,
	})
}

// sandboxStatusRecorder keeps the final status of a response: the first
// status of 200 or above that was written, or the implicit 200 of a body
// written without one.
type sandboxStatusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *sandboxStatusRecorder) WriteHeader(status int) {
	if r.status == 0 && status >= 200 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *sandboxStatusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}

func (r *sandboxStatusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *sandboxStatusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// finalStatus is the recorded status; a handler that wrote nothing answered
// 200.
func (r *sandboxStatusRecorder) finalStatus() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}

// classifySandboxIngressRequest maps a request onto its route class and the
// connector it acts for. Inspect names its connector in
// X-DefenseClaw-Connector; OTLP in x-defenseclaw-source, defaulting to the
// binding's connector when absent. Anything else is not served.
func classifySandboxIngressRequest(
	r *http.Request,
	exact map[string]sandboxIngressRoute,
	binding sandboxauth.Binding,
) (sandboxIngressRoute, bool) {
	path := r.URL.Path
	if route, ok := exact[path]; ok {
		return route, true
	}
	if slices.Contains(sandboxInspectPaths, path) {
		return sandboxIngressRoute{
			class:     sandboxauth.RouteInspect,
			connector: r.Header.Get("X-DefenseClaw-Connector"),
		}, true
	}
	if slices.Contains(sandboxOTLPPaths, path) {
		source := strings.TrimSpace(r.Header.Get(otelSourceHeader))
		if source == "" {
			return sandboxIngressRoute{class: sandboxauth.RouteOTLP, connector: binding.Connector}, true
		}
		return sandboxIngressRoute{
			class:     sandboxauth.RouteOTLP,
			connector: normalizeConnectorTelemetrySource(source),
		}, true
	}
	return sandboxIngressRoute{}, false
}

// observeSandboxHookDecision hands a sandbox hook verdict to the manager:
// the in-process one of a local sandbox ingress, or for a relayed call the
// sandbox owner's daemon, through the call's decision sink (the verdict
// trailer, sandbox_relay.go). A relayed verdict never reaches this
// process's own manager.
func (a *APIServer) observeSandboxHookDecision(ctx context.Context, req agentHookRequest, resp agentHookResponse) {
	binding, ok := sandboxauth.FromContext(ctx)
	if !ok {
		return
	}
	sink := sandboxRelayDecisionSinkFrom(ctx)
	st := a.sandboxIngressState()
	if sink == nil && (st == nil || st.onHookDecision == nil) {
		return
	}
	modelError, modelStatus := sandboxModelError(req)
	decision := SandboxHookDecision{
		BindingID: binding.ID, SandboxName: binding.SandboxName, Connector: binding.Connector,
		Event: req.HookEventName, Tool: req.ToolName, ToolUseID: req.ToolInvocationID,
		SessionID: req.SessionID, ToolInput: sandboxDecisionToolInput(req),
		ResultStatus: strings.TrimSpace(payloadString(req.Payload, "status")),
		Action:       resp.Action, WouldBlock: resp.WouldBlock, Severity: resp.Severity, Reason: resp.Reason,
		ModelError: modelError, ModelStatus: modelStatus,
		AlertsLow: a.sandboxAlertsLow(ctx, binding.Connector),
	}
	if sink != nil {
		// The tool input stays on this gateway: the daemon pairs a
		// content-keyed call's events by its content reference.
		decision.CallRef = req.pendingSandboxCallRef
		if decision.CallRef == "" {
			decision.CallRef = manager.ContentRef(decision.SessionID, decision.Tool, decision.ToolInput)
		}
		decision.ToolInput = nil
		sink.put(decision)
		return
	}
	st.onHookDecision(decision)
}

// sandboxAlertsLow reports that the guardrail profile deciding the request
// sets alert_at: low for connectorName itself (not the rule pack's own
// levels, whose LOW alerts stay in the audit log): its LOW alerts are
// findings of the sandbox session (#1207).
func (a *APIServer) sandboxAlertsLow(ctx context.Context, connectorName string) bool {
	cfg := a.decisionConfig(ctx)
	return cfg != nil && cfg.Guardrail.EffectiveAlertAt(connectorName) == "LOW"
}

// sandboxModelStatus finds the HTTP status in Claude Code's "API Error: 401
// ..." text; sandboxModelErrorClass matches the error classes its
// StopFailure names (authentication_failed, rate_limit, ...).
var (
	sandboxModelStatus     = lazyregexp.New(`API Error: ([45][0-9]{2})\b`)
	sandboxModelErrorClass = lazyregexp.New(`^[a-z][a-z_]{0,39}$`)
)

// sandboxModelError is the model API failure a StopFailure hook reports
// (Claude Code fires it when a turn ends on a model API error): the error
// class and the HTTP status the message it showed names. The message itself
// goes no further. Both are empty for every other event.
func sandboxModelError(req agentHookRequest) (string, int) {
	if canonicalEvent(req.HookEventName) != "stopfailure" {
		return "", 0
	}
	class := strings.TrimSpace(payloadString(req.Payload, "error"))
	if !sandboxModelErrorClass.MatchString(class) {
		class = "unknown"
	}
	status := 0
	for _, key := range []string{"error_details", "last_assistant_message"} {
		text := payloadString(req.Payload, key)
		if strings.Contains(strings.ToLower(text), "credential placeholder in the request body") {
			// OpenShell refused the conversation's request, not the model
			// its key (GAP-0354).
			class = sandboxapi.ModelErrorPlaceholder
		}
		if m := sandboxModelStatus.FindStringSubmatch(text); m != nil && status == 0 {
			status, _ = strconv.Atoi(m[1])
		}
	}
	return class, status
}

// sandboxDecisionToolInput is the tool input a hook event carries, or nil.
// ToolArgs falls back to the whole payload when the event has no input
// field, and that differs between a call's pre-tool and post-tool events,
// so it never names a call.
func sandboxDecisionToolInput(req agentHookRequest) json.RawMessage {
	if firstValue(req.Payload, "tool_input", "toolInput", "tool_args", "toolArgs", "args", "arguments") == nil {
		return nil
	}
	return req.ToolArgs
}

func contextWithSandboxUser(ctx context.Context, binding sandboxauth.Binding) context.Context {
	id := AgentIdentityFromContext(ctx)
	id.UserID, id.UserIDKind, id.UserName = sandboxBindingUser(binding)
	return ContextWithAgentIdentity(ctx, id)
}

func writeSandboxIngressError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "{\"error\":%q}\n", message)
}

// requestCarriesSandboxCredential reports whether any credential slot the
// main API reads holds a sandbox binding credential.
func requestCarriesSandboxCredential(r *http.Request) bool {
	for _, name := range []string{"Authorization", "X-DefenseClaw-Token", "X-DC-Auth"} {
		for _, value := range r.Header.Values(name) {
			value = strings.TrimSpace(value)
			if scheme, rest, ok := strings.Cut(value, " "); ok && strings.EqualFold(scheme, "Bearer") {
				value = strings.TrimSpace(rest)
			}
			if sandboxauth.HasTokenPrefix(value) {
				return true
			}
		}
	}
	if pathToken, _, ok := parseOTLPPathToken(r.URL.Path); ok && sandboxauth.HasTokenPrefix(pathToken) {
		return true
	}
	return false
}

// sandboxRelayForwarder is the ingress's last handler in forwarding mode
// (SandboxIngressConfig.Relay): it sends every admitted call to the managed
// gateway's hook socket as the binding's registration and answers with the
// gateway's answer. Hook, notify and inspect calls carry the body unchanged
// and only the sandboxrelay.ForwardHeaders allowlist; the answer keeps its
// status and body and only the response headers the relay copies; the
// verdict trailer of a 2xx answer reaches OnHookDecision (no trailer, no
// verdict). Every route class is relayed or refused: a managed daemon has
// no local evaluation path. An unreachable gateway or a broken relay
// answers 502, so the sandbox's hook fails closed; a non-2xx answer
// reaches OnHookFailure through sandboxIngressAuthorize.
func (a *APIServer) sandboxRelayForwarder(st *sandboxIngressState) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		binding, ok := sandboxauth.FromContext(r.Context())
		route, routed := sandboxIngressRouteFrom(r.Context())
		if !ok || !routed {
			writeSandboxIngressError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		registration, ok := st.registration(binding)
		if !ok || registration == "" {
			writeSandboxIngressError(w, http.StatusForbidden, "this sandbox is not registered with the managed gateway")
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeSandboxIngressError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			writeSandboxIngressError(w, http.StatusBadRequest, "the request body could not be read")
			return
		}
		ctx := r.Context()
		if route == sandboxauth.RouteOTLP {
			signal := strings.TrimPrefix(r.URL.Path, "/v1/")
			err := st.relay.OTLP(ctx, sandboxrelay.OTLPCall{
				Signal: signal, Registration: registration, Body: body,
				ContentType: r.Header.Get("Content-Type"), ContentEncoding: r.Header.Get("Content-Encoding"),
			})
			if err != nil {
				writeSandboxRelayError(w, err)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		// The daemon owns the account's vault: a captured secret leaves the
		// body before the call is relayed, so the managed gateway never sees it.
		var captured *sandboxVaultCapture
		if route == sandboxauth.RouteHook {
			// The managed gateway chooses the answer (and its mode): a
			// prompt it lets go on is marked exposed after the answer.
			body, captured = captureSandboxVault(ctx, st.vault, binding.Connector, r.Header, body, nil)
			a.afterSandboxVaultCapture(ctx, binding.Connector, captured)
		}
		// Only the daemon says what it captured: a header the sandbox sent
		// is dropped.
		header := r.Header.Clone()
		header.Del(sandboxrelay.VaultCaptureHeader)
		if captured != nil {
			header.Set(sandboxrelay.VaultCaptureHeader, captured.header())
		}
		call := sandboxrelay.RelayCall{Registration: registration, Header: header, Body: body}
		switch route {
		case sandboxauth.RouteHook:
			call.Class, call.Target = sandboxrelay.RouteHook, binding.Connector
			call.EgressRefusals = relayEgressRefusals(ctx, st, binding, body)
		case sandboxauth.RouteNotify:
			call.Class, call.Target = sandboxrelay.RouteNotify, binding.Connector
		case sandboxauth.RouteInspect:
			call.Class, call.Target = sandboxrelay.RouteInspect, strings.TrimPrefix(r.URL.Path, "/api/v1/inspect/")
		default:
			writeSandboxIngressError(w, http.StatusForbidden, "this route is not relayed")
			return
		}
		resp, err := st.relay.Relay(ctx, call)
		if err != nil {
			writeSandboxRelayError(w, err)
			return
		}
		if captured != nil && resp.Status >= 200 && resp.Status <= 299 {
			var answer agentHookResponse
			resp.Body, answer = a.relayedVaultCaptureAnswer(ctx, binding.Connector, body, resp.Body, captured)
			if resp.Decision != nil {
				// The decision the daemon records is the answer it sent.
				d := *resp.Decision
				d.Action, d.WouldBlock, d.Severity, d.Reason = answer.Action, answer.WouldBlock, answer.Severity, answer.Reason
				resp.Decision = &d
			}
		}
		for name, values := range resp.Header {
			for _, v := range values {
				w.Header().Add(name, v)
			}
		}
		if captured != nil {
			w.Header().Del("Content-Length")
		}
		if st.onGeneration != nil {
			if g, err := strconv.ParseUint(resp.Header.Get(sandboxrelay.GenerationHeader), 10, 64); err == nil {
				st.onGeneration(registration, g)
			}
		}
		if resp.Status >= 200 && resp.Status <= 299 && resp.Decision != nil && resp.Decision.EgressTold &&
			len(call.EgressRefusals) > 0 && st.egressRefusalsTold != nil {
			told := make([]SandboxEgressRefusal, 0, len(call.EgressRefusals))
			for _, r := range call.EgressRefusals {
				told = append(told, SandboxEgressRefusal{Host: r.Host, Port: r.Port, Category: r.Category, Note: r.Note})
			}
			st.egressRefusalsTold(binding, told)
		}
		w.WriteHeader(resp.Status)
		_, _ = w.Write(resp.Body)
		if resp.Decision != nil && resp.Decision.FailedClosed {
			markSandboxHookFailedClosed(r.Context())
		}
		if resp.Status < 200 || resp.Status > 299 || resp.Decision == nil || st.onHookDecision == nil {
			return
		}
		d := resp.Decision
		st.onHookDecision(SandboxHookDecision{
			BindingID: binding.ID, SandboxName: binding.SandboxName, Connector: binding.Connector,
			Event: d.Event, Tool: d.Tool, ToolUseID: d.ToolUseID, SessionID: d.SessionID,
			ResultStatus: d.ResultStatus, Action: d.Action, WouldBlock: d.WouldBlock, Severity: d.Severity,
			Reason: d.Reason, ModelError: d.ModelError, ModelStatus: d.ModelStatus, CallRef: d.CallRef, AlertsLow: d.AlertsLow,
		})
	})
}

// relayEgressRefusals are the refusals a relayed hook call carries: the
// ones the sandbox's agent has not been told of (the daemon's egress proxy
// made them, so only the daemon knows them; #1192), bounded for the
// header. A call whose payload names a refused direct connection waits for
// OpenShell's record of it, like a local sandbox ingress's post-tool hook
// (awaitSandboxDirectRefusal), when the connector's agent reads post-tool
// context at all.
func relayEgressRefusals(ctx context.Context, st *sandboxIngressState, binding sandboxauth.Binding, body []byte) []sandboxrelay.EgressRefusal {
	if st.egressRefusals == nil || st.egressRefusalsTold == nil {
		return nil
	}
	refusals := st.egressRefusals(binding)
	if len(postToolContextEvents[binding.Connector]) > 0 {
		refusals = awaitSandboxDirectRefusal(ctx, body, refusals, func() []SandboxEgressRefusal { return st.egressRefusals(binding) })
	}
	if len(refusals) == 0 {
		return nil
	}
	return sandboxrelay.FitEgressRefusals(sandboxRelayWireRefusals(refusals))
}

// writeSandboxRelayError answers a call the relay could not complete: a
// gateway refusal of an OTLP export keeps its status (and Retry-After), too
// many forwarded headers are the sandbox's own 400, and anything else (an
// unreachable gateway, an untrusted socket, a broken answer) is 502.
func writeSandboxRelayError(w http.ResponseWriter, err error) {
	var refused *sandboxrelay.Error
	switch {
	case errors.As(err, &refused) && refused.Status >= 400 && refused.Status <= 599:
		if refused.RetryAfter != "" {
			w.Header().Set("Retry-After", refused.RetryAfter)
		}
		reason := refused.Reason
		if reason == "" {
			reason = http.StatusText(refused.Status)
		}
		writeSandboxIngressError(w, refused.Status, reason)
	case errors.Is(err, sandboxrelay.ErrHeadersTooLarge):
		writeSandboxIngressError(w, http.StatusBadRequest, "the request headers are too large to relay")
	default:
		writeSandboxIngressError(w, http.StatusBadGateway, "the managed DefenseClaw gateway is not reachable")
	}
}

func (st *sandboxIngressState) setLife(ctx context.Context) {
	st.lifeMu.Lock()
	st.life = ctx
	st.lifeMu.Unlock()
}

// lifeContext ends when the ingress stops; Background before it serves.
func (st *sandboxIngressState) lifeContext() context.Context {
	st.lifeMu.Lock()
	defer st.lifeMu.Unlock()
	if st.life == nil {
		return context.Background()
	}
	return st.life
}
