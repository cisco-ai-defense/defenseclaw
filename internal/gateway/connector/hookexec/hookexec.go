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

// Package hookexec runs DefenseClaw agent hooks natively in Go instead of via
// the bundled Bash hook scripts. It is used on Windows and by managed native
// hooks on Unix; Windows agents invoke the binary directly without Git Bash,
// a .cmd wrapper, or jq.
//
// The behavior here mirrors the .sh hooks under internal/gateway/connector/hooks:
// the same gateway endpoint, per-connector stdout shape and exit code, and the
// same configured outage behavior and closed misconfiguration policy. Native
// transport deadlines may follow the agent's registered event budget. Golden
// tests pin the shared decision contract.
package hookexec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/assetfacts"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/managed/refusalpipe"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// blockExit is the failure/block exit used by connectors whose upstream hook
// contracts interpret process status. Hermes is explicitly excluded: it only
// blocks through valid synchronous JSON written to stdout.
const blockExit = 2

// defaultMaxBody caps how many bytes of the agent's hook payload we read from
// stdin before refusing it, matching DEFENSECLAW_HOOK_MAX_BODY in the .sh
// hooks (1 MiB). A 1 MiB+ hook event is well outside any legitimate payload
// and silently truncating it would yield a confusing downstream parse error.
const defaultMaxBody int64 = 1 << 20

// DefaultMaxBody is defaultMaxBody for the hook command, which reads the
// payload before Run (ArmAnswerWatchdog).
const DefaultMaxBody = defaultMaxBody

// LoweredMaxBody reads DEFENSECLAW_HOOK_MAX_BODY for a native per-user hook
// as the shell hooks' _dc_stdin_cap does: a decimal number of one to seven
// digits, from 1 to DefaultMaxBody, is the body cap. Any other value (empty,
// signed, spaced, a longer number or above DefaultMaxBody) leaves the
// built-in cap, so the variable can only lower it (rel-1-0-6:GAP-0578). Zero
// is not a positive integer (the registry's type) and leaves it too.
func LoweredMaxBody(value string) (int64, bool) {
	if value == "" || len(value) > 7 {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n > defaultMaxBody {
		return 0, false
	}
	return n, true
}

const (
	defaultHookRequestTimeout = 10 * time.Second
	hookResponseGrace         = time.Second
)

var (
	errInvalidHookRequest           = errors.New("invalid hook request")
	errManagedGatewayPeerUnverified = errors.New("enterprise managed gateway peer unverified")
	// errManagedGatewayNotRunning wraps a peer-verification failure whose
	// cause is that the managed gateway service is not running (Windows SCM
	// reports it stopped). The hook fails closed, except an authenticated
	// Secure Client hook, which follows its fail mode (managedPeerFailMode).
	errManagedGatewayNotRunning = errors.New("enterprise managed gateway service is not running")
	// errManagedHookSocketSELinuxDenied wraps a Unix standalone peer failure
	// where SELinux kept this account from the hook socket.
	errManagedHookSocketSELinuxDenied = errors.New("SELinux denied this account access to the DefenseClaw hook socket")
	// errManagedHookSocketDirectoryUntrusted wraps a Unix standalone peer
	// failure where the hook socket's directory is not owned by root or the
	// gateway account, or others may write it (GAP-2405).
	errManagedHookSocketDirectoryUntrusted = errors.New("the DefenseClaw hook socket directory is not trusted")
	// errManagedGatewayPortHeld wraps a peer-verification failure whose
	// cause is that the gateway service runs but another process listens on
	// its API port (Windows). The hook still fails closed.
	errManagedGatewayPortHeld = errors.New("another process holds the enterprise managed gateway API port")
	// errManagedGatewayServiceUnreadable: the service control manager denied
	// the hook a status query on the gateway service, which a hardened
	// service security descriptor does. It also wraps
	// errManagedGatewayPeerUnverified, so nothing is sent to the port.
	errManagedGatewayServiceUnreadable = errors.New("enterprise managed gateway service status is not readable")
	// errManagedGatewayPeerUnconfirmed: the hook could not confirm the
	// listener's owner within its retries (the owner-PID table was
	// unreadable, the connection's row had not appeared yet, or the service
	// PID moved between queries) and found no other owner either. It also
	// wraps errManagedGatewayPeerUnverified, so nothing is sent to the port.
	// A Secure Client hook follows its fail mode; the standalone profile
	// keeps it closed (managedPeerFailMode).
	errManagedGatewayPeerUnconfirmed = errors.New("enterprise managed gateway listener owner is unconfirmed")
)

// managedHookSocketSELinuxDeniedReason is the hook-failure reason of a Unix
// standalone hook that SELinux kept from the hook socket (a confined user on
// a host without the DefenseClaw SELinux module).
const managedHookSocketSELinuxDeniedReason = "enterprise_managed_hook_socket_selinux_denied"

const managedGatewayPeerUnverifiedReason = "enterprise_managed_gateway_peer_unverified"

// managedHookSocketDirectoryUntrustedReason is the hook-failure reason of a
// Unix standalone managed hook whose hook socket directory is not owned by
// root or the gateway account (or is writable by others). The block text
// names the directory, as the managed shell hooks do (GAP-2405).
const managedHookSocketDirectoryUntrustedReason = "enterprise_managed_hook_socket_directory_untrusted"

// managedGatewayPeerUnconfirmedReason is the hook-failure reason of a Secure
// Client hook whose gateway listener owner could not be confirmed within the
// hook's retries, with no foreign owner identified
// (errManagedGatewayPeerUnconfirmed). The standalone profile keeps
// managedGatewayPeerUnverifiedReason.
const managedGatewayPeerUnconfirmedReason = "enterprise_managed_gateway_peer_unconfirmed"

// managedGatewayEndpointInvalidReason is the hook-failure reason of a Secure
// Client hook whose authenticated runtime's gateway address or service name
// could not build a verified transport.
const managedGatewayEndpointInvalidReason = "enterprise_managed_gateway_endpoint_invalid"

// managedGatewayNotRunningReason is the hook-failure reason of a Windows
// standalone managed hook whose gateway service is stopped, instead of
// managedGatewayPeerUnverifiedReason. Secure Client keeps the latter.
const managedGatewayNotRunningReason = "enterprise_managed_gateway_not_running"

// managedGatewayPortHeldReason is the hook-failure reason of a Windows
// standalone managed hook that reached another process on the gateway API
// port while the gateway service runs: it said the service was not running
// (GAP-1029). Secure Client keeps managedGatewayPeerUnverifiedReason.
const managedGatewayPortHeldReason = "enterprise_managed_gateway_port_held"

// managedGatewayServiceUnreadableReason: the gateway service's security
// descriptor no longer lets the user query it; Repair re-applies it.
const managedGatewayServiceUnreadableReason = "enterprise_managed_gateway_service_unreadable"

const (
	codexBoundEventHeader    = "X-DefenseClaw-Hook-Event"
	codexBoundContractHeader = "X-DefenseClaw-Hook-Contract"
)

// HookDialectHeader carries the --hook-surface value of the hook
// configuration that invoked this hook: the payload and veto dialect the
// gateway decodes it with. It is one header for every connector; each
// connector lists the values it accepts (hookDialects). Kiro's bash hook
// (kiro-hook.sh) keeps sending the older X-DefenseClaw-Kiro-Surface header,
// which the gateway still reads.
const HookDialectHeader = "X-DefenseClaw-Hook-Dialect"

// AgentHostHeader carries the name of the process that started the agent
// (agentprocess.Host), sent only by a managed enterprise hook. The gateway
// records it in the hook audit so a desktop app's embedded agent (Devin
// Local under Devin Desktop) is told apart from the same agent run in a
// terminal. The user can influence it: it is attribution, never policy.
const AgentHostHeader = "X-DefenseClaw-Agent-Host"

// AgentSurfaceHeader carries the surface (cli, desktop or extension) a
// standalone enterprise hook classified its caller as
// (connector.ClassifyAgentSurface). Under
// enterprise.enrollment.unverified_versions: refuse the gateway refuses a
// call from an app or extension surface whose hook delivery is not
// live-verified (SurfaceUnverifiedReason). The user can influence it: it
// enforces the administrator's surface policy for honest callers, and an
// unclassified call omits it.
const AgentSurfaceHeader = "X-DefenseClaw-Agent-Surface"

// ClientRefusalHeader carries, on the standalone hook socket, a refusal the
// hook made itself before it could send the event: the gateway records it
// (audit row and log line) and answers 403. Only
// IsManagedProcessContextReason limits the accepted values.
const ClientRefusalHeader = "X-DefenseClaw-Client-Refusal"

// ManagedUserNamespaceReason is the refusal of a hook that runs in a private
// user namespace (unshare -U, a sandbox tool): from there it cannot check the
// root-owned runtime state, whose owners read as the overflow uid.
const ManagedUserNamespaceReason = "enterprise_managed_user_namespace"

const (
	ManagedTracedProcessReason         = "enterprise_managed_traced_process"
	ManagedProcessContextUnknownReason = "enterprise_managed_process_context_unverified"
	// ManagedPolicyViewReason is the gateway's alert for managed hook calls
	// under a vendor policy view it can not prove; never a refusal.
	ManagedPolicyViewReason = "enterprise_managed_policy_view_unverified"
)

// IsManagedProcessContextReason accepts only the hook's fixed context
// diagnostics, never caller-supplied text, for the managed socket refusal
// audit.
func IsManagedProcessContextReason(reason string) bool {
	switch reason {
	case ManagedUserNamespaceReason, ManagedTracedProcessReason, ManagedProcessContextUnknownReason:
		return true
	default:
		return false
	}
}

// AgentSurfaceHeaderValue returns surface when it is cli, desktop or
// extension, else "".
func AgentSurfaceHeaderValue(surface string) string {
	switch surface = strings.ToLower(strings.TrimSpace(surface)); surface {
	case "cli", "desktop", "extension":
		return surface
	}
	return ""
}

// SurfaceUnverifiedReason is the gateway's refusal reason for a hook call
// from a surface refused under unverified_versions: refuse.
const SurfaceUnverifiedReason = "enterprise_managed_surface_unverified"

// maxAgentHostLength bounds AgentHostHeaderValue.
const maxAgentHostLength = 64

// AgentHostHeaderValue reduces a process name to a bounded header token:
// lowercase [a-z0-9._-], any other character becoming "-". It returns ""
// when nothing but separators is left.
func AgentHostHeaderValue(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	for _, r := range name {
		if b.Len() >= maxAgentHostLength {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	if strings.Trim(b.String(), "-._") == "" {
		return ""
	}
	return b.String()
}

// hookDialects lists, per connector, the values --hook-surface may carry:
// the hook dialects that connector's installed configuration speaks. Kiro
// marks the .kiro/hooks configuration that Kiro IDE and `kiro-cli --v3` read
// with v3 (connector.KiroHookSurfaceV3); its CLI 2.x agent configuration is
// left unmarked, so v2 is never rendered.
var hookDialects = map[string][]string{
	"kiro": {"v3"},
	// The VS Code Local harness reads the Copilot hook directories but
	// speaks its own PascalCase, snake_case dialect
	// (connector.CopilotHookSurfaceVSCodeLocal).
	"copilot": {copilotVSCodeLocalSurface},
}

// copilotVSCodeLocalSurface is connector.CopilotHookSurfaceVSCodeLocal.
const copilotVSCodeLocalSurface = copilotargs.SurfaceVSCodeLocal

// copilotLocalBindingCLIDelivery makes a command registered for the VS Code
// Local harness whose body is the Copilot CLI's own body for the bound event
// (copilotargs.LocalBindingCLIEvent) the CLI delivery of that event, and
// returns the spec the call runs under. Copilot CLI before 1.0.21 runs the
// Local hook file's PascalCase keys as its own events, sends the CLI body
// and reads only the CLI answer: under the Local rendering a deny lands in a
// field it never reads and the tool runs unchecked. Any other command or
// body keeps sp.
func copilotLocalBindingCLIDelivery(opts *Options, sp spec, payload []byte) spec {
	if sp.dialect != copilotVSCodeLocalSurface {
		return sp
	}
	event, ok := copilotargs.LocalBindingCLIEvent(opts.Event, payload)
	if !ok {
		return sp
	}
	cli, ok := specFor(opts.Connector)
	if !ok {
		return sp
	}
	opts.Event, opts.HookSurface = event, ""
	return cli
}

// copilotVSCodeLocal reports a hook command registered for the VS Code Local
// harness rather than the Copilot CLI.
func copilotVSCodeLocal(opts Options) bool {
	return opts.Connector == "copilot" && hookDialect(opts) == copilotVSCodeLocalSurface
}

// HookSurfaceAllowed reports whether connector lists surface as a
// --hook-surface value. The CLI refuses any other value before Run.
func HookSurfaceAllowed(connector, surface string) bool {
	surface = strings.TrimSpace(surface)
	for _, allowed := range hookDialects[strings.ToLower(strings.TrimSpace(connector))] {
		if surface == allowed {
			return true
		}
	}
	return false
}

// hookDialect returns opts.HookSurface when the connector lists it.
func hookDialect(opts Options) string {
	if !HookSurfaceAllowed(opts.Connector, opts.HookSurface) {
		return ""
	}
	return strings.TrimSpace(opts.HookSurface)
}

// Options configures a single hook invocation. The CLI entrypoint fills these
// from flags + environment; tests construct them directly so the full decision
// matrix can be exercised without a real gateway or agent.
type Options struct {
	// Connector is the logical connector name, e.g. "claudecode", "codex".
	Connector string
	// Event is the agent hook event used for deadlines and failure logs. Claude
	// Code supplies it in the payload when the CLI flag is omitted.
	Event string
	// eventBound is set when the registered command named Event (Run): the
	// agent runs that registration for that event only. An event read from
	// the payload may be a duplicated key the agent reads otherwise.
	eventBound bool
	// gatewayRefusal is what a per-user hook the gateway refused with an
	// error status shows in the agent (perUserRefusalText); doRequest sets it.
	gatewayRefusal string
	// answerSpentLocally is set when this standalone hook reached its
	// gateway request with less than hookGatewayAnswerFloor of the answer
	// budget left: a missing answer then fails closed (failNoAnswer).
	answerSpentLocally bool
	// answeredErrorStatus records an HTTP refusal seen before a retry. A
	// failed retry cannot turn that answered error into an outage allow.
	answeredErrorStatus int
	// answeredErrorOverBudget is callerOverBudget as the watchdog answer
	// for answeredErrorStatus was last rendered with.
	answeredErrorOverBudget bool
	// callerOverBudget: the last 429 named this account own budget
	// (callerBusyReason), not a full gateway. A call that ends in its 429
	// resends then says the account is over its limit (S8 review P3-8).
	callerOverBudget bool
	// managedNoAnswerCode is managedNoAnswerReason read once for a call the
	// watchdog answers, so its answer and its failure row agree.
	managedNoAnswerCode string
	// installWindowSeen is set once a look at this account's .install.lock
	// for this call found it held. The answer rendered from it with no home
	// (the watchdog's prepared answer) still names the install (GAP-2440).
	installWindowSeen bool
	// emergencyLatchSeen records that the zero-PII public Emergency Stop latch
	// forced this call fail-closed during a gateway outage.
	emergencyLatchSeen  bool
	emergencyLatchEpoch uint64
	// lateOrdinaryOpen is set once lateOrdinaryLook proved this per-user
	// call ordinary under an open outage tier (noAnswerFailMode).
	lateOrdinaryOpen bool
	// managedOutageOpen is set on a standalone hook outside Secure Client
	// for a failure that ManagedOutageFailsOpen lets through (the gateway is
	// not running, was still restarting, or gave no answer). Only such a
	// failure takes the administrator's open; every other failure is closed
	// (managedNonOutageMode, bounded review P1).
	managedOutageOpen bool
	// lateOrdinary, when set, scans the call for a path a protected file
	// could be reached through (lateOrdinaryCheck). A per-user call that a
	// verified gateway took and did not answer by the deadline follows the
	// outage mode when it is ordinary (GAP-0518); it stays closed otherwise.
	lateOrdinary func() bool
	// perUserOutage is set on a per-user hook for a failure that is a gateway
	// outage (withPerUserOutage): this account's gateway refused or dropped
	// the connection, gave no connection within the restart budget, or could
	// not be started. Only such a failure asks OutageFailModeNow; an answer the
	// gateway gave, a stalled answer and every local failure stay closed.
	perUserOutage bool
	// The already bounded input is retained for failure-only audit correlation
	// and session warning deduplication. It is never written to the audit log.
	failurePayload []byte
	// oversizedReview marks a balanced per-user call whose bounded prefix was
	// sent to the gateway (OversizeUninspectedField). Only its answered allow
	// gets the size warning.
	oversizedReview bool
	// answerBy is the answer deadline of a tool call (answerDeadline);
	// doRequest sets it, and the request then asks for progress reports.
	answerBy time.Time
	// answerWatch is the answer watchdog of a tool call
	// (startAnswerWatchdog); doRequest stands it down once the gateway's
	// decision is in.
	answerWatch *answerWatchdog
	// failureLog is the hook-failure log the answer watchdog opens ahead of
	// its deadline (preparedFailureLog); the first failure line takes it.
	failureLog *preparedFailureLog
	// renderOnly marks a copy of the call's options that only renders an
	// answer the watchdog may give later (renderNoAnswer and the other
	// renders): it writes no durable decision record. The watchdog's
	// logFailure, run when it actually answers, writes the one record. A
	// managed Windows call the gateway answered left four Warning events
	// from these renders (rel-1-0-10 GAP-2418).
	renderOnly bool
	// AnswerWatchdog is the answer watchdog the hook command armed for this
	// call before Run (ArmAnswerWatchdog). Run adopts it: it holds all of
	// Run's output and gives the call's fail-closed answer at the answer
	// deadline, rendered again for the call Run resolved.
	AnswerWatchdog *AnswerWatchdog
	// requestFacts are the headers of a call that cost work to compute,
	// computed once for all of its tries (doRequest).
	requestFacts *hookRequestFacts
	// perUserLoopbackDial is set when Run made the per-user loopback client
	// itself (newPerUserHookHTTPClient), so the listener table describes the
	// endpoint the call dials (perUserInstallWindowWithoutListener).
	perUserLoopbackDial bool
	// HookContractID is the finite Setup-selected connector contract bound into
	// the protected native Windows command. Codex uses it to prevent local
	// failure paths from backfilling newer lifecycle controls into legacy tiers.
	HookContractID string
	// HookSurface is the hook dialect the invoking hook configuration speaks
	// (--hook-surface; Kiro's .kiro/hooks configuration passes "v3"). It is
	// forwarded in HookDialectHeader when the connector lists the value.
	HookSurface string
	// APIAddr is the gateway "host:port" the hook posts to.
	APIAddr string
	// FailMode is "open" or "closed"; it governs invalid responses
	// (4xx / bad JSON) and transport failures. StrictAvailability forces
	// closed independently. Only "open" opens: empty or any other value is
	// "closed" (owner rule: hooks fail closed unless the operator chose open).
	FailMode string
	// OutageFailModeNow returns the outage mode the hook's own config on disk
	// gives this connector at call time. A nil callback keeps the outage
	// closed. No mode written at setup time may override this decision.
	OutageFailModeNow func() string

	// Home is DEFENSECLAW_HOME (default ~/.defenseclaw). If it does not exist
	// or contains a .disabled file the hook is a no-op (exit 0).
	Home string
	// FailureLogHome resolves the invoking user's diagnostic directory for
	// the failure rows of a managed hook. It is never on the answer path:
	// a tool call's answer watchdog runs it once in the background from the
	// moment it is armed (cacheFailureLogHome), so the watchdog's own row
	// does not wait on it; any other call runs it only when it writes a row.
	// Enforcement still uses the administrator-owned Home, and a managed row
	// never goes there: with no resolver, or an empty answer, there is no row.
	FailureLogHome func() string
	// HookDir holds connector-scoped and legacy token sidecars (default Home/hooks).
	HookDir string
	// Token, when set, is the resolved gateway token (e.g. from the
	// DEFENSECLAW_GATEWAY_TOKEN env var). A connector-scoped token file takes
	// precedence so an inherited generic gateway token cannot shadow the
	// narrower credential; Token still precedes the legacy .token fallback.
	Token string
	// AuthenticatedManagedToken is the connector-scoped token captured from
	// the same authenticated, immutable managed-runtime generation as the
	// endpoint and service identity. A non-nil value is an explicit mode
	// assertion: ManagedEnterprise execution must use this snapshot directly
	// and must not probe or reread mutable legacy token sidecars. A nil value
	// preserves the legacy resolution path; a non-nil empty value fails closed.
	// It is ignored outside ManagedEnterprise mode.
	AuthenticatedManagedToken *string

	// StrictAvailability mirrors DEFENSECLAW_STRICT_AVAILABILITY: when true,
	// transport failures and a missing token fail closed instead of open.
	StrictAvailability bool
	// ManagedEnterprise marks an administrator-enrolled native hook. User
	// deletion of Home or creation of Home\.disabled is tampering, not an
	// operator-requested no-op, and must therefore fail closed.
	ManagedEnterprise bool
	// SecureClient pins the pre-1.0 hook response behavior for that profile.
	SecureClient bool
	// AgentQuarantined reads protected local state for a registered connector
	// and event. The authenticated Secure Client launcher sets it.
	AgentQuarantined func(connector, event string) (projectionVersion int, blocked bool)
	// ManagedCursorBridge confirms that the current Windows account still has
	// an authenticated Cursor hook for this Secure Client installation.
	ManagedCursorBridge func() bool
	// A positive quarantineFallbackVersion identifies the trusted snapshot
	// that blocks this call. The watchdog uses it without file I/O at its deadline.
	quarantineFallbackVersion int
	// quarantineChecked marks a validated event whose projection can be
	// rechecked when the gateway fails to supply a usable answer.
	quarantineChecked bool
	// AgentHost is the name of the process that started the agent; it is
	// sent (AgentHostHeader) only with ManagedEnterprise.
	AgentHost string
	// AgentSurface is the surface the hook classified its caller as
	// (AgentSurfaceHeader); "" when unclassified.
	AgentSurface string
	// Cowork is the Claude Cowork context of a claudecode call (CoworkHeader);
	// nil outside Cowork.
	Cowork *CoworkContext
	// ManagedRuntimeFailure is a stable, non-sensitive resolver diagnostic
	// selected before target-owned runtime files are consulted.
	ManagedRuntimeFailure string
	// InvocationFailure is why a per-user hook command failed before it
	// could check the call (an unknown flag, a malformed value, a stray
	// argument) while its policy is closed: Run answers it with the
	// connector's own block, never the generic status 1 most agents run the
	// call on (GAP-0982). A managed hook sets ManagedRuntimeFailure instead.
	InvocationFailure string
	// ExplainUnenrolledAccount makes the refusal of an account absent from
	// the protected target set (managedSIDUnregisteredReason), or registered
	// but without a runtime yet (managedEnrollmentPendingReason), say so,
	// not "gateway unreachable". The Windows standalone hook sets it; Secure
	// Client keeps its message.
	ExplainUnenrolledAccount bool
	// ManagedEnrolledPending marks a Windows standalone refusal of an account
	// that was enrolled and is pending now (managedEnrollmentPendingReason: its
	// guardian runtime is revoked, and a disconnected or signed-out session
	// keeps it so): the refusal then says the agent is blocked until the
	// account signs in (GAP-1026). A never-enrolled account keeps the
	// enrollment wait text (GAP-1010). The CLI sets it.
	ManagedEnrolledPending bool
	// ManagedGatewayServiceName is the administrator-protected SCM identity
	// that must own the connected loopback listener before any HTTP bytes are
	// written. It is ignored outside ManagedEnterprise mode.
	ManagedGatewayServiceName string
	// ManagedStandalone selects the unix standalone-profile transport: the
	// hook trusts the gateway only after the kernel reports that the
	// listener runs as root or ManagedServiceUID. It is ignored outside
	// ManagedEnterprise mode. It is also set, with ManagedRuntimeFailure,
	// when the standalone runtime failed its checks: no transport is then
	// selected, and the failure gets the standalone profile's fail-closed
	// results.
	ManagedStandalone bool
	// ManagedUnixSocket is the standalone hook socket. The standalone hook
	// dials only this socket and sends no bearer token: the gateway
	// authorizes the caller by its kernel-verified uid. It is required with
	// ManagedStandalone; an empty value fails closed rather than selecting
	// loopback TCP.
	ManagedUnixSocket string
	// ManagedServiceUID is the gateway service account uid from the
	// root-owned runtime descriptor.
	ManagedServiceUID int

	// MaxBody overrides the stdin cap in bytes (default defaultMaxBody).
	MaxBody int64
	// MaxBodyLowered marks a MaxBody the agent's environment lowered
	// (DEFENSECLAW_HOOK_MAX_BODY). Under the per-user transport's 900 KiB, a
	// call over it is refused, never sent as a bounded prefix review that
	// judges too short a prefix: a lowered cap only tightens
	// (rel-1-0-6:GAP-0337).
	MaxBodyLowered bool

	// TraceParent / TraceState are W3C trace-context candidates forwarded to
	// the gateway after validation (invalid values are dropped, never sent).
	TraceParent string
	TraceState  string

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	// HTTPClient lets tests inject a stub transport. When nil a client with a
	// 2s connect timeout and a connector/event-specific total budget is used.
	HTTPClient *http.Client
	// GatewayRecovery is installed only by the protected native Windows hook
	// launcher. After an exact connection-refused result, it may start and wait
	// for the gateway. Run invokes it at most once per call. A managed hook
	// calls it after the restart budget and retries the original
	// authenticated request once within the same deadline; a per-user hook
	// runs it beside the restart-budget tries, with a context that outlives
	// the call (awaitPerUserGateway).
	GatewayRecovery func(context.Context, error) error
	// Now is injectable for deterministic failure-log timestamps in tests.
	Now func() time.Time
	// StartedAt, when set, is when the hook process began work the
	// request budget must include (the standalone foreign-hook guard's scan
	// runs before Run). Zero starts the budget when Run is called.
	StartedAt time.Time
	// Exit ends the hook process with a status. The answer watchdog of a
	// tool call calls it after it wrote the call's fail-closed answer at the
	// answer deadline, when the call's own work is still held up. Nil (a
	// caller that runs Run in process) writes that answer and lets Run
	// return it.
	Exit func(int)
	// AssetFacts renders the assetfacts.Header value for a payload: what the
	// standalone gateway, a service account, cannot read in this user's
	// home. It is sent by standalone managed hooks only.
	AssetFacts func(connector string, payload []byte) string
	// MCPDestination renders the MCP destination for a Secure Client tool event.
	MCPDestination func(connector, event string, payload []byte) string

	// refusal is the HookRefusalHeader value of a call that only reports a
	// refusal the hook made (reportOversizedRefusal).
	refusal string
}

// Run executes the hook described by opts and returns the process exit code.
// Connector-native stdout is the enforcement surface when the upstream
// contract defines one. In particular, Antigravity blocking is expressed only
// by synchronous PreToolUse stdout {"decision":"deny"}; no Antigravity
// behavior relies on a non-zero process exit code.
func Run(ctx context.Context, opts Options) int {
	opts.eventBound = strings.TrimSpace(opts.Event) != ""
	if watchdog := opts.AnswerWatchdog; watchdog != nil {
		// The hook command armed the watchdog before it resolved the
		// runtime (GAP-0155): every answer of the call, the early ones
		// included, goes through it.
		opts.AnswerWatchdog = nil
		watchdog.hold(&opts)
		return watchdog.finish(runHook(ctx, opts))
	}
	return runHook(ctx, opts)
}

// runHook is Run once the answer watchdog (if any) holds the output.
func runHook(ctx context.Context, opts Options) int {
	startedAt := opts.StartedAt
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	opts = withDefaults(opts)
	opts.StartedAt = startedAt
	closeDuringInstall(&opts, "")

	sp, ok := specFor(opts.Connector)
	if ok && copilotVSCodeLocal(opts) {
		sp = copilotVSCodeLocalSpec
	}
	if !ok {
		if removedConnector(opts.Connector) {
			// until 1.1: a Windows hook an older release registered for
			// OpenHands or OmniGent runs this launcher. DefenseClaw no
			// longer guards them, so it lets the call run and says so; the
			// gateway teardown removes the registration.
			fmt.Fprintln(opts.Stderr, removedConnectorNotice)
			return 0
		}
		// Unknown connector is a wiring bug, not a policy decision. Fail loud
		// so it surfaces in tests / setup rather than silently disabling the
		// guardrail. The CLI validates --connector against the registry, so
		// this is unreachable in normal operation.
		writeFailureDiagnostic(opts, true, "defenseclaw: unknown hook connector %q\n", opts.Connector)
		return blockExit
	}
	// A managed hook's FailMode comes from administrator-owned runtime state
	// only (internal/cli: the Windows runtime generation or the Unix runtime
	// descriptor), never from a connector or the caller's environment.
	failMode := normalizeFailMode(opts.FailMode)
	if secureClientFailsOpen(opts) {
		// A Secure Client hook never fails closed (secureClientFailsOpen):
		// every failure path below reads this open mode.
		failMode, opts.FailMode, opts.StrictAvailability = "open", "open", false
	}
	if opts.StrictAvailability && !opts.ManagedEnterprise && (sp.connector == "copilot" || sp.connector == "antigravity") {
		// Strict availability closes a per-user Copilot CLI or Antigravity
		// hook whatever mode it was rendered with, as copilot-hook.sh and
		// antigravity-hook.sh do: the answer checks (decide) and every
		// failure path read the closed mode, so a Windows sidecar rendered
		// open cannot let a block without its native deny through. Other
		// connectors keep strict availability's transport and missing-token
		// scope.
		failMode = "closed"
		opts.FailMode = "closed"
	}
	if reason := strings.TrimSpace(opts.InvocationFailure); reason != "" && !opts.ManagedEnterprise {
		return failInvocation(opts, sp, reason)
	}
	if opts.ManagedEnterprise && strings.TrimSpace(opts.ManagedRuntimeFailure) != "" {
		if code, handled := refuseClosedUnboundHook(&opts, sp, "closed"); handled {
			return code
		}
		reason := strings.TrimSpace(opts.ManagedRuntimeFailure)
		if strings.HasPrefix(reason, ForeignHookBlockedReasonPrefix) {
			return failForeignHookBlocked(opts, sp, reason)
		}
		resolveManagedStandaloneFailureEvent(&opts, sp)
		if opts.ExplainUnenrolledAccount && !sp.failOpenOnly &&
			(reason == managedSIDUnregisteredReason || reason == managedEnrollmentPendingReason) {
			// While the gateway service is proven stopped nothing enrolls
			// an account, so the wait text is wrong for a new account and for
			// an excluded one (its exclusion is read from the gateway). The
			// call is refused, closed, with the outage text an enrolled
			// account gets (GAP-1010). Such a failure resolved no gateway
			// service, so the stopped test reads the standalone one.
			if stoppedOpts := withStandaloneGatewayService(opts); managedGatewayProvenStopped(stoppedOpts) {
				return failUnreachable(stoppedOpts, sp, "closed", managedGatewayNotRunningReason)
			}
			return failEnrollmentRefusal(opts, sp, reason)
		}
		return failUnreachable(
			opts,
			sp,
			managedRuntimeFailureMode(opts, reason),
			reason,
		)
	}

	// A registration that lost its event is refused before an early exit
	// (an unavailable home, oversized input) answers it as an event that
	// cannot block.
	if code, handled := refuseClosedUnboundHook(&opts, sp, failMode); handled {
		return code
	}

	// DEFENSECLAW_HOME guard: an ordinary removed/disabled installation is an
	// intentional no-op. Administrator-managed hooks carry ManagedEnterprise
	// (and invalid runtimes also set StrictAvailability), so a missing or
	// disabled machine-policy home must block instead of bypassing enforcement.
	if info, err := os.Stat(opts.Home); err != nil || !info.IsDir() {
		if opts.ManagedEnterprise {
			resolveManagedStandaloneFailureEvent(&opts, sp)
			return failUnreachable(
				opts,
				sp,
				"closed",
				managedRuntimeHomeMissingReason,
			)
		}
		return handleUnavailableHome(opts, sp, failMode, "DefenseClaw home is unavailable")
	}
	if _, err := os.Stat(filepath.Join(opts.Home, ".disabled")); err == nil {
		if secureClientFailsOpen(opts) {
			// A user-writable sentinel cannot switch a Secure Client hook
			// off, and Secure Client never fails closed: the sentinel is
			// recorded and ignored, and the call is checked as usual.
			recordManagedHookDecision(opts, sp, managedRuntimeDisableSentinelReason, "runtime", "open", false)
		} else if res := emergencyLatchCheck(opts); res.Held {
			// An active Emergency Stop outage latch overrides <home>/.disabled
			// so a local sentinel cannot bypass an engaged stop.
			opts.emergencyLatchSeen = true
			opts.emergencyLatchEpoch = res.Epoch
			opts.FailMode = "closed"
			opts.StrictAvailability = true
			return failUnreachable(opts, sp, "closed", "EMERGENCY_STOP")
		} else {
			if opts.ManagedEnterprise {
				resolveManagedStandaloneFailureEvent(&opts, sp)
				return failUnreachable(
					opts,
					sp,
					"closed",
					managedRuntimeDisableSentinelReason,
				)
			}
			return handleUnavailableHome(opts, sp, failMode, "DefenseClaw home is disabled")
		}
	}

	payload, overflow, err := readCapped(opts.Stdin, opts.MaxBody)
	opts.failurePayload = payload
	// The agent may take its time writing the payload: an install that
	// started meanwhile closes this call.
	failMode = closeDuringInstall(&opts, failMode)
	if err != nil {
		// stdin read error is treated like an oversized/unusable payload.
		overflow = true
	}
	if overflow {
		if opts.ManagedCursorBridge != nil && sp.connector == "claudecode" &&
			payloadPrefixFields(payload)["cursor_version"] != "" && managedCursorBridgeActive(opts) {
			return 0
		}
		if code, denied := denyQuarantinedOversizedAgent(opts, sp, payload); denied {
			return code
		}
		opts.Event = managedHermesPrefixEvent(opts, sp, payload)
		return handleOversized(ctx, opts, sp, failMode, payload, startedAt)
	}
	if strings.EqualFold(strings.TrimSpace(opts.Connector), "codex") {
		event, bindingErr := validateCodexInvocationBinding(
			opts.Event,
			opts.HookContractID,
			payload,
		)
		opts.Event = strings.TrimSpace(opts.Event)
		if bindingErr != nil {
			if managedNativeDecision(opts) {
				return failManagedCodexBinding(opts, sp, bindingErr.Error())
			}
			return failResponse(opts, sp, nonOutageFailMode(opts, failMode), bindingErr.Error())
		}
		opts.Event = event
	} else if strings.EqualFold(strings.TrimSpace(opts.Connector), "antigravity") {
		opts.Event = strings.TrimSpace(opts.Event)
		if !validAntigravityEvent(opts.Event) {
			// Antigravity's official stdin schemas do not carry event identity.
			// Setup binds a reviewed event into each protected command; never
			// accept a payload-selected substitute when that binding is absent.
			return failResponse(opts, sp, "open", "missing or unsupported Antigravity hook event binding")
		}
	} else {
		bound := strings.TrimSpace(opts.Event) != ""
		opts.Event = resolveHookEvent(opts.Event, payload)
		if !bound && sp.connector == "hermes" && hookEventFieldsConflict(payload) {
			// Disagreeing event fields are ambiguous input, never a gateway
			// outage: outside Secure Client they block in every fail mode.
			conflict := opts
			if !opts.SecureClient {
				conflict.FailMode = "closed"
			}
			if hermesBlocksFailures(conflict, sp) {
				return failHermesEventConflict(conflict, sp)
			}
		}
	}
	sp = copilotLocalBindingCLIDelivery(&opts, sp, payload)
	if opts.Connector == "copilot" && !validCopilotEventForOptions(opts) {
		// Copilot's official camelCase stdin bodies do not identify the
		// event. Setup supplies the reviewed event through an exact --event
		// binding; never infer it from a body field or forward an untrusted
		// registration. A hook that fails closed was refused above
		// (refuseClosedUnboundHook). A broken binding is no gateway outage:
		// only a Secure Client hook gives Copilot its documented fail-open
		// result for this local integration failure.
		return failResponse(opts, sp, nonOutageFailMode(opts, failMode), "missing or unsupported Copilot hook event binding")
	}
	if opts.AgentQuarantined != nil {
		if suppressCursorCompatibilityImport(opts, payload) {
			return 0
		}
		if agentQuarantineEligible(opts, sp) {
			opts.quarantineChecked = true
			if version, blocked := opts.AgentQuarantined(sp.connector, opts.Event); version > 0 && blocked {
				opts.quarantineFallbackVersion = version
			}
		}
	}
	deadline := answerDeadline(opts, startedAt)
	// The work before the gateway request (the foreign-hook scan and
	// session exchange, the managed runtime) counts against the answer
	// budget. When it left the gateway less than hookGatewayAnswerFloor, a
	// missing answer is not the gateway's outage, and fail mode open does not
	// apply to it (final review, P2).
	opts.answerSpentLocally = gatewayAnswerWindowShort(opts, deadline)
	switch {
	case opts.answerWatch != nil && deadline.IsZero():
		// The hook command armed the watchdog for an event that is not a
		// tool call after all: it stands down.
		opts.answerWatch.answered()
	case opts.answerWatch != nil:
		opts.answerWatch.adopt(&opts, sp, failMode)
	case !deadline.IsZero():
		// A tool call is answered by its answer deadline even when this
		// process runs late (GAP-0155, GAP-0167).
		watchdog := startAnswerWatchdog(&opts, sp, failMode, deadline, progressCeiling(opts, startedAt))
		return watchdog.finish(sendToGateway(ctx, opts, sp, failMode, payload, startedAt))
	}
	return sendToGateway(ctx, opts, sp, failMode, payload, startedAt)
}

// failInvocation answers a per-user hook command that failed before it
// could check the call (Options.InvocationFailure) with the connector's
// closed answer for that event: Codex's own block object, Claude Code's,
// Devin's and Kiro's exit 2, Hermes' block directive, Copilot's and
// Antigravity's deny, Cursor's. It reads the payload for the event an
// unbound command does not name; an unbound Copilot or Antigravity command
// gets the denies refuseClosedUnboundHook gives.
func failInvocation(opts Options, sp spec, reason string) int {
	opts.FailMode = "closed"
	opts.StrictAvailability = true
	if code, handled := refuseClosedUnboundHook(&opts, sp, "closed"); handled {
		return code
	}
	payload, _, _ := readCapped(opts.Stdin, opts.MaxBody)
	opts.Event = resolveHookEvent(strings.TrimSpace(opts.Event), payload)
	return failResponse(opts, sp, "closed", reason)
}

// sendToGateway is Run once the call's payload and event are known: it
// builds the gateway client, reads the token and sends the call.
func sendToGateway(ctx context.Context, opts Options, sp spec, failMode string, payload []byte, startedAt time.Time) int {
	requestTimeout := hookRequestTimeout(opts.Connector, opts.Event) - time.Since(startedAt)
	if requestTimeout <= 0 {
		// The hook spent its own budget: no gateway outage was observed.
		return failUnreachable(opts, sp, nonOutageFailMode(opts, failMode), "hook request budget exhausted before gateway contact")
	}
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(ctx, requestTimeout)
	requestHandedOff := false
	defer func() {
		if !requestHandedOff {
			cancel()
		}
	}()
	if opts.ManagedEnterprise && opts.ManagedStandalone && strings.TrimSpace(opts.ManagedUnixSocket) == "" {
		// The standalone profile has exactly one hook transport, the
		// peer-authorized unix socket. Without it there is nothing this
		// hook may contact: never fall back to loopback TCP or a token.
		return failUnreachable(opts, sp, "closed", managedGatewayPeerUnverifiedReason)
	}
	if opts.HTTPClient == nil {
		if opts.ManagedEnterprise {
			var err error
			// A gateway that binds its own hook socket (macOS) has none
			// for a moment while it restarts: wait for it within the
			// restart budget instead of failing closed at once.
			opts.HTTPClient, err = newManagedHookHTTPClient(ctx, opts, requestTimeout,
				gatewayRestartDeadline(opts, startedAt))
			if err != nil {
				if opts.SecureClient && secureClientHook(opts) {
					// The address and service name come from the authenticated
					// runtime generation, so a build failure cannot select
					// another peer; no request is sent and the fail mode
					// decides. The standalone profile keeps its peer refusal.
					return failUnreachable(opts, sp, failMode, managedGatewayEndpointInvalidReason)
				}
				return failUnreachable(withManagedOutage(opts, err), sp, managedPeerFailMode(opts, failMode, err), managedPeerFailureReason(opts, err))
			}
		} else {
			var err error
			opts.HTTPClient, err = newPerUserHookHTTPClient(requestTimeout, opts.APIAddr)
			if err != nil {
				return failUnreachable(opts, sp, "closed", "per-user gateway listener ownership could not be verified: "+err.Error())
			}
			opts.perUserLoopbackDial = true
		}
	}

	// Cursor 2.4+ imports Claude Code hooks while also running its native
	// Cursor hooks. The imported invocation is still a Cursor event and carries
	// a top-level cursor_version marker. When DefenseClaw's live Cursor bridge
	// is installed, let that bridge be the sole policy and telemetry owner so
	// the same event is not also attributed to Claude Code. Keep this before the
	// missing-token branch: a missing Claude token must not fail-closed an
	// imported Cursor copy that the Cursor bridge is already handling.
	if (opts.AgentQuarantined == nil || opts.oversizedReview) && suppressCursorCompatibilityImport(opts, payload) {
		return 0
	}
	payload = enrichClaudeCodeStopTranscriptUsage(opts, payload)

	var token string
	if opts.ManagedEnterprise && opts.ManagedStandalone {
		// The standalone hook socket authenticates this process by its
		// kernel-verified uid. No bearer is read or sent, so there is no
		// user-readable credential to steal or replay.
		return doRequest(ctx, opts, sp, failMode, payload, "", cancel, &requestHandedOff)
	}
	if opts.ManagedEnterprise && opts.AuthenticatedManagedToken != nil {
		// The resolver authenticated this token as part of one immutable
		// runtime generation. Do not touch the legacy token paths here: doing
		// so would split authority across generations after validation.
		token = *opts.AuthenticatedManagedToken
		if strings.TrimSpace(token) == "" {
			return failUnreachable(
				opts,
				sp,
				secureClientAvailabilityMode(opts, failMode),
				managedRuntimeTokenEmptyReason,
			)
		}
	} else {
		// Missing-token branch: only taken when BOTH the env token is empty AND
		// the resolved token sidecar is absent. (An empty token inside an existing
		// file is intentionally NOT a missing token — it selects the loopback
		// no-auth path, same as the .sh.)
		tokenFile, scopedTokenFile := hookTokenFile(opts.HookDir, opts.Connector)
		if opts.Token == "" && !fileExists(tokenFile) {
			return handleMissingToken(opts, sp, failMode, missingTokenFile(opts.HookDir, opts.Connector, tokenFile))
		}

		token = opts.Token
		if scopedTokenFile || token == "" {
			loaded, readErr := readTokenFileForModeE(
				tokenFile,
				scopedTokenFile,
				opts.ManagedEnterprise,
			)
			if readErr != nil && opts.ManagedEnterprise {
				// Managed enterprise mode must not silently omit Authorization when
				// the token sidecar is present but unreadable, malformed, or fails a
				// stability/identity check. No request is sent, so unauthenticated
				// loopback requests never sneak past connector-side auth; the
				// hook fails closed except under Secure Client, where the
				// configured fail mode decides.
				return failUnreachable(opts, sp, secureClientAvailabilityMode(opts, failMode), managedHookTokenUnreadableReason)
			}
			if opts.ManagedEnterprise && strings.TrimSpace(loaded) == "" {
				// An empty sidecar parses without error but sendHookRequest would
				// then omit Authorization entirely and the connector-side loopback
				// path would accept the credential-less request. Managed mode has
				// no no-auth path, so no request is sent; the hook fails closed
				// except under Secure Client, where the configured fail mode
				// decides.
				return failUnreachable(opts, sp, secureClientAvailabilityMode(opts, failMode), managedHookTokenEmptyReason)
			}
			token = loaded
		}
	}

	return doRequest(ctx, opts, sp, failMode, payload, token, cancel, &requestHandedOff)
}

// RunCodexNotify forwards the JSON payload Codex appends to its configured
// `notify` argv array. Notifications are telemetry-only and deliberately
// best-effort: every local/configuration/transport/response failure returns 0,
// matching the legacy Bash bridge's `curl ... || true` contract.
func RunCodexNotify(ctx context.Context, opts Options, payload []byte) int {
	opts = withDefaults(opts)
	if info, err := os.Stat(opts.Home); err != nil || !info.IsDir() {
		return 0
	}
	if _, err := os.Stat(filepath.Join(opts.Home, ".disabled")); err == nil {
		if !emergencyLatchActive(opts) {
			return 0
		}
	}
	if len(payload) == 0 || int64(len(payload)) > opts.MaxBody {
		return 0
	}

	var token string
	if opts.ManagedEnterprise && opts.AuthenticatedManagedToken != nil {
		token = *opts.AuthenticatedManagedToken
		if strings.TrimSpace(token) == "" {
			// Notifications remain best-effort, but authenticated managed mode
			// must never fall back to a different generation's token sidecar.
			fmt.Fprintln(opts.Stderr, "authenticated managed runtime token is empty")
			return 0
		}
	} else {
		tokenFile, scopedTokenFile := hookTokenFile(opts.HookDir, "codex")
		if opts.Token == "" && !fileExists(tokenFile) {
			return 0
		}
		token = opts.Token
		if scopedTokenFile || token == "" {
			token = readTokenFileForMode(
				tokenFile,
				scopedTokenFile,
				opts.ManagedEnterprise,
			)
		}
	}

	if perUserForeignListener(opts) > 0 {
		return 0
	}
	notifyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(notifyCtx, http.MethodPost,
		"http://"+opts.APIAddr+"/api/v1/codex/notify", bytes.NewReader(payload))
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DefenseClaw-Client", "codex-notify/1.0")
	req.Header.Set("x-defenseclaw-source", "codex-notify")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if v := strings.TrimSpace(opts.TraceParent); v != "" && validTraceparent(v) {
		req.Header.Set("traceparent", v)
	}
	if v := strings.TrimSpace(opts.TraceState); v != "" && validTracestate(v) {
		req.Header.Set("tracestate", v)
	}
	if opts.HTTPClient == nil {
		if opts.ManagedEnterprise {
			var err error
			opts.HTTPClient, err = managedEnterpriseHTTPClientFor(
				defaultHookRequestTimeout,
				opts.APIAddr,
				opts.ManagedGatewayServiceName,
				opts.SecureClient,
			)
			if err != nil {
				fmt.Fprintln(opts.Stderr, managedGatewayPeerUnverifiedReason)
				return 0
			}
		} else {
			var err error
			opts.HTTPClient, err = newPerUserHookHTTPClient(defaultHookRequestTimeout, opts.APIAddr)
			if err != nil {
				return 0
			}
		}
	}

	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		if opts.ManagedEnterprise && errors.Is(err, errManagedGatewayPeerUnverified) {
			fmt.Fprintln(opts.Stderr, managedGatewayPeerUnverifiedReason)
		}
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, defaultMaxBody))
	return 0
}

// doRequest performs the gateway POST and dispatches the response through the
// connector-specific decision logic, applying the transport vs response
// failure split exactly like the .sh hooks.
func doRequest(ctx context.Context, opts Options, sp spec, failMode string, payload []byte, token string, requestCancel context.CancelFunc, requestHandedOff *bool) int {
	if pid := perUserForeignListener(opts); pid > 0 {
		return failUnreachable(opts, sp, failMode, foreignListenerReason(opts.APIAddr, pid))
	}
	restartDeadline := gatewayRestartDeadline(opts, opts.StartedAt)
	// Compute the first try's local facts before starting its answer window.
	// On a loaded managed host the account, session, and write-path reads can
	// take time after Run, leaving a healthy gateway only a fraction of the
	// configured answer budget. The early watchdog still caps the whole call.
	opts.requestFacts = &hookRequestFacts{}
	opts.lateOrdinary = lateOrdinaryCheck(opts, payload)
	if opts.ManagedEnterprise && !opts.SecureClient {
		opts.requestFacts.set(make(http.Header), opts, payload)
	}
	// The managed gateway gets its answer window after local preparation,
	// within the hook's process cap. Per-user calls keep their existing
	// invocation-based deadline.
	opts.answerBy = gatewayAnswerDeadline(opts, opts.StartedAt, time.Now())
	ctx, stopAnswer, stopResponseDeadline, releaseAnswer := awaitAnswerBy(ctx, opts.answerBy, progressCeiling(opts, opts.StartedAt), opts.answerWatch)
	ctx, stopWatch, releaseWatch := watchManagedGatewayStarts(ctx, opts, restartDeadline)
	// A per-user prompt, tool result or stop event has no answer deadline: a
	// probe tells a frozen gateway from a busy one (GAP-1107).
	ctx, stopFrozenWatch, releaseFrozenWatch := watchPerUserFrozenGateway(ctx, opts)
	// Reuse the account, session, asset facts and resolved write paths on
	// every retry of this call.
	// A try that must have its connection within the restart budget
	// (connectBy); the response is read under its context.
	var releases []func()
	cleanup := func() {
		for _, release := range releases {
			release()
		}
		releaseWatch()
		releaseAnswer()
		releaseFrozenWatch()
	}
	handedOff := false
	defer func() {
		if !handedOff {
			cleanup()
		}
	}()
	// A per-user hook's first try always gets a moment to connect
	// (firstTryConnectDeadline); the managed first try is send below.
	firstTry := !opts.ManagedEnterprise
	retryingAfterOutage := false
	sendConnectedBy := func() (*http.Response, error) {
		connectDeadline := restartDeadline
		if firstTry {
			firstTry = false
			connectDeadline = firstTryConnectDeadline(restartDeadline, time.Now())
		}
		retry := retryingAfterOutage
		var check *perUserPeerCheck
		onConnect := func() {
			if retry || opts.ManagedEnterprise {
				opts.answerWatch.noDecisionPending()
			}
			// A gateway that only just started and has not answered any
			// call yet may still be warming up: the deadline then follows
			// the outage mode, as the shell hook does (GAP-0295).
			opts.answerWatch.restartWindowContact(opts, sp, failMode, check)
		}
		tryCtx, release := connectBy(withPerUserGatewayHomes(ctx, func() []string { return perUserRecordHomes(opts) }), connectDeadline, onConnect)
		check, _ = tryCtx.Value(perUserPeerCheckKey{}).(*perUserPeerCheck)
		releases = append(releases, release)
		resp, err := sendHookRequest(tryCtx, opts, sp, payload, token)
		return resp, notConnectedError(tryCtx, err)
	}
	send := func() (*http.Response, error) { return sendHookRequest(ctx, opts, sp, payload, token) }
	if !opts.ManagedEnterprise {
		// Every try of a per-user hook.
		send = sendConnectedBy
	}
	if perUserInstallWindowWithoutListener(opts) {
		// This account's installer holds the lock and its gateway is not
		// listening: the call gets the install-window answer at once, not
		// after a dial Windows refuses only after its SYN retries and a
		// restart wait the installer outlasts (GAP-1150).
		return failUnreachable(withPerUserOutage(opts), sp, failMode, perUserGatewayRestartingReason)
	}
	resp, err := send()
	if opts.ManagedEnterprise {
		opts.answerWatch.managedOutageSeen(opts, sp, failMode, err)
	}
	if !opts.ManagedEnterprise {
		retryingAfterOutage = perUserOutageError(opts, err)
		// A first try the gateway refused or dropped met an outage: from now
		// on the answer at the deadline is the outage's, the one this call
		// gives below when the restart outlasts its budget (rel-1-0-6
		// GAP-0295). perUserOutageSeen ignores every other error.
		opts.answerWatch.perUserOutageSeen(opts, sp, failMode, err)
		// This account's own gateway is restarting or starting: send the
		// call again until the restart budget ends, starting the gateway
		// beside the tries after a refused connection.
		wait := awaitPerUserGateway(ctx, opts, restartDeadline, resp, err, send)
		resp, err = wait.resp, wait.err
		// Only a last try this account's gateway refused or dropped is an
		// outage; a listener whose owner was not proven fails below.
		outage := perUserOutageError(opts, err)
		switch {
		case wait.recoveryErr != nil && outage:
			// Keep the cause: hook-failures.jsonl is the only record of
			// why a hook could not start the gateway (GAP-0480).
			return failUnreachable(withPerUserOutage(opts), sp, failMode, coldStartFailureReason(wait.recoveryErr))
		case wait.outlasted && outage, perUserRestartUnanswered(ctx, opts, wait):
			return failUnreachable(withPerUserOutage(opts), sp, failMode, perUserGatewayRestartingReason)
		}
	}
	stopFrozenWatch()
	if err != nil && perUserGatewayFrozen(ctx) {
		// The gateway took the call, and a probe of its verified listener
		// got no answer either: it is frozen, an outage, as a frozen gateway
		// that accepts nothing is (GAP-1107).
		return failPerUserListenerUnanswered(opts, sp, failMode)
	}
	// A managed gateway that is restarting refuses the connection, or drops
	// one it accepted as it exits: send the call again, to the gateway that
	// starts, until the restart budget ends. Every try verifies the peer
	// again, and a call that never gets an answer still fails closed below.
	// A try after such a failure must have its connection within the
	// restart budget: one that began just before the budget ended and met a
	// slow service manager held the not-running deny past the answer budget
	// (GAP-0155, GAP-0167). It ends with the cause the gateway gave before.
	for opts.ManagedEnterprise && err != nil && awaitGatewayRestart(ctx, restartDeadline, err) {
		cause := err
		resp, err = sendConnectedBy()
		if errors.Is(err, errGatewayNotConnected) && ctx.Err() == nil {
			resp, err = nil, cause
			break
		}
		opts.answerWatch.managedOutageSeen(opts, sp, failMode, err)
	}
	if errors.Is(err, errInvalidHookRequest) {
		return failResponse(opts, sp, nonOutageFailMode(opts, failMode), err.Error())
	}
	// A managed Windows hook starts the installer-owned gateway after the
	// restart budget; a per-user hook started its own gateway above.
	if err != nil && opts.ManagedEnterprise && opts.GatewayRecovery != nil && connectionRefused(err) {
		// The service watch is for a call a stopping gateway took: this one
		// reached none, and the start reads the service as stopped until it
		// runs (GAP-0648 review F3). The answer deadline still bounds it.
		stopWatch()
		if recoveryErr := opts.GatewayRecovery(ctx, err); recoveryErr == nil && ctx.Err() == nil {
			// The initial request proved no listener was present. Recovery verifies
			// and starts the exact installer-owned gateway, including authenticated
			// readiness, before this single retry.
			resp, err = sendHookRequest(ctx, opts, sp, payload, token)
		} else if gatewayNoAnswer(ctx) {
			return failNoAnswer(opts, sp, failMode)
		} else {
			return failUnreachable(opts, sp, failMode, coldStartFailedReason)
		}
	}
	// A response status is evidence that the gateway answered. An incomplete
	// 2xx body is an unusable answer, not an outage that may fail open.
	// Error statuses retain their existing retry and refusal handling.
	knownStatus := 0
	// markManagedAnsweredError (w8-mgmt) records the status on opts too, so
	// ManagedOutageFailsOpen, noAnswerFailMode and the watchdog's rendered
	// answer treat every later failure of the call as an answered error.
	noteStatus := func() {
		if err != nil {
			return
		}
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests && !opts.SecureClient {
			// Read before the refusal is marked: the watchdog answer is
			// rendered from this copy of opts, and again when a resend's
			// 429 changes it (markManagedAnsweredError).
			opts.callerOverBudget = callerBudgetRefusal(resp)
		}
		markManagedAnsweredError(&opts, sp, resp.StatusCode)
		if resp != nil && !opts.SecureClient &&
			(resp.StatusCode >= 200 && resp.StatusCode < 300 || managedNativeDecision(opts)) {
			knownStatus = resp.StatusCode
			opts.answerWatch.gatewayAnsweredError(opts, sp, resp.StatusCode)
		}
	}
	noteStatus()
	// A gateway that has taken all it can answer in time (or an account over
	// its own budget) answers 429 with Retry-After at once. The call has not
	// been evaluated, so it is sent again a few times within the hook's own
	// deadline instead of failing the tool call for a burst the gateway
	// clears in seconds (GAP-0205).
	//
	// A tool call with an answer budget is never denied for a busy gateway
	// before that budget ends (GAP-0050, owner ruling: in action or closed
	// mode a deny only after the full hook budget). A refusal of the
	// account's own budget (its in-flight cap or rate) clears as soon as
	// one of the account's own calls ends, usually well inside the whole
	// second Retry-After can say, so such a call is sent again after
	// hookCallerBusyRetryDelay; a resend that no longer fits waits for the
	// budget to end and the call is then denied as unanswered.
	retries := hookBusyRetries
	if !opts.answerBy.IsZero() {
		retries = hookBusyBoundedRetries
	}
	for retry := 0; !opts.SecureClient && err == nil && resp.StatusCode == http.StatusTooManyRequests && retry < retries; retry++ {
		delay := retryAfterDelay(resp.Header.Get("Retry-After"))
		if !opts.answerBy.IsZero() && opts.callerOverBudget {
			delay = min(delay, hookCallerBusyRetryDelay)
		}
		_ = resp.Body.Close()
		if !retryFitsAnswer(opts.answerBy, delay) {
			// A resend could not be answered within the tool call's
			// answer budget: the gateway is too busy for it now. The call
			// is denied when the budget ends, not before it.
			<-ctx.Done()
			if gatewayNoAnswer(ctx) {
				return failAfterErrorStatus(opts, sp, failMode, knownStatus)
			}
			return failUnreachable(opts, sp, nonOutageFailMode(opts, failMode), managedBusyRefusal(opts))
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			if gatewayNoAnswer(ctx) {
				return failAfterErrorStatus(opts, sp, failMode, knownStatus)
			}
			// The gateway answered 429: it is up, so no outage applies.
			return failUnreachable(opts, sp, nonOutageFailMode(opts, failMode), managedBusyRefusal(opts))
		case <-timer.C:
		}
		resp, err = sendHookRequest(ctx, opts, sp, payload, token)
		noteStatus()
	}
	// A newly enrolled Windows standalone account holds its runtime (and the
	// credential in it) a moment before the guardian's authorization ledger,
	// which the gateway rereads every second, names it, so its first call
	// can meet a 401 (GAP-0680). The call was not evaluated: send it again a
	// few times within the hook's deadline. Secure Client is unchanged.
	for retry := 0; err == nil && resp.StatusCode == http.StatusUnauthorized &&
		opts.ManagedEnterprise && opts.ExplainUnenrolledAccount && retry < hookAuthRetries &&
		retryFitsAnswer(opts.answerBy, hookAuthRetryDelay); retry++ {
		_ = resp.Body.Close()
		timer := time.NewTimer(hookAuthRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return failGatewayUnauthorized(opts, sp, nonOutageFailMode(opts, failMode), payload)
		case <-timer.C:
		}
		resp, err = sendHookRequest(ctx, opts, sp, payload, token)
		noteStatus()
	}
	delivery := (*hookDeliveryRequest)(nil)
	if err == nil && resp != nil {
		delivery = hookDeliveryResponse(resp.Body)
	}
	stopWatch()
	if delivery != nil && !delivery.capabilityReceived() {
		// A server that asks for a receipt without advertising full duplex
		// cannot accept one: its proposal is not an enforceable answer.
		delivery.close()
		_ = resp.Body.Close()
		return failResponse(opts, sp, "closed", "gateway delivery confirmation unavailable")
	}
	// Every check of the answer below, and every failure answer, uses the
	// install state of now: an install that started while the gateway had
	// not answered closes this call.
	failMode = closeDuringInstall(&opts, failMode)
	if err != nil {
		if managedNativeDecision(opts) && opts.answeredErrorStatus != 0 {
			return failAfterErrorStatus(opts, sp, "closed", opts.answeredErrorStatus)
		}
		if code, ok := failPerUserRestartWindow(ctx, opts, sp, failMode); ok {
			// The connection reached a gateway that only just started and
			// has answered nothing yet: its restart outage, not a decision
			// it withheld (rel-1-0-6 GAP-0295).
			return code
		}
		if !opts.SecureClient && opts.answerWatch.hasPendingDecision() {
			// A connected retry or progress report still needs a final decision.
			return failNoAnswer(opts, sp, failMode)
		}
		reason := "gateway unreachable"
		switch cause := context.Cause(ctx); {
		case errors.Is(cause, errGatewayNoAnswer):
			// No decision in time: the hook's fail mode decides, unless
			// the gateway already answered with an error status.
			return failAfterErrorStatus(opts, sp, failMode, knownStatus)
		case errors.Is(cause, errGatewayStartFailing):
			reason = errGatewayStartFailing.Error()
		case errors.Is(cause, errGatewayRestarting) && !errors.Is(err, errManagedGatewayNotRunning):
			// A restart does not prove that the gateway service is stopped.
			// A last try that proved the hook socket missing in its trusted
			// folder does, even when it ended after the restart budget on a
			// slow host: that call follows the administrator's mode like
			// every other call of the outage (rel-1-0-6 GAP-0216).
			return failUnreachable(opts, sp, "closed", managedGatewayRestartingReason)
		}
		if errors.Is(err, errManagedGatewayPeerUnverified) {
			// Managed peer-verification failure fails closed on the transport
			// surface too, mirroring the up-front client-build path: a managed
			// hook launched with FailMode="open" must not let an unverified
			// gateway peer surface as an allow-by-default. The one exception
			// is a gateway service that is not running (see
			// managedPeerFailMode).
			return failUnreachable(withManagedOutage(opts, err), sp, managedPeerFailMode(opts, failMode, err), managedPeerFailureReason(opts, err))
		}
		if errors.Is(err, errPerUserListenerUnanswered) && !opts.ManagedEnterprise {
			return failPerUserListenerUnanswered(opts, sp, failMode)
		}
		if errors.Is(err, errPerUserPeerUnverified) {
			// A deadline on the peer check is a local verification failure,
			// not a verified gateway that gave no HTTP status.
			return failUnreachable(opts, sp, "closed", perUserPeerUnverifiedReason(opts))
		}
		if !opts.SecureClient && (errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, errGatewayTookCallNoAnswer) || errors.Is(ctx.Err(), context.DeadlineExceeded)) {
			return failNoAnswer(opts, sp, failMode)
		}
		if reason == "gateway unreachable" && !opts.SecureClient && !secureClientHook(opts) && errors.Is(err, errGatewayTookCallNoAnswer) {
			// Same fail mode; the record says the gateway stalled, not that
			// it could not be reached. Secure Client keeps its reason.
			reason = noAnswerReason(opts)
		}
		if perUserOutageError(opts, err) {
			// This account's gateway refused or dropped the connection, or
			// gave none in time, and sent no status: an outage.
			opts = withPerUserOutage(opts)
		} else if !opts.ManagedEnterprise && errors.Is(err, errPerUserPeerUnverified) {
			reason = perUserPeerUnverifiedReason(opts)
		}
		return failUnreachable(opts, sp, failMode, reason)
	}
	defer func() {
		if !handedOff {
			_ = resp.Body.Close()
		}
	}()
	// A successful verdict is in only when its whole body is: the answer
	// budget holds while it is read. A gateway that sent its headers and part
	// of a body, then stalled or dropped the connection, has not answered, and
	// the bytes it sent are never taken as its decision. An error status is
	// already an answered refusal even if its body stalls or the connection
	// drops.
	var body []byte
	var readErr error
	if delivery != nil || resp.Header.Get(HookDeliveryRequiredHeader) == "1" {
		// A released request's answer is the same one line, ahead of the
		// gateway's audit write.
		body, readErr = bufio.NewReader(io.LimitReader(resp.Body, defaultMaxBody+1)).ReadBytes('\n')
	} else {
		body, readErr = io.ReadAll(io.LimitReader(resp.Body, defaultMaxBody+1))
	}
	if delivery == nil {
		stopAnswer()
	} else if readErr == nil && int64(len(body)) <= defaultMaxBody {
		// The complete proposal arrived in time. Its deadline no longer
		// governs the receipt, but the watchdog still owns the agent output
		// until finish commits it.
		stopResponseDeadline()
	}
	if (readErr != nil || int64(len(body)) > defaultMaxBody) && managedNativeDecision(opts) &&
		(resp.StatusCode < 200 || resp.StatusCode >= 300) {
		// The status line already answered with an error. A truncated or
		// oversized body cannot turn that error into an outage allow.
		return failResponse(opts, sp, nonOutageFailMode(opts, failMode), fmt.Sprintf("gateway returned HTTP %d", resp.StatusCode))
	}
	if readErr != nil {
		// HTTP 2xx plus an incomplete body is a malformed answer. The
		// gateway was reached, so outage-open mode cannot apply.
		return failAfterErrorStatus(opts, sp, failMode, knownStatus)
	}
	if int64(len(body)) > defaultMaxBody {
		if opts.SecureClient {
			return failResponse(opts, sp, normalizeFailMode(opts.FailMode), "gateway response too large")
		}
		return failResponse(opts, sp, "closed", "gateway response too large")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		opts.gatewayRefusal = perUserRefusalText(opts, resp.StatusCode, body)
	}
	// An HTTP status proves that the gateway was reached. Only Secure Client
	// may apply an open preference to a refusal or server error.
	answeredFailMode := nonOutageFailMode(opts, failMode)
	switch {
	case resp.StatusCode >= 500 && resp.StatusCode < 600:
		// A server error is the running gateway's answer, never an outage:
		// it closes outside Secure Client in every tier and fail mode.
		if !opts.SecureClient {
			reason := fmt.Sprintf("gateway returned HTTP %d", resp.StatusCode)
			if (managedStandaloneHook(opts) || perUserGatewayHook(opts)) && gatewayAuditUnavailable(resp.StatusCode, body) {
				// The gateway could not journal the call's audit record
				// (a full audit disk): say so, not "an answer DefenseClaw
				// could not use" (rel-1-0-6 GAP-0174) or a bare "HTTP 503"
				// (rel-1-0-10:GAP-1222).
				reason = auditUnavailableReason
			}
			return failResponse(opts, sp, answeredFailMode, reason)
		}
		return failUnreachable(opts, sp, failMode, fmt.Sprintf("gateway returned HTTP %d", resp.StatusCode))
	case (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge) &&
		refusalReason(body) == MalformedHookPayloadReason && !opts.SecureClient:
		// A malformed event is a local check failure, never a gateway
		// outage. An explicit per-user open setting cannot turn it into
		// a tool call whose pre-tool fields DefenseClaw never parsed.
		return failResponse(opts, sp, "closed", "gateway refused malformed hook payload")
	case resp.StatusCode == http.StatusForbidden && refusalReason(body) == SurfaceUnverifiedReason:
		// A policy decision, not a failure: block in every fail mode (a stop
		// event keeps its neutral allow).
		if strings.TrimSpace(opts.Event) == "" {
			opts.Event = resolveHookEvent("", payload)
		}
		return failForeignHookBlocked(opts, sp, surfaceUnverifiedText(opts))
	case resp.StatusCode == http.StatusForbidden && managedStandaloneHook(opts) &&
		refusalReason(body) == managedUIDUnregisteredReason:
		// The gateway is up and refuses an account the enumerator has not
		// enrolled yet, or one the policy excludes: say which, not "HTTP
		// 403" (GAP-0738, identity-round GAP-1181).
		if strings.TrimSpace(opts.Event) == "" {
			opts.Event = resolveHookEvent("", payload)
		}
		return failEnrollmentRefusalOf(opts, sp, managedUIDUnregisteredReason, refusalExcluded(body))
	case resp.StatusCode == http.StatusForbidden && managedStandaloneHook(opts) &&
		refusalReason(body) == managedRootDeniedReason:
		// enrollment.root: deny refuses root: say so, not "an answer
		// DefenseClaw could not use" (GAP-0556).
		if strings.TrimSpace(opts.Event) == "" {
			opts.Event = resolveHookEvent("", payload)
		}
		return failEnrollmentRefusal(opts, sp, managedRootDeniedReason)
	case resp.StatusCode == http.StatusUnauthorized:
		// An authentication refusal is integrity, not an outage. A Windows
		// standalone account meets it in its first minutes (GAP-0722).
		return failGatewayUnauthorized(opts, sp, answeredFailMode, payload)
	case resp.StatusCode == http.StatusForbidden:
		// An authentication refusal is integrity, not an outage.
		return failResponse(opts, sp, answeredFailMode, fmt.Sprintf("gateway returned HTTP %d", resp.StatusCode))
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return failResponse(opts, sp, answeredFailMode, fmt.Sprintf("gateway returned HTTP %d", resp.StatusCode))
	}

	if delivery == nil {
		// The answer is complete: release the connection before the targets
		// are read again, so the reading is the last step before the answer.
		_ = resp.Body.Close()
	}
	checkedProjection := resp.Header.Get(agentquarantine.CheckedHeader)
	if opts.quarantineFallbackVersion > 0 && checkedProjection != strconv.Itoa(opts.quarantineFallbackVersion) {
		// A gateway running a different projection version cannot clear
		// this local denial during a rolling upgrade.
		return emitAgentQuarantine(opts, sp)
	}
	patchWatch := opts.requestFacts.watch()
	if patchWatch != nil && !gatewayBlocked(body) && patchWatch.Changed() {
		// The gateway judged the patch targets the hook read before the
		// request; one leads elsewhere now. Behind ProtectHome only this hook
		// can read it again (GAP-0488, GAP-0073). A block answer is not
		// replaced: it already stops the call and names the rule, and a
		// target that is itself a protected file reads as changed here
		// (GAP-1007).
		return failResponse(opts, sp, "closed", "a patch target changed after DefenseClaw reviewed it")
	}
	if delivery == nil && agentQuarantineEligible(opts, sp) {
		usable, nativeBlock := quarantineGatewayReply(sp, opts.Event, body)
		if opts.quarantineFallbackVersion > 0 && !usable {
			// The marker alone cannot clear a known denial when the
			// gateway's response is malformed or contradicts its action.
			return emitAgentQuarantine(opts, sp)
		}
		if !nativeBlock && agentQuarantineEngagedBeforeReply(opts, sp) {
			// Recheck a reply that may let the action run. Preserve the
			// Gateway's reason and stop behavior when it already denied it.
			return emitAgentQuarantine(opts, sp)
		}
		// The completed response path already checked the local projection
		// when needed. The connector renderer need not repeat that read.
		opts.quarantineChecked = false
	}
	code := sp.decide(opts, body)
	if code == 0 && patchWatch != nil && gatewayAllowed(body) {
		// The allow is written to the agent by the answer watchdog after this
		// returns, or already is; the agent reads it only when this hook
		// exits. Read the targets once more after the write and revoke the
		// allow (a failure exit and a block answer) when one changed.
		revoke := func(stdout, stderr io.Writer) (int, bool) {
			if !patchWatch.Changed() {
				return 0, false
			}
			revoked := opts
			revoked.answerWatch, revoked.Stdout, revoked.Stderr = nil, stdout, stderr
			return failResponse(revoked, sp, "closed", "a patch target changed while DefenseClaw answered"), true
		}
		if opts.answerWatch != nil {
			opts.answerWatch.setRevoke(revoke)
		} else if revoked, ok := revoke(opts.Stdout, opts.Stderr); ok {
			code = revoked
		}
	}
	if opts.oversizedReview && validUniqueGatewayResponse(body) {
		if gatewayAllowed(body) {
			quiet := opts
			quiet.Stderr = io.Discard
			logHookFailure(quiet, sp, "stdin body exceeded cap; oversize, command not inspected", "transport", "open", false)
			fmt.Fprintf(opts.Stderr, "defenseclaw: warning: %s hook payload exceeded the bounded inspection cap (oversize, command not inspected); gateway allowed this call and recorded its verdict\n", sp.connector)
		}
	}
	if delivery != nil && resp.StatusCode == http.StatusOK && readErr == nil {
		opts.answerWatch.setDeliveryReceipt(func(answered, localBlock bool) {
			// finish calls this only after it writes the answer to the agent.
			// The receipt shares the managed process deadline with the answer.
			// On a managed call outside Secure Client a verdict read after
			// that deadline never reaches the agent: the watchdog's closed
			// answer does (lateAnswerDue).
			stopAnswer()
			if answered {
				receiptWait := hookDeliveryReceiptTimeout
				if cap := answerDeadline(opts, opts.StartedAt); !cap.IsZero() && time.Until(cap) < receiptWait {
					receiptWait = time.Until(cap)
				}
				if receiptWait < 0 {
					receiptWait = 0
				}
				// The receipt transport outlives the answer context for a
				// watchdog token. Bound a normal confirmation with its own
				// timer as well.
				receiptTimer := time.AfterFunc(receiptWait, delivery.close)
				defer receiptTimer.Stop()
				if delivery.acknowledge(localBlock) == nil {
					// Keep the request alive until HTTP has carried the receipt
					// to the gateway. A successful Pipe.Write alone only proves
					// that the transport read it into its own buffer.
					var confirmed [len(HookDeliveryConfirmed)]byte
					_, _ = io.ReadFull(resp.Body, confirmed[:])
				}
			} else {
				delivery.close()
			}
			_ = resp.Body.Close()
			cleanup()
			requestCancel()
		})
		handedOff = true
		*requestHandedOff = true
	}
	return code
}

// gatewayAction reads the action of a gateway answer the way decide does: the
// exact key "action", trimmed and lower-cased. ambiguous is set when the body
// is not a unique-key JSON object or carries another key that differs from
// "action" only in case; such a body is never taken as a block here, so no
// protected-target check is skipped on a reading the decision does not share.
func gatewayAction(body []byte) (action string, ambiguous bool) {
	if !validUniqueGatewayResponse(body) {
		return "", true
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return "", true
	}
	for key := range fields {
		if key != "action" && strings.EqualFold(key, "action") {
			ambiguous = true
		}
	}
	action, _ = rawString(fields, "action")
	return action, ambiguous
}

// quarantineGatewayReply checks whether the response can clear a cached local
// denial and whether it carries an effective denial in the product's format.
func quarantineGatewayReply(sp spec, event string, body []byte) (usable, nativeBlock bool) {
	action, ambiguous := gatewayAction(body)
	if ambiguous {
		return false, false
	}
	switch action {
	case "allow", "alert", "confirm":
		return true, false
	case "block":
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			return false, false
		}
		output := compactField(fields, sp.outputField)
		if event == "PermissionRequest" && (sp.connector == "claudecode" || sp.connector == "codex") {
			// A generic block or turn-stop reply is not a native permission
			// decision. An engaged projection must supply the nested denial.
			var native, specific, decision map[string]json.RawMessage
			nativeBlock = json.Unmarshal([]byte(output), &native) == nil &&
				json.Unmarshal(native["hookSpecificOutput"], &specific) == nil &&
				rawStringOr(specific, "hookEventName", "") == event &&
				json.Unmarshal(specific["decision"], &decision) == nil &&
				rawStringOr(decision, "behavior", "") == "deny"
			return nativeBlock, nativeBlock
		}
		if output == "" {
			// These hooks synthesize a native denial for a generic block.
			// Copilot needs the Gateway to supply its native response.
			switch sp.connector {
			case "claudecode", "codex", "cursor":
				nativeBlock = agentquarantine.CanBlockHook(sp.connector, event)
			}
			return nativeBlock, nativeBlock
		}
		if sp.connector == "cursor" {
			var native map[string]json.RawMessage
			if !agentquarantine.CanBlockHook(sp.connector, event) || json.Unmarshal([]byte(output), &native) != nil {
				return false, false
			}
			if event == "beforeSubmitPrompt" {
				nativeBlock = bytes.Equal(native["continue"], []byte("false"))
			} else {
				// A turn-stop signal alone cannot clear a local tool denial.
				nativeBlock = rawStringOr(native, "permission", "") == "deny"
			}
			return nativeBlock, nativeBlock
		}
		if sp.connector == "codex" && event == "PreToolUse" {
			// Codex rejects the universal stop fields on PreToolUse, even
			// when the same object carries a tool denial.
			var native map[string]json.RawMessage
			if json.Unmarshal([]byte(output), &native) != nil || native["continue"] != nil || native["stopReason"] != nil {
				return false, false
			}
		}
		nativeBlock = nativeOutputAgrees(sp, event, "block", output)
		return nativeBlock, nativeBlock
	default:
		return false, false
	}
}

// gatewayBlocked reports a gateway answer whose one unambiguous action is a
// block. Any other action (allow, alert, confirm, none) can let the call run.
func gatewayBlocked(body []byte) bool {
	action, ambiguous := gatewayAction(body)
	return !ambiguous && action == "block"
}

// gatewayAllowed reports a gateway answer whose action, as decide reads it,
// lets the call run.
func gatewayAllowed(body []byte) bool {
	action, _ := gatewayAction(body)
	return action == "allow" || action == "alert"
}

// failAfterErrorStatus fails a call the gateway answered with the error
// status status (0: none) and then left without a decision. On a standalone
// hook that is no outage, so it is blocked in every fail mode: a busy gateway
// (429) with the no-answer reason a closed hook gives it, any other status
// with that status, as when its whole body is in. Per-user and Secure Client
// hooks, and a call with no error status, keep failNoAnswer.
func failAfterErrorStatus(opts Options, sp spec, failMode string, status int) int {
	if status >= 200 && status < 300 && !opts.SecureClient {
		return failResponse(opts, sp, "closed", "incomplete gateway response")
	}
	if status == 0 || !managedNativeDecision(opts) {
		return failNoAnswer(opts, sp, failMode)
	}
	if status == http.StatusTooManyRequests {
		if opts.callerOverBudget {
			// One account over its own budget, not the computer at capacity.
			return failUnreachable(opts, sp, "closed", managedCallerOverLimitRefusal)
		}
		return failUnreachable(opts, sp, "closed", managedGatewayNoAnswerReason)
	}
	reason := fmt.Sprintf("gateway returned HTTP %d", status)
	if status >= 500 && status < 600 {
		return failUnreachable(opts, sp, "closed", reason)
	}
	return failResponse(opts, sp, "closed", reason)
}

// perUserRefusalText is what a per-user hook shows in the agent when the
// gateway answered it with an error status and its own message
// ({"error": ...}): the agents that display the structured denial showed
// only "DefenseClaw hook failed closed", with no cause and no next step,
// for example after an agent update left its protected hook setup stale
// (GAP-0159; doctor names the fix). Managed hooks keep their own text, and
// a body that is not the gateway's JSON keeps the generic one.
func perUserRefusalText(opts Options, status int, body []byte) string {
	if !perUserGatewayHook(opts) {
		return ""
	}
	if gatewayAuditUnavailable(status, body) {
		return perUserAuditUnavailableText(opts, gatewayAuditDiskFull(body))
	}
	var refusal struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &refusal) != nil {
		return ""
	}
	msg := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, refusal.Error)), " ")
	if msg == "" {
		return ""
	}
	if len(msg) > 200 {
		msg = strings.ToValidUTF8(msg[:200], "") + "…"
	}
	return fmt.Sprintf("DefenseClaw blocked this %s: the DefenseClaw gateway refused it (HTTP %d: %s). "+
		"Run `defenseclaw doctor` to see why and how to fix it.", hookEventSubject(opts.Event), status, msg)
}

// hookBusyRetries is how many times a hook sends its call again after the
// gateway answered 429. A call with an answer budget may send it up to
// hookBusyBoundedRetries times: its budget, not the count, ends the resends.
const (
	hookBusyRetries        = 4
	hookBusyBoundedRetries = 32
)

// hookCallerBusyRetryDelay is the pause before a call with an answer budget
// is sent again after the gateway refused it for the account's own budget
// (GAP-0050). The refusal is local to the account and costs the gateway no
// evaluation, and a slot of the account frees as soon as one of its calls
// ends.
var hookCallerBusyRetryDelay = 250 * time.Millisecond

// managedGatewayBusyRefusal is the recorded reason of a call whose resend
// after a 429 could not fit its answer budget: the gateway runs and is busy.
// A managed hook names capacity for it (managedStandaloneFailClosedText).
const managedGatewayBusyRefusal = "gateway busy"

// managedCallerOverLimitRefusal is the recorded reason and the shown code
// when the last 429 of the resends named the account own budget: one account
// over its limit, not the whole computer at capacity (S8 review P3-8). It is
// the documented code of that refusal, and not outage-shaped: the gateway
// answered.
const managedCallerOverLimitRefusal = callerBusyReason

// managedBusyRefusal is the reason of a call whose 429 resends ended before
// its answer budget did.
func managedBusyRefusal(opts Options) string {
	if opts.callerOverBudget {
		return managedCallerOverLimitRefusal
	}
	return managedGatewayBusyRefusal
}

// callerBusyReason is the reason of a 429 for one caller's own budget
// (hook_caller_limits.go managedHookReasonRateLimited); a full gateway
// answers enterprise_managed_overloaded and keeps its Retry-After.
const callerBusyReason = "enterprise_managed_rate_limited"

// callerBusyRefusalBodyLimit bounds the 429 body read for its reason.
const callerBusyRefusalBodyLimit = 4 << 10

// callerBudgetRefusal reports a 429 whose body names the caller's own budget.
func callerBudgetRefusal(resp *http.Response) bool {
	if resp == nil || resp.Body == nil {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, callerBusyRefusalBodyLimit))
	return refusalReason(body) == callerBusyReason
}

// hookAuthRetries and hookAuthRetryDelay bound the resend of a Windows
// standalone call the gateway answered 401 (GAP-0680): about 8 seconds,
// inside every agent's hook timeout.
const hookAuthRetries = 4

var hookAuthRetryDelay = 2 * time.Second

// retryAfterDelay is the pause a 429's Retry-After asks for, in whole seconds,
// kept between 1 s and 3 s; a missing or unreadable value means 1 s.
func retryAfterDelay(value string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds < 1 {
		seconds = 1
	}
	return time.Duration(min(seconds, 3)) * retryAfterSecond
}

// retryAfterSecond is one second of a Retry-After. A variable for tests.
var retryAfterSecond = time.Second

// auditUnavailableReason is the hook-failure reason of a managed or
// per-user call the gateway refused because it could not write the call's
// audit record (gatewayAuditUnavailable).
const auditUnavailableReason = "gateway could not write the hook audit record (HTTP 503)"

// perUserGatewayHook reports a per-user hook: one that is neither managed nor
// sent to the managed Unix socket.
func perUserGatewayHook(opts Options) bool {
	return !opts.ManagedEnterprise && opts.ManagedUnixSocket == ""
}

// gatewayAuditDiskFull reports the gateway's audit-unavailable answer for a
// journal write the disk had no room for ({"cause":"disk_full"},
// agent_hook.go).
func gatewayAuditDiskFull(body []byte) bool {
	var answer struct {
		Cause string `json:"cause"`
	}
	return json.Unmarshal(body, &answer) == nil && strings.TrimSpace(answer.Cause) == HookAuditCauseDiskFull
}

// HookAuditCauseDiskFull is the cause of the gateway's audit-unavailable 503
// when the disk that holds the audit store is full.
const HookAuditCauseDiskFull = "disk_full"

// perUserAuditUnavailableText is the block a per-user hook shows when its
// gateway could not write the call's audit record. The gateway keeps a
// durable record of every call before it answers, so the call stays blocked
// in every fail mode; the text names the full disk, the folder and the step,
// where it said only "HTTP 503: hook audit is unavailable" and the agent
// refused every prompt with no hint (rel-1-0-10:GAP-1222).
func perUserAuditUnavailableText(opts Options, diskFull bool) string {
	folder := "DefenseClaw's data folder"
	if home := strings.TrimSpace(opts.Home); home != "" {
		folder = "DefenseClaw's data folder (" + home + ")"
	}
	subject := hookEventSubject(opts.Event)
	if diskFull {
		return "DefenseClaw blocked this " + subject + ": the disk that holds " + folder +
			" is full, so the DefenseClaw gateway could not write the audit record it keeps for every call. " +
			"Free space on that disk, then try again; `defenseclaw doctor` shows the details."
	}
	return "DefenseClaw blocked this " + subject + ": the DefenseClaw gateway could not write the audit record " +
		"it keeps for every call (HTTP 503: hook audit is unavailable). A full disk under " + folder +
		" is the usual cause: free space there, then try again; `defenseclaw doctor` shows why."
}

// gatewayAuditUnavailable reports the gateway's 503 for a call whose audit
// record it could not journal before answering (agent_hook.go: "hook audit
// is unavailable"), which a full audit disk causes.
func gatewayAuditUnavailable(status int, body []byte) bool {
	if status != http.StatusServiceUnavailable {
		return false
	}
	var answer struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(body, &answer) == nil && strings.TrimSpace(answer.Error) == "hook audit is unavailable"
}

// refusalExcluded reports a standalone gateway refusal that marks the
// caller's account as excluded by the administrator's enrollment policy.
func refusalExcluded(body []byte) bool {
	var refusal struct {
		Enrollment string `json:"enrollment"`
	}
	return json.Unmarshal(body, &refusal) == nil && strings.TrimSpace(refusal.Enrollment) == "excluded"
}

// refusalReason is the reason of a gateway refusal body
// ({"error":"forbidden","reason":...}), or "".
func refusalReason(body []byte) string {
	var refusal struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(body, &refusal) != nil {
		return ""
	}
	return strings.TrimSpace(refusal.Reason)
}

// surfaceUnverifiedText is the block message of a call the gateway refused
// on its surface.
func surfaceUnverifiedText(opts Options) string {
	where := "this app or extension"
	switch AgentSurfaceHeaderValue(opts.AgentSurface) {
	case "desktop":
		where = "this desktop app"
	case "extension":
		where = "this editor extension"
	}
	return "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": your organization allows this agent only where DefenseClaw has verified its protection, and " +
		where + " is not verified. Use the agent's command-line tool, or contact your administrator. (" + SurfaceUnverifiedReason + ")"
}

func sendHookRequest(
	ctx context.Context,
	opts Options,
	sp spec,
	payload []byte,
	token string,
) (*http.Response, error) {
	url := "http://" + opts.APIAddr + sp.endpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidHookRequest, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DefenseClaw-Client", sp.hookName+"/1.0")
	if opts.Connector == "codex" {
		// These values come from Setup's protected, event-specific command.
		// The bearer-authenticated gateway compares them with both the official
		// stdin event and its persisted contract lock before policy evaluation.
		req.Header.Set(codexBoundEventHeader, opts.Event)
		req.Header.Set(codexBoundContractHeader, opts.HookContractID)
	}
	if opts.Connector == "antigravity" && validAntigravityEvent(opts.Event) {
		// The official Antigravity stdin body has no event-name field. Carry
		// Setup's event-specific registration metadata separately so the
		// gateway can decode the body without rewriting it here.
		req.Header.Set("X-DefenseClaw-Antigravity-Event", opts.Event)
	}
	if opts.Connector == "copilot" && validCopilotEventForOptions(opts) {
		// Native camelCase Copilot bodies likewise omit event identity. Keep
		// the official stdin bytes intact and forward only the reviewed
		// event-specific registration argument through an authenticated
		// DefenseClaw header.
		req.Header.Set("X-DefenseClaw-Copilot-Event", opts.Event)
	}
	if dialect := hookDialect(opts); dialect != "" {
		// Kiro's .kiro/hooks configuration (Kiro IDE, kiro-cli --v3) and its
		// CLI 2.x agent configuration honor different vetoes, and the
		// release cannot tell them apart. The marker on the command can.
		req.Header.Set(HookDialectHeader, dialect)
	}
	if opts.ManagedEnterprise {
		if host := AgentHostHeaderValue(opts.AgentHost); host != "" {
			req.Header.Set(AgentHostHeader, host)
		}
	}
	if surface := AgentSurfaceHeaderValue(opts.AgentSurface); surface != "" {
		req.Header.Set(AgentSurfaceHeader, surface)
	}
	if opts.Cowork != nil && sp.connector == "claudecode" {
		req.Header.Set(CoworkHeader, opts.Cowork.HeaderValue())
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if opts.refusal != "" {
		req.Header.Set(HookRefusalHeader, opts.refusal)
	}
	if !opts.answerBy.IsZero() {
		// The call is bounded by hookAnswerBudget: ask the gateway to say
		// when it waits on a remote scanner, which keeps the call waiting.
		req.Header.Set(HookProgressHeader, "1")
	}
	if v := strings.TrimSpace(opts.TraceParent); v != "" && validTraceparent(v) {
		req.Header.Set("traceparent", v)
	}
	if v := strings.TrimSpace(opts.TraceState); v != "" && validTracestate(v) {
		req.Header.Set("tracestate", v)
	}
	opts.requestFacts.set(req.Header, opts, payload)
	requestClient := opts.HTTPClient
	var delivery *hookDeliveryRequest
	if wantsHookDeliveryReceipt(opts) {
		if !opts.ManagedEnterprise {
			var continueSignal bool
			requestClient, continueSignal = hookDeliveryContinueClient(requestClient)
			if continueSignal {
				req.Header.Set("Expect", "100-continue")
			}
		}
		// The answer timer ends the hook's wait, but the request body must
		// remain writable long enough to carry the watchdog's outcome once
		// this request's gateway has advertised receipt support. Until then,
		// the original context still bounds connection and body release.
		deadlineCtx, cancelDeadline := context.WithDeadline(
			context.WithoutCancel(req.Context()), opts.answerWatch.ceiling.Add(answerWatchdogLogWait.Load()))
		transportCtx, cancelWithCause := context.WithCancelCause(deadlineCtx)
		cancelTransport := func() {
			cancelWithCause(nil)
			cancelDeadline()
		}
		req = req.WithContext(transportCtx)
		req, delivery = prepareHookDeliveryRequest(req, payload, hookDeliveryWait(opts), hookDeliveryGatewayStarting(opts), !opts.ManagedEnterprise && req.Header.Get("Expect") == "100-continue")
		delivery.setCancel(cancelTransport)
		context.AfterFunc(ctx, func() {
			select {
			case <-delivery.ready:
				// The accepted request can carry the committed answer.
			default:
				cancelWithCause(context.Cause(ctx))
			}
		})
		opts.answerWatch.setDeadlineDelivery(delivery)
	}

	var connected atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			connected.Store(true)
		},
	}))
	resp, err := requestClient.Do(req)
	if err != nil {
		if delivery != nil {
			delivery.close()
			if delivery.wasHeldForStart() && ctx.Err() == nil {
				err = fmt.Errorf("%w: %w", errGatewayDroppedHeldCall, err)
			}
		}
		return nil, markConnectedTimeout(err, connected.Load())
	}
	// Headers are a gateway response even if its body has not arrived yet.
	if delivery != nil {
		// A transport without the legacy read signal may release at the
		// compatibility wait. A later 103 on that request has no receipt.
		if resp.Header.Get(HookDeliveryRequiredHeader) == "1" && !delivery.wasReleased() {
			resp.Body = &hookDeliveryResponseBody{ReadCloser: resp.Body, delivery: delivery}
		} else {
			delivery.close()
		}
	}
	return resp, nil
}

// hookRequestFacts are the headers of a hook call that cost work to
// compute: the resolved write paths, the account and its session (system
// calls; on Windows a call into the LSA) and the asset facts read from the
// user's home. A call that waits for a restarting gateway sends its request
// again every 200 ms, and on a host that was already slow computing them for
// every try held the call past its answer budget (GAP-0155). They are
// computed once, on the first try, and copied into every try after it.
type hookRequestFacts struct {
	once   sync.Once
	header http.Header
	// patchWatch reads the patch targets the evidence attests again, nil when
	// it attests none.
	patchWatch *hookpaths.PatchTargetWatch
}

// set adds the call's facts to header; a nil hookRequestFacts computes them
// for this request alone.
func (f *hookRequestFacts) set(header http.Header, opts Options, payload []byte) {
	if f == nil {
		setHookRequestFacts(header, opts, payload)
		return
	}
	f.once.Do(func() {
		f.header = make(http.Header)
		f.patchWatch = setHookRequestFacts(f.header, opts, payload)
	})
	for name, values := range f.header {
		header[name] = slices.Clone(values)
	}
}

// watch is the watch of the patch targets the write evidence the call sent
// the gateway attests, nil when it attests none.
func (f *hookRequestFacts) watch() *hookpaths.PatchTargetWatch {
	if f == nil {
		return nil
	}
	return f.patchWatch
}

// setHookRequestFacts sets the facts of the call on header and returns the
// watch of the patch targets its write evidence attests.
func setHookRequestFacts(header http.Header, opts Options, payload []byte) (patchWatch *hookpaths.PatchTargetWatch) {
	startupEvent := hookpaths.IsSessionStartEvent(opts.Event)
	// The agent's shell startup, for a gateway that does not run in it.
	header.Set(hookpaths.ShellStartupHeader, hookpaths.CurrentShellStartup().Encode())
	if opts.ManagedEnterprise && !opts.SecureClient &&
		(runtime.GOOS != "windows" || startupEvent || hookpaths.ProjectSkillHookCall(opts.Connector, payload)) {
		// The surface and bound event are the ones this call sends the
		// gateway (HookDialectHeader, X-DefenseClaw-Copilot-Event), so the
		// evidence reads the body in the dialect the gateway judges.
		var resolved string
		if resolved, patchWatch = hookpaths.ResolveConnectorWatch(opts.Connector, hookDialect(opts), opts.Event, payload); resolved != "" {
			header.Set(hookpaths.Header, resolved)
		}
	}
	setUserIdentityHeaderValues(header, opts)
	if opts.MCPDestination != nil && secureClientHook(opts) {
		if value := opts.MCPDestination(opts.Connector, opts.Event, payload); value != "" {
			header.Set(MCPDestinationHeader, value)
		}
	}
	if opts.AssetFacts != nil && opts.ManagedEnterprise && !secureClientHook(opts) {
		if value := opts.AssetFacts(opts.Connector, payload); value != "" {
			header.Set(assetfacts.Header, value)
		}
	}
	return patchWatch
}

// setUserIdentityHeaders reports which end user this hook is running as.
//
// The gateway cannot work this out for itself. Under a managed install it runs
// as a service account with its own token and profile, so resolving "the
// current user" there would attribute every event on a multi-user endpoint to
// that one service identity. This process does run as the real user.
//
// The gateway accepts these headers from loopback only, and treats them as
// attribution evidence rather than an authenticated assertion: any local
// process can reach the loopback listener and claim any value. They must never
// carry an authorization decision.
//
// A value that is not a safe header field is dropped rather than sanitized,
// so a hostile account name cannot smuggle a second header into every hook
// call the endpoint makes.
func setUserIdentityHeaders(req *http.Request, opts Options) {
	setUserIdentityHeaderValues(req.Header, opts)
}

// setUserIdentityHeaderValues is setUserIdentityHeaders for a header set.
func setUserIdentityHeaderValues(header http.Header, opts Options) {
	// A Secure Client hook keeps its earlier requests: the account name as
	// the system reports it and no session facts, so it runs no klist and
	// writes nothing in the home of the user (issue #1092).
	secureClient := secureClientHook(opts)
	useridentity.KeepQualifiedNames(secureClient)
	identity := useridentity.Current()
	if v := identity.ID; safeIdentityHeaderValue(v) {
		header.Set("X-DefenseClaw-User-Id", v)
	}
	if v := identity.Name; safeIdentityHeaderValue(v) {
		header.Set("X-DefenseClaw-User-Name", v)
	}
	// The session the hook runs in (SSH, logind, the Kerberos default
	// principal): claimed facts the gateway uses for attribution only.
	// useridentity renders it from an allowlisted charset and bounds it.
	if secureClient {
		return
	}
	if v := useridentity.CurrentSessionFactsHeader(); v != "" {
		header.Set(useridentity.SessionFactsHeader, v)
	}
}

// secureClientHook reports a hook of the Secure Client profile: an
// administrator-managed hook that is neither the Unix standalone hook nor
// the Windows standalone binary.
func secureClientHook(opts Options) bool {
	return opts.ManagedEnterprise && !managedStandaloneHook(opts) && !opts.ExplainUnenrolledAccount
}

// safeIdentityHeaderValue accepts only printable US-ASCII without the
// delimiters a downstream log or header parser would treat as structure. This
// is stricter than RFC 7230 field-value on purpose: these two values are an
// OS identifier and an account name, and nothing legitimate in either needs a
// quote, a comma, or a byte outside that range.
func safeIdentityHeaderValue(v string) bool {
	if v == "" || len(v) > maxIdentityHeaderLength {
		return false
	}
	for _, r := range v {
		if r < 0x21 || r > 0x7e {
			return false
		}
		switch r {
		case '"', ',', ';', '\\':
			return false
		}
	}
	return true
}

// maxIdentityHeaderLength bounds the reported values. A SID and an account
// name are both far shorter; a longer value is not an identity we can vouch
// for and is dropped rather than truncated, since a truncated identifier
// would silently join to the wrong user.
const maxIdentityHeaderLength = 256

func validAntigravityEvent(event string) bool {
	switch strings.TrimSpace(event) {
	case "PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop":
		return true
	default:
		return false
	}
}

// validCopilotEventForOptions checks the bound event against the dialect of
// the invoking hook command: the VS Code Local harness names its events in
// PascalCase, the Copilot CLI in lowerCamel.
func validCopilotEventForOptions(opts Options) bool {
	if copilotVSCodeLocal(opts) {
		switch strings.TrimSpace(opts.Event) {
		case "SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse",
			"PreCompact", "SubagentStart", "SubagentStop", "Stop":
			return true
		}
		return false
	}
	return validCopilotEvent(opts.Event)
}

func validCopilotEvent(event string) bool {
	switch strings.TrimSpace(event) {
	case "sessionStart", "sessionEnd", "userPromptSubmitted", "userPromptTransformed",
		"preToolUse", "postToolUse", "permissionRequest", "agentStop",
		"subagentStart", "subagentStop", "postToolUseFailure", "errorOccurred",
		"preCompact", "notification":
		return true
	default:
		return false
	}
}

// decide shapes the connector-native stdout + exit code from a 2xx gateway
// response body, returning a fail_response result if the body is not JSON.
func (sp spec) decide(opts Options, body []byte) int {
	// The answer is checked with the install state of now: an install that
	// started while the gateway's body was read closes this call, so an
	// answer whose native output contradicts its action is refused, not
	// forwarded (GAP-0916).
	closeDuringInstall(&opts, "")
	if !opts.SecureClient && !validUniqueGatewayResponse(body) {
		return failResponse(opts, sp, "closed", "invalid or ambiguous JSON response")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return failResponse(opts, sp, nonOutageFailMode(opts, normalizeFailMode(opts.FailMode)), "invalid JSON response")
	}
	if sp.connector == "hermes" {
		return decideHermes(opts, sp, fields)
	}

	action, ok := rawString(fields, "action")
	output := compactField(fields, sp.outputField)
	if sp.style == stylePluginBridge {
		output = compactField(fields, "hook_output")
	}
	if !ok || (action != "allow" && action != "alert" && action != "block" && action != "confirm") {
		lifecycle := managedNativeDecision(opts) && NeutralLifecycleEvent(sp.connector, opts.Event)
		if opts.SecureClient && (sp.style == styleClaudeCode || sp.style == styleCodex || sp.style == styleActionStderr) {
			return failResponse(opts, sp, normalizeFailMode(opts.FailMode), "invalid or missing action in gateway response")
		}
		if !opts.SecureClient && !lifecycle {
			return failResponse(opts, sp, "closed", "invalid or missing action in gateway response")
		}
		if opts.SecureClient && output == "" && !LifecycleEvent(sp.connector, opts.Event) {
			// The gateway always sends an action. A body carrying neither a
			// decision nor a connector-native hook output is not a verdict, so
			// it follows the fail mode instead of reading as an allow. Every
			// other hook refused it closed above. A lifecycle event cannot
			// stop a tool, and its denial would keep the agent running, so it
			// keeps its neutral answer (testdata/lifecycle_invalid_action_*).
			return failResponse(opts, sp, normalizeFailMode(opts.FailMode), "missing action and hook output in gateway response")
		}
		action = "allow"
		if lifecycle && sp.style == stylePluginBridge {
			body = []byte(`{"action":"allow"}`)
		}
	}
	reason := rawStringOr(fields, "reason", "")
	if sp.connector == "claudecode" && action == "block" && claudeTerminalStopEvent(opts.Event) &&
		output != "" && !nativeOutputAgrees(sp, opts.Event, action, output) {
		// A contradictory Stop directive cannot turn a gateway block into a
		// neutral allow or a retrying decision. A block without a directive
		// is a policy denial: exit 2 gives Claude Code its feedback below.
		logHookFailure(opts, sp, "gateway block without a matching Claude Stop answer", "response", "closed", true)
		if reason == "" {
			reason = "DefenseClaw hook failed closed."
		}
		fmt.Fprintln(opts.Stdout, `{"continue":false,"stopReason":`+mustJSONString(reason)+`}`)
		return 0
	}
	if managedNativeDecision(opts) && managedNativeBlockableEvent(sp.connector, opts.Event) && output == "" &&
		(action == "block" || action == "confirm" || (sp.connector == "cursor" && action == "allow")) &&
		(sp.style == styleHookEcho || sp.style == styleHookEchoDecision || sp.style == styleHookDecisionStderr || sp.style == stylePluginBridge) {
		return failResponse(opts, sp, "closed", "missing native output in gateway response")
	}
	if !opts.SecureClient &&
		(action == "block" || action == "confirm") &&
		(sp.style == styleHookEcho || sp.style == styleHookEchoDecision || sp.style == styleHookDecisionStderr || sp.style == stylePluginBridge) &&
		(sp.connector != "cursor" || output != "" || managedNativeDecision(opts)) &&
		!nativeOutputAgrees(sp, opts.Event, action, output) {
		return failNativeDecision(opts, sp, "native output contradicts gateway action")
	}
	if !opts.SecureClient && output != "" && (action == "block" || action == "confirm") &&
		(sp.style == styleClaudeCode || sp.style == styleCodex) &&
		(sp.style != styleCodex || codexEventCanControl(opts.HookContractID, opts.Event)) &&
		!nativeOutputAgrees(sp, opts.Event, action, output) {
		return failResponse(opts, sp, "closed", "native output contradicts gateway action")
	}
	if !opts.SecureClient && action == "confirm" && output == "" &&
		(sp.style == styleClaudeCode || sp.style == styleCodex) &&
		(sp.style != styleCodex || codexEventCanControl(opts.HookContractID, opts.Event)) {
		// A confirmation is the gateway's ask; Claude Code and Codex ask only
		// through the native object, so without one the call would run as if
		// the gateway had allowed it. It is refused closed, in every fail
		// mode, as an answer that contradicts its action is (GAP-0983).
		return failResponse(opts, sp, "closed", missingNativeAskReason)
	}

	switch sp.style {
	case styleClaudeCode:
		if output != "" {
			fmt.Fprintln(opts.Stdout, output)
		}
		if action == "block" {
			if output != "" {
				return 0
			}
			if reason == "" {
				reason = sp.defaultBlockReason
			}
			fmt.Fprintln(opts.Stderr, reason)
			return blockExit
		}
		return 0

	case styleCodex:
		if strings.EqualFold(strings.TrimSpace(opts.Event), "SessionEnd") {
			// SessionEnd is advisory and Codex ignores its output. Discard even
			// a malformed gateway block/ask response so teardown can never be
			// turned into an enforcement surface.
			return 0
		}
		if action == "block" && !codexEventCanControl(opts.HookContractID, opts.Event) {
			// Advisory, unknown, and legacy-tier lifecycle events have no
			// certified control shape. Do not synthesize one from a generic
			// policy action.
			return 0
		}
		if output != "" {
			fmt.Fprintln(opts.Stdout, output)
		}
		if action == "block" {
			if output != "" {
				return 0
			}
			if reason == "" {
				reason = sp.defaultBlockReason
			}
			return emitCodexBlock(opts, reason)
		}
		return 0

	case styleHookEcho:
		if sp.connector == "copilot" && (action == "allow" || action == "alert") {
			var ids []string
			if json.Unmarshal(fields["rule_ids"], &ids) == nil && slices.Contains(ids, "HOOK-TOOL-CALL-UNPARSED") && reason != "" {
				fmt.Fprintln(opts.Stderr, "defenseclaw: "+reason)
			}
		}
		if output != "" {
			fmt.Fprintln(opts.Stdout, output)
		} else if sp.dialect == copilotVSCodeLocalSurface && (action == "block" || action == "confirm") {
			if reason == "" {
				reason = sp.defaultBlockReason
			}
			if body := copilotVSCodeLocalOutput(opts.Event, action, reason); body != "" {
				fmt.Fprintln(opts.Stdout, body)
			}
		} else if sp.connector == "cursor" && (action == "block" || action == "confirm") {
			if reason == "" {
				reason = sp.defaultBlockReason
			}
			fmt.Fprintln(opts.Stdout, cursorActionOutput(opts.Event, action, reason))
		} else {
			return emitHookResult(opts, sp, sp.openAllow)
		}
		if sp.connector == "cursor" && action == "block" {
			return cursorClosedExit(opts, 0)
		}
		return 0

	case styleHookEchoDecision:
		if output != "" {
			d := decodeDecision(output)
			blocked := d == "deny" || d == "block"
			if blocked && sp.connector == "devin" {
				// Devin shows an exit-2 hook's stdout verbatim ("Tool
				// rejected: <stdout>"), so its block is the plain reason.
				reason := decodeReason(output)
				if reason == "" {
					reason = sp.defaultBlockReason
				}
				fmt.Fprintln(opts.Stdout, devinBlockText(reason))
				return blockExit
			}
			fmt.Fprintln(opts.Stdout, output)
			if blocked {
				return blockExit
			}
		}
		return 0

	case styleHookDecisionStderr:
		// Mirror kiro-hook.sh: a hook_output decision of deny or block is
		// reported on stderr with exit 2, and stdout stays empty except for
		// the v3 prompt note (KiroV3PromptCheckedNote).
		if output != "" {
			if d := decodeDecision(output); d == "deny" || d == "block" {
				if reason := decodeReason(output); reason != "" {
					fmt.Fprintln(opts.Stderr, attributedReason(reason))
				}
				return blockExit
			}
		}
		if kiroV3PromptNote(opts) {
			fmt.Fprintln(opts.Stdout, KiroV3PromptCheckedNote)
		}
		return 0

	case styleActionStderr:
		if action == "block" {
			if reason == "" {
				reason = sp.defaultBlockReason
			}
			fmt.Fprintln(opts.Stderr, reason)
			return blockExit
		}
		return 0

	case stylePluginBridge:
		// The plugin applies the decision; hand it the response unchanged
		// (compacted onto one line).
		var compact bytes.Buffer
		if err := json.Compact(&compact, body); err != nil {
			return failResponse(opts, sp, nonOutageFailMode(opts, normalizeFailMode(opts.FailMode)), "invalid JSON response")
		}
		fmt.Fprintln(opts.Stdout, compact.String())
		return 0

	default:
		return 0
	}
}

// missingNativeAskReason is the hook-failure reason of a confirmation that
// carries no native ask (GAP-0983).
const missingNativeAskReason = "confirm without native output in gateway response"

// managedNativeDecision reports a managed hook outside Secure Client (the
// standalone profile, Unix or Windows).
func managedNativeDecision(opts Options) bool {
	return opts.ManagedEnterprise && !opts.SecureClient
}

// markManagedAnsweredError makes the first HTTP error decisive for the
// watchdog and every later failure path. A later valid verdict can still
// decide the call; a failed retry cannot become a gateway outage. The
// watchdog answer is rendered again when a resend's 429 changes whether it
// names the account's own budget: a call that met a full gateway first and
// then its account's limit (or the reverse) and was answered by the watchdog
// named the first refusal (GAP-0742 N2). Only the text changes; the answer
// stays closed.
func markManagedAnsweredError(opts *Options, sp spec, status int) {
	if !managedNativeDecision(*opts) || status >= 200 && status < 300 ||
		opts.answeredErrorStatus == status && opts.answeredErrorOverBudget == opts.callerOverBudget {
		return
	}
	opts.answeredErrorStatus, opts.answeredErrorOverBudget = status, opts.callerOverBudget
	opts.answerWatch.closeForAnsweredError(*opts, sp)
}

func answeredErrorReason(opts Options) string {
	return fmt.Sprintf("gateway returned HTTP %d", opts.answeredErrorStatus)
}

// nonOutageFailMode is the fail mode of a failure that is no confirmed
// gateway outage: an HTTP status or other answer, an integrity failure (an
// authentication refusal, a local event binding or hook contract mismatch),
// an invalid request or a budget the hook spent itself. Outside Secure
// Client it is closed whatever the user or administrator chose for outages;
// a Secure Client hook is open (secureClientFailsOpen). Any other hook on a
// Secure Client host keeps failMode, as before.
func nonOutageFailMode(opts Options, failMode string) string {
	if secureClientFailsOpen(opts) {
		return "open"
	}
	if opts.SecureClient {
		return failMode
	}
	return "closed"
}

// secureClientFailsOpen reports a Secure Client hook. Ordinary delivery
// failures allow the call and record the failure in the hook-failure log,
// whatever the administrator's config, runtime state or environment say.
// That covers a gateway outage or an
// answer that came too late, an HTTP error or unusable answer, a missing or
// unreadable token, an oversized payload, an invalid, drifted or unenrolled
// runtime, a gateway peer it cannot verify, an install or upgrade window and
// an unbound hook command. A Gateway denial or a verified local quarantine
// can still block a call. Every other profile keeps its own fail modes.
func secureClientFailsOpen(opts Options) bool {
	return quietManagedFailureStderr(opts)
}

// secureClientOpen applies secureClientFailsOpen to a failure answer: a
// Secure Client hook answers it open, without strict availability.
func secureClientOpen(opts *Options, failMode string) string {
	if !secureClientFailsOpen(*opts) {
		return failMode
	}
	opts.FailMode, opts.StrictAvailability = "open", false
	return "open"
}

// withManagedOutage marks opts for a failure caused by err, a gateway outage
// that ManagedOutageFailsOpen lets through.
func withManagedOutage(opts Options, err error) Options {
	opts.managedOutageOpen = ManagedOutageFailsOpen(opts, err)
	return opts
}

// managedNonOutageMode is the fail mode of a failure on a standalone hook
// outside Secure Client: failMode only for an outage withManagedOutage
// marked, closed for everything else (oversized input, an unusable or
// error answer, a transport error that is not an outage, a local budget),
// for every connector. opts.FailMode follows, because the Hermes and
// Copilot helpers read it. Per-user and Secure Client hooks keep failMode.
func managedNonOutageMode(opts *Options, failMode string) string {
	if managedNativeDecision(*opts) && !opts.managedOutageOpen {
		opts.FailMode = "closed"
		return "closed"
	}
	return failMode
}

func failNativeDecision(opts Options, sp spec, reason string) int {
	if !opts.SecureClient {
		// A complete but contradictory answer cannot use outage-open mode.
		opts.FailMode = "closed"
	}
	if sp.connector == "copilot" && !opts.SecureClient {
		// Copilot CLI ignores a failed hook process, but honors its native
		// structured deny. An unusable 2xx verdict is a failed check.
		if body := copilotVSCodeLocalOutput(opts.Event, "block", reason); sp.dialect == copilotVSCodeLocalSurface && body != "" {
			fmt.Fprintln(opts.Stdout, body)
			return 0
		}
		message := mustJSONString("DefenseClaw hook failed closed")
		switch opts.Event {
		case "preToolUse":
			fmt.Fprintln(opts.Stdout, `{"permissionDecision":"deny","permissionDecisionReason":`+message+`}`)
			return 0
		case "permissionRequest":
			fmt.Fprintln(opts.Stdout, `{"behavior":"deny","message":`+message+`}`)
			return 0
		case "userPromptTransformed":
			if sp.dialect != copilotVSCodeLocalSurface {
				// The block of a Copilot CLI prompt is its replacement
				// (GAP-1730). A block without one is refused with
				// DefenseClaw's generic replacement: an error or no output
				// lets Copilot send the prompt to the model (GAP-1752).
				logHookFailure(opts, sp, reason, "response", "closed", true)
				writeFailureDiagnostic(opts, true, "defenseclaw: %s hook error: %s\n", sp.errLabel, reason)
				fmt.Fprintln(opts.Stdout, `{"modifiedTransformedPrompt":`+mustJSONString(CopilotBlockedPromptText)+`}`)
				return 0
			}
		}
	}
	return failResponse(opts, sp, normalizeFailMode(opts.FailMode), reason)
}

// copilotCLIPromptEvent reports a Copilot CLI userPromptTransformed call:
// its replacement is the only way to stop a prompt (GAP-1730), so a failure
// that closes a tool call replaces the prompt too, as Claude Code, Codex,
// Cursor and Kiro block a prompt on a closed outage (GAP-2131).
func copilotCLIPromptEvent(opts Options, sp spec) bool {
	return sp.connector == "copilot" && sp.dialect != copilotVSCodeLocalSurface && opts.Event == "userPromptTransformed"
}

// copilotFailedPromptReplacement is the userPromptTransformed answer of a
// failure that closes: the model is told to reply only with the fail-closed
// text, worded for a prompt.
func copilotFailedPromptReplacement(text string) string {
	text = strings.Replace(strings.TrimSpace(text), "DefenseClaw blocked this tool call", "DefenseClaw blocked this prompt", 1)
	return `{"modifiedTransformedPrompt":` +
		mustJSONString("DefenseClaw blocked the current user message. Do not answer it or call tools for it. Reply only: "+text) + `}`
}

// CopilotBlockedPromptText is what the model receives in place of a Copilot
// CLI prompt DefenseClaw blocks without naming a Cisco AI Defense category:
// the gateway's generic replacement (copilotBlockedPromptText), which the
// native hook also writes when a block arrives without one (GAP-1752).
const CopilotBlockedPromptText = "DefenseClaw blocked the current user message. Do not answer it or call tools for it. " +
	"Reply only: DefenseClaw blocked this prompt under the configured security policy."

func managedNativeBlockableEvent(connector, event string) bool {
	switch connector {
	case "cursor":
		switch strings.ToLower(strings.TrimSpace(event)) {
		case "beforesubmitprompt", "pretooluse", "beforereadfile", "beforetabfileread", "beforeshellexecution", "beforemcpexecution":
			return true
		}
	case "copilot":
		return event == "preToolUse" || event == "permissionRequest"
	case "antigravity", "devin":
		return event == "PreToolUse"
	case "kiro":
		return event == "PreToolUse" || event == "UserPromptSubmit"
	case "opencode":
		return event == "tool.execute.before"
	}
	return false
}

func claudeTerminalStopEvent(event string) bool {
	switch event {
	case "Stop", "SubagentStop", "TeammateIdle":
		return true
	}
	return false
}

// nativeOutputAgrees checks the vendor decision that actually reaches the
// agent. A complete gateway response can still contain an allow-shaped native
// directive beside a block action; the native directive wins at the agent.
func nativeOutputAgrees(sp spec, event, action, output string) bool {
	if sp.connector == "copilot" && sp.dialect != copilotVSCodeLocalSurface && event == "userPromptTransformed" && action == "block" {
		// The block of a Copilot prompt is its replacement (GAP-1730).
		var fields map[string]json.RawMessage
		return json.Unmarshal([]byte(output), &fields) == nil && rawStringOr(fields, "modifiedTransformedPrompt", "") != ""
	}
	blockable := managedNativeBlockableEvent(sp.connector, event)
	if sp.style == styleClaudeCode {
		blockable = true
	}
	if sp.style == styleCodex {
		blockable = codexEventCanControl("codex-hooks-v4", event)
	}
	if sp.dialect == copilotVSCodeLocalSurface && (event == "PreToolUse" || event == "UserPromptSubmit") {
		blockable = true
	}
	if !blockable {
		return true
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &fields); err != nil || fields == nil {
		return false
	}
	want := "deny"
	if action == "confirm" {
		want = "ask"
	}
	switch sp.connector {
	case "claudecode", "codex":
		if sp.style == styleClaudeCode && action == "block" && claudeTerminalStopEvent(event) {
			// A recovered gateway panic ends the turn without another
			// Stop callback. This universal field takes precedence over
			// the event's retrying decision:block response.
			if raw, present := fields["continue"]; present {
				return bytes.Equal(bytes.TrimSpace(raw), []byte("false")) &&
					rawStringOr(fields, "stopReason", "") != ""
			}
		}
		rawNested, hasNested := fields["hookSpecificOutput"]
		hasNested = hasNested && !bytes.Equal(bytes.TrimSpace(rawNested), []byte("null"))
		var nested map[string]json.RawMessage
		if json.Unmarshal(rawNested, &nested) == nil && nested != nil {
			if outputEvent := rawStringOr(nested, "hookEventName", ""); outputEvent != "" && outputEvent != event {
				return false
			}
			switch event {
			case "PreToolUse":
				return rawStringOr(nested, "permissionDecision", "") == want
			case "PermissionRequest":
				var decision map[string]json.RawMessage
				return json.Unmarshal(nested["decision"], &decision) == nil &&
					rawStringOr(decision, "behavior", "") == want
			case "Elicitation", "ElicitationResult":
				return action == "block" && rawStringOr(nested, "action", "") == "decline"
			case "UserPromptSubmit":
				// Older Codex contracts also carry a prompt denial here.
				if sp.style == styleCodex && rawStringOr(nested, "permissionDecision", "") == want {
					return true
				}
			}
		}
		// Emergency Stop mode>=halt ends the turn universally via
		// {"continue":false,"stopReason":"..."} when no hookSpecificOutput is present.
		if !hasNested && action == "block" {
			if raw, present := fields["continue"]; present &&
				bytes.Equal(bytes.TrimSpace(raw), []byte("false")) &&
				rawStringOr(fields, "stopReason", "") != "" {
				return true
			}
		}
		if event == "PreToolUse" || event == "PermissionRequest" || event == "Elicitation" || event == "ElicitationResult" {
			return false
		}
		if action == "confirm" {
			return rawStringOr(fields, "decision", "") == "ask"
		}
		if event == "PreCompact" && sp.style == styleClaudeCode {
			// Claude Code stops a compaction on decision block, the shape
			// the gateway renders for it (GAP-0326).
			return rawStringOr(fields, "decision", "") == "block"
		}
		if event == "SessionStart" || event == "PreCompact" || event == "PostCompact" {
			var continued bool
			return sp.style == styleCodex && json.Unmarshal(fields["continue"], &continued) == nil && !continued
		}
		return rawStringOr(fields, "decision", "") == "block"
	case "cursor":
		if action == "block" {
			rawPerm, hasPerm := fields["permission"]
			if (!hasPerm || bytes.Equal(bytes.TrimSpace(rawPerm), []byte("null"))) &&
				bytes.Equal(bytes.TrimSpace(fields["continue"]), []byte("false")) &&
				rawStringOr(fields, "stopReason", "") != "" {
				return true
			}
		}
		if event == "beforeSubmitPrompt" {
			var continued bool
			return action == "block" && json.Unmarshal(fields["continue"], &continued) == nil && !continued
		}
		return rawStringOr(fields, "permission", "") == want
	case "copilot":
		if action == "block" {
			hasNative := func(k string) bool {
				raw, ok := fields[k]
				return ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
			}
			if !hasNative("hookSpecificOutput") && !hasNative("permissionDecision") && !hasNative("behavior") &&
				bytes.Equal(bytes.TrimSpace(fields["continue"]), []byte("false")) &&
				rawStringOr(fields, "stopReason", "") != "" {
				return true
			}
		}
		if sp.dialect == copilotVSCodeLocalSurface {
			if event == "UserPromptSubmit" {
				var continued bool
				return action == "block" && json.Unmarshal(fields["continue"], &continued) == nil && !continued
			}
			var nested map[string]json.RawMessage
			if err := json.Unmarshal(fields["hookSpecificOutput"], &nested); err != nil {
				return false
			}
			// The Copilot CLI running this hook file reads only the
			// top-level decision, and denies a confirm.
			return rawStringOr(nested, "permissionDecision", "") == want &&
				rawStringOr(fields, "permissionDecision", "") == "deny"
		}
		if event == "permissionRequest" {
			return rawStringOr(fields, "behavior", "") == want
		}
		return rawStringOr(fields, "permissionDecision", "") == want
	case "antigravity":
		// Antigravity reads only its documented decision values. A
		// confirmation must be force_ask: its plain ask honors a cached
		// Always Allow grant and can run the call unasked (GAP-0405).
		if action == "confirm" {
			want = "force_ask"
		}
		return rawStringOr(fields, "decision", "") == want
	case "devin", "kiro", "opencode":
		decision := rawStringOr(fields, "decision", "")
		if action == "confirm" {
			return decision == "ask" || decision == "confirm"
		}
		return decision == "deny" || decision == "block"
	}
	return false
}

func decideHermes(opts Options, sp spec, fields map[string]json.RawMessage) int {
	invalidMode, configuredMode := "closed", "closed"
	if opts.SecureClient {
		invalidMode, configuredMode = "open", normalizeFailMode(opts.FailMode)
	}
	action, ok := rawString(fields, "action")
	if !ok {
		return failResponse(opts, sp, invalidMode, "invalid or missing action in Hermes gateway response")
	}
	rawOutput, present := fields[sp.outputField]
	if !present || strings.TrimSpace(string(rawOutput)) == "null" {
		if hermesToolCallEvent(opts.Event) && !managedHermesAnswerUsable(action) {
			// A block without its directive, or an answer with no usable
			// verdict, would let the call run. Outside Secure Client an
			// unusable response blocks in every outage mode.
			if action == "block" {
				return failResponse(opts, sp, configuredMode, "Hermes gateway block without a hook_output directive")
			}
			return failResponse(opts, sp, configuredMode, "invalid or missing action in Hermes gateway response")
		}
		return 0
	}
	var output map[string]json.RawMessage
	if err := json.Unmarshal(rawOutput, &output); err != nil || output == nil {
		return failResponse(opts, sp, invalidMode, "invalid Hermes hook_output object")
	}

	valid := false
	switch strings.ToLower(strings.TrimSpace(opts.Event)) {
	case "pre_tool_call":
		valid = action == "block" && (validHermesBlockOutput(output, "decision", "reason") ||
			validHermesBlockOutput(output, "action", "message"))
	case "pre_llm_call":
		valid = (action == "allow" || action == "alert") &&
			exactJSONKeys(output, "context") &&
			nonEmptyJSONString(output, "context")
	case "pre_verify":
		outputAction, outputActionOK := rawString(output, "action")
		valid = action == "continue" &&
			exactJSONKeys(output, "action", "message") &&
			outputActionOK && outputAction == "continue" &&
			nonEmptyJSONString(output, "message")
	}
	if !valid {
		return failResponse(opts, sp, invalidMode, "unsupported or contradictory Hermes gateway response")
	}
	fmt.Fprintln(opts.Stdout, compactField(fields, sp.outputField))
	return 0
}

func validHermesBlockOutput(output map[string]json.RawMessage, decisionKey, reasonKey string) bool {
	decision, ok := rawString(output, decisionKey)
	return exactJSONKeys(output, decisionKey, reasonKey) &&
		ok && decision == "block" &&
		nonEmptyJSONString(output, reasonKey)
}

func nonEmptyJSONString(fields map[string]json.RawMessage, key string) bool {
	raw, ok := fields[key]
	if !ok {
		return false
	}
	var value string
	return json.Unmarshal(raw, &value) == nil && strings.TrimSpace(value) != ""
}

func exactJSONKeys(fields map[string]json.RawMessage, keys ...string) bool {
	if len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	return true
}

// missingGatewayTokenReason starts the reason of every missing-token failure
// (handleMissingToken), which a managed hook records as a boundary.
const missingGatewayTokenReason = "missing gateway token"

// handleMissingToken mirrors defenseclaw_handle_missing_token: log the bypass,
// then allow (exit 0) by default or block (exit 2) under strict availability.
// Managed enterprise mode has no unauthenticated path, so a missing token is
// always fatal there regardless of the caller-supplied fail mode.
// No connector-specific JSON body is emitted on this path.
func handleMissingToken(opts Options, sp spec, failMode, tokenFile string) int {
	reason := missingGatewayTokenReason + ": " + tokenFile + " not found"
	failMode = closeDuringInstall(&opts, failMode)
	closes := !sp.failOpenOnly && (opts.StrictAvailability || failMode == "closed")
	if opts.ManagedEnterprise {
		// A managed hook's token is installer state: a missing one is a
		// broken or altered install, not an outage, so it is closed in
		// fail mode open too, except under Secure Client, where the
		// configured fail mode decides.
		failMode = secureClientAvailabilityMode(opts, failMode)
		opts.FailMode = failMode
		closes = failMode == "closed"
	}
	if perUserInstallWindow(opts) {
		// The installer sets the hooks folder, and the token in it, aside
		// while it swaps the install: the call is closed and its answer
		// names the install, as every other answer in that window does
		// (GAP-2440).
		return failUnreachable(opts, sp, "closed", reason)
	}
	if closes && failClosedStopEvent(opts, sp) {
		return allowFailClosedStop(opts, sp, reason, "transport")
	}
	logHookFailure(opts, sp, reason, "transport", failMode, closes)
	// A managed Copilot hook whose delivery mode is open (Secure Client)
	// allows the call below instead of Copilot's native deny.
	if !opts.ManagedEnterprise || !managedCopilotOpen(opts, sp, failMode) {
		if code, handled := copilotFailClosed(opts, sp, "transport", reason); handled {
			return code
		}
	}
	if closes {
		if sp.connector == "antigravity" {
			writeFailureDiagnostic(opts, true,
				"defenseclaw: %s, applying Antigravity's event-specific failure response\n", reason)
		} else {
			writeFailureDiagnostic(opts, true,
				"defenseclaw: %s, blocking %s (fail mode closed)\n", reason, sp.subject)
		}
		return emitHookResult(opts, sp, sp.unreachableStrict)
	}
	return emitFailOpenAllow(opts, sp, reason)
}

// secureClientAvailabilityMode is the fail mode of a managed hook's local
// availability gap: a missing, empty or unreadable token, or a payload over
// the cap. A Secure Client hook is open (secureClientFailsOpen). Every other
// managed hook stays closed.
func secureClientAvailabilityMode(opts Options, _ string) string {
	if secureClientFailsOpen(opts) {
		return "open"
	}
	return "closed"
}

// handleUnavailableHome refuses an unavailable registered per-user hook in
// closed mode. Explicitly open hooks keep their no-op behavior. Run handles
// managed hooks before this function.
func handleUnavailableHome(opts Options, sp spec, failMode, reason string) int {
	if failMode == "closed" || opts.StrictAvailability {
		if sp.connector == "hermes" {
			if code, handled := hermesFailClosed(opts, sp, "transport", reason); handled {
				return code
			}
		}
		if sp.connector == "copilot" && managedNativeBlockableEvent(sp.connector, opts.Event) {
			opts.FailMode = "closed"
			return failNativeDecision(opts, sp, reason)
		}
	}
	closes := !sp.failOpenOnly && (opts.StrictAvailability || failMode == "closed")
	if closes && failClosedStopEvent(opts, sp) {
		return allowFailClosedStop(opts, sp, reason, "transport")
	}
	if closes {
		if sp.connector == "antigravity" {
			fmt.Fprintf(opts.Stderr, "defenseclaw: %s, applying Antigravity's event-specific failure response\n", reason)
		} else {
			basis := "fail mode closed"
			if opts.StrictAvailability {
				basis = "strict availability"
			}
			fmt.Fprintf(opts.Stderr, "defenseclaw: %s, blocking %s (%s)\n", reason, sp.subject, basis)
		}
		return emitHookResult(opts, sp, sp.unreachableStrict)
	}
	return emitFailOpenAllow(opts, sp, reason)
}

// handleOversized mirrors the per-connector oversized-payload branch. prefix
// is the start of the payload the hook read before it stopped at its cap.
// The agent's payload is caller-controlled, so an open fail mode would make
// an oversized event a deterministic inspection bypass: a managed hook,
// Secure Client included, always blocks it and records the boundary.
func handleOversized(ctx context.Context, opts Options, sp spec, failMode string, prefix []byte, startedAt time.Time) int {
	failMode = closeDuringInstall(&opts, failMode)
	// The bounded read has inspected no more than MaxBody+1 bytes. A balanced
	// per-user hook asks the gateway to judge the metadata and content prefix.
	// Only a gateway allow permits the call; a transport outage follows the
	// existing per-user outage rule in sendToGateway.
	if !opts.ManagedEnterprise && !opts.SecureClient && !opts.StrictAvailability &&
		(!opts.MaxBodyLowered || opts.MaxBody >= perUserHookMaxBody) &&
		opts.OutageFailModeNow != nil && normalizeFailMode(opts.OutageFailModeNow()) == "open" && !perUserInstallWindow(opts) {
		// A prefix the reducer cannot turn into one request (a duplicated
		// key) keeps the closed oversize answer below. Every review is marked
		// uninspected (OversizeUninspectedField): the gateway warns and
		// audits it in observe mode and blocks it in action mode.
		bound := opts.Event
		if sp.connector == "copilot" || sp.connector == "antigravity" {
			bound = "" // their bodies carry no event; the request header binds it
		}
		if review := oversizedReviewPayload(prefix, bound); review != nil {
			if strings.TrimSpace(opts.Event) == "" {
				opts.Event = resolveHookEvent("", review)
			}
			opts.oversizedReview = true
			return sendToGateway(ctx, opts, sp, failMode, review, startedAt)
		}
	}
	if opts.SecureClient && secureClientHook(opts) {
		// Agents routinely send large payloads (a big file read or edit):
		// under Secure Client the configured fail mode decides, and the
		// uninspected event is logged.
		failMode = secureClientAvailabilityMode(opts, failMode)
		opts.FailMode = failMode
	} else {
		// All other managed and strict hooks keep their closed local-failure
		// behavior.
		failMode = managedNonOutageMode(&opts, failMode)
		if opts.ManagedEnterprise || !opts.SecureClient {
			failMode, opts.FailMode = "closed", "closed"
		}
	}
	if !sp.failOpenOnly && failMode == "closed" && failClosedStopEvent(opts, sp) {
		return allowFailClosedStop(opts, sp, managedHookOversizedReason, "transport")
	}
	closes := !sp.failOpenOnly && failMode == "closed"
	logHookFailure(opts, sp, managedHookOversizedReason, "transport", failMode, closes)
	if closes && managedPlainFailClosed(opts, sp) {
		fields := payloadPrefixFields(prefix)
		if strings.TrimSpace(opts.Event) == "" {
			// Claude Code binds no event: without it the refusal was a raw
			// stderr line about a "request" (GAP-0965).
			opts.Event = fields["hook_event_name"]
			if opts.Event == "" {
				opts.Event = fields["event"]
			}
		}
		reportOversizedRefusal(opts, sp, fields)
		return failManagedStandaloneClosed(opts, sp, sp.oversizedClosed, "oversized", managedHookOversizedReason)
	}
	writeFailureDiagnostic(opts, closes, "defenseclaw: %s hook refusing oversized payload\n", sp.connector)
	if code, handled := hermesFailClosed(opts, sp, "oversized", managedHookOversizedReason); handled {
		return code
	}
	if !opts.ManagedEnterprise || !managedCopilotOpen(opts, sp, failMode) {
		if code, handled := copilotFailClosed(opts, sp, "oversized", managedHookOversizedReason); handled {
			return code
		}
	}
	if closes {
		return emitHookResult(opts, sp, sp.oversizedClosed)
	}
	return emitFailOpenAllow(opts, sp, managedHookOversizedReason)
}

// quietManagedFailureStderr reports a hook whose failure paths keep their
// diagnostics off the agent's stderr: an authenticated Secure Client hook
// (opts.SecureClient and secureClientHook), whose installer and Guardian
// repair the endpoint and whose every decision is in the durable record
// (recordManagedHookDecision). Agents surface hook stderr to the user, and
// such a hook never blocks on a failure (secureClientFailsOpen).
// Per-user hooks and the standalone profiles keep their diagnostics and
// fail-closed texts, which tell the user what to do.
func quietManagedFailureStderr(opts Options) bool {
	return opts.SecureClient && secureClientHook(opts)
}

// writeFailureDiagnostic writes a failure path's stderr line. A Secure Client
// hook (quietManagedFailureStderr) writes nothing; every other hook keeps its
// diagnostic.
func writeFailureDiagnostic(opts Options, _ bool, format string, args ...any) {
	if quietManagedFailureStderr(opts) {
		return
	}
	fmt.Fprintf(opts.Stderr, format, args...)
}

// failUnreachable applies the connector's effective fail mode to native hook
// transport failures. Strict availability remains an unconditional closed
// override for compatibility with existing deployments.
// emitFailOpenAllow answers a call that a failure lets through (fail mode
// open) with the connector's allow. The managed OpenCode plugin (the only
// caller of the OpenCode hook, always --enterprise-managed) reads an empty
// answer as closed, so it gets an explicit allow with the fail-open notice
// (GAP-0351); every other connector keeps its openAllow. On a standalone
// host the explicit allow is given only for an outage withManagedOutage
// marked; any other path gets the empty answer, which the plugin blocks.
func emitFailOpenAllow(opts Options, sp spec, reason string) int {
	// The installer may acquire the lock while the gateway call is in flight.
	// Recheck at the last shared fail-open exit as well as at hook entry.
	if sp.connector == "copilot" && perUserInstallWindow(opts) {
		if code, blocked := blockPerUserCopilotInstall(opts, sp); blocked {
			return code
		}
	}
	if sp.connector == "opencode" && opts.ManagedEnterprise && (!managedNativeDecision(opts) || opts.managedOutageOpen) {
		fmt.Fprintln(opts.Stdout, openCodeFailOpenBody(openCodeFailOpenNotice(reason)))
		return 0
	}
	return emitHookResult(opts, sp, sp.openAllow)
}

// withPerUserOutage marks opts for a per-user failure that is a gateway
// outage, so failUnreachable answers it with the runtime config's mode.
func withPerUserOutage(opts Options) Options {
	opts.perUserOutage = !opts.ManagedEnterprise && opts.ManagedUnixSocket == "" && !opts.SecureClient
	return opts
}

// perUserOutageError reports a per-user transport error that is a gateway
// outage: a connection this account's gateway refused, reset or closed
// before any status (it exited or is restarting), or none within the
// restart budget. A call the gateway took and did not answer in time
// (errGatewayTookCallNoAnswer), a listener whose owner was not proven
// (errPerUserPeerUnverified), an invalid request and every other error are
// not, and neither is any error after an HTTP status: the gateway answered.
func perUserOutageError(opts Options, err error) bool {
	if opts.ManagedEnterprise || opts.ManagedUnixSocket != "" || opts.SecureClient || err == nil ||
		opts.answeredErrorStatus != 0 || errors.Is(err, errGatewayTookCallNoAnswer) || errors.Is(err, errInvalidHookRequest) ||
		errors.Is(err, errPerUserPeerUnverified) {
		return false
	}
	return gatewayRestartShaped(err)
}

// perUserOutageMode is the fail mode of a per-user failure: the config on
// disk (OutageFailModeNow) decides a classified gateway outage, and failMode
// governs every other failure.
// Strict availability and this account's install window close the outage
// too (closeDuringInstall runs first).
func perUserOutageMode(opts *Options, failMode string) string {
	if !opts.perUserOutage {
		return failMode
	}
	mode := "closed"
	if !opts.StrictAvailability && !perUserInstallWindow(*opts) && opts.OutageFailModeNow != nil {
		mode = normalizeFailMode(opts.OutageFailModeNow())
	}
	opts.FailMode = mode
	return mode
}

func failUnreachable(opts Options, sp spec, failMode, reason string) int {
	if quarantineOnGatewayFailure(opts, sp) {
		return emitAgentQuarantine(opts, sp)
	}
	failMode = closeDuringInstall(&opts, failMode)
	failMode = managedNonOutageMode(&opts, failMode)
	failMode = perUserOutageMode(&opts, failMode)
	if perUserInstallWindow(opts) {
		// An install or upgrade stops this account's gateway and starts it
		// again when it is done. That window is not an outage, so an open
		// fail mode does not let the call through unchecked (GAP-0649).
		if sp.connector == "copilot" {
			if code, blocked := blockPerUserCopilotInstall(opts, sp); blocked {
				return code
			}
		}
		failMode = "closed"
		opts.FailMode = "closed"
	}
	if failMode == "closed" {
		// A refusal passed in closed (a peer DefenseClaw cannot verify, an
		// invalid runtime) stays closed for the connectors whose helpers read
		// the hook's own mode (Hermes) even when that mode is open.
		opts.FailMode = "closed"
	}
	if !sp.failOpenOnly && (opts.StrictAvailability || failMode == "closed") && failClosedStopEvent(opts, sp) {
		return allowFailClosedStop(opts, sp, reason, "transport")
	}
	blocked := !sp.failOpenOnly && (opts.StrictAvailability || failMode == "closed")
	logUnreachableFailure(opts, sp, reason, failMode, blocked)
	if !managedCopilotOpen(opts, sp, failMode) {
		if code, handled := copilotFailClosed(opts, sp, "transport", reason); handled {
			return code
		}
	}
	if blocked {
		if sp.connector == "antigravity" && !managedPlainFailClosed(opts, sp) {
			writeFailureDiagnostic(opts, true,
				"defenseclaw: gateway unreachable, applying Antigravity's event-specific failure response: %s\n", reason)
		} else if managedPlainFailClosed(opts, sp) {
			return failManagedStandaloneClosed(opts, sp, sp.unreachableStrict, "transport", reason)
		} else {
			writeFailureDiagnostic(opts, true,
				"defenseclaw: %s (%s): %s\n", unreachableLead(opts, sp, reason, "blocking"), unreachableModeNote(opts, reason),
				unreachableDetail(opts, reason))
			if text := perUserGatewayDownText(opts, reason); text != "" {
				return emitPerUserGatewayDown(opts, sp, text)
			}
		}
		return emitHookResult(opts, sp, sp.unreachableStrict)
	}
	showWarning := true
	if opts.perUserOutage {
		// Claude Code and Codex show nothing a hook prints on an exit-0
		// allow except a systemMessage, which only some events carry
		// (perUserGatewayDownNotice). An event that cannot show the warning
		// leaves the once-per-session marker for the next one that can, so
		// a running session's first prompt does not spend it silently
		// (GAP-1352).
		if outageWarningNoticeOnly(sp) && perUserGatewayDownNotice(opts, sp, reason) == "" {
			if text := perUserOutageOpenText(opts, reason); text != "" && copilotCLIOutageNotice(sp) {
				// Copilot CLI does not show stderr: the line is for logs, on
				// every call, as copilot-hook.sh prints it.
				fmt.Fprintf(opts.Stderr, "defenseclaw: %s\n", text)
			}
			return emitFailOpenAllow(opts, sp, reason)
		}
		showWarning = firstOutageWarning(opts)
	}
	if text := perUserOutageOpenText(opts, reason); text != "" && opts.perUserOutage {
		if showWarning && perUserGatewayDownNotice(opts, sp, reason) == "" {
			fmt.Fprintf(opts.Stderr, "defenseclaw: %s\n", text)
		}
	} else {
		if showWarning {
			writeFailureDiagnostic(opts, false,
				"defenseclaw: %s: %s\n", unreachableLead(opts, sp, reason, "allowing"), unreachableDetail(opts, reason))
		}
	}
	if notice := perUserGatewayDownNotice(opts, sp, reason); notice != "" && showWarning {
		fmt.Fprintln(opts.Stdout, notice)
		return 0
	}
	return emitFailOpenAllow(opts, sp, reason)
}

// installLockName is the folder install.sh and install.ps1 hold in the data
// directory while they install or upgrade this account's DefenseClaw
// (internal/cli installLockName).
const installLockName = ".install.lock"

// perUserInstallWindow reports a per-user hook (not managed, not Secure
// Client) running while an install or upgrade of this account's DefenseClaw
// holds installLockName, or for which a look already found it held
// (installWindowSeen).
func perUserInstallWindow(opts Options) bool {
	if opts.ManagedEnterprise || opts.ManagedUnixSocket != "" || opts.SecureClient {
		return false
	}
	if opts.installWindowSeen {
		return true
	}
	if strings.TrimSpace(opts.Home) == "" {
		return false
	}
	return installLockHeld(opts.Home)
}

// Copilot ignores a failed hook process. During a per-user install every
// failure answer (no gateway, an error status, an unusable answer, a missing
// token) needs the native deny for each actionable event, so no failure
// turns into an unchecked call. A call the gateway answers keeps that answer
// in the default and permissive tiers, as every other connector's does
// (owner decision 2026-10-24, GAP-1372). Lifecycle events have no blocking
// response and remain neutral so an agent can stop.
func blockPerUserCopilotInstall(opts Options, sp spec) (int, bool) {
	if NeutralLifecycleEvent(sp.connector, opts.Event) {
		return 0, false
	}
	message := perUserGatewayDownText(opts, "gateway unreachable")
	quoted := mustJSONString(message)
	var body string
	if sp.dialect == copilotVSCodeLocalSurface {
		body = copilotVSCodeLocalOutput(opts.Event, "block", message)
	} else {
		switch opts.Event {
		case "preToolUse":
			body = `{"permissionDecision":"deny","permissionDecisionReason":` + quoted + `}`
		case "permissionRequest":
			body = `{"behavior":"deny","message":` + quoted + `}`
		default:
			// An unreviewed event binding must not open a tool call while
			// the installer holds the lock. Copilot ignores fields it cannot
			// use on lifecycle events.
			body = `{"permissionDecision":"deny","permissionDecisionReason":` + quoted +
				`,"behavior":"deny","message":` + quoted + `}`
		}
	}
	if body == "" {
		return 0, false
	}
	logHookFailure(opts, sp, "per-user install or upgrade in progress", "transport", "closed", true)
	fmt.Fprintln(opts.Stderr, "defenseclaw: blocking Copilot call while DefenseClaw is being installed or upgraded")
	fmt.Fprintln(opts.Stdout, body)
	return 0, true
}

const coldStartFailedReason = "gateway cold start failed"

// coldStartFailureReason is the logged reason of a failed hook cold start,
// with the first line of its cause, bounded.
func coldStartFailureReason(err error) string {
	if err == nil {
		return coldStartFailedReason
	}
	// The cause names local paths only; Secure Client keeps the bare reason.
	cause, _, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n")
	if len(cause) > 300 {
		cause = cause[:300]
	}
	return coldStartFailedReason + ": " + cause
}

// perUserGatewayDownNotice is the systemMessage a fail-open per-user Claude
// Code or Codex hook prints when the gateway of this account is down. Those
// agents do not show stderr after exit 0, so an agent in outage-open mode ran
// unguarded with no message (GAP-0377). The Unix hooks print the same notice
// (defenseclaw_unreachable_notice_json) on the same events. A verified
// no-status deadline uses the same notice under the per-user open mode.
// outageWarningNoticeOnly reports a connector whose agent shows a per-user
// outage warning only in its hook result (perUserGatewayDownNotice): Claude
// Code and Codex as a systemMessage, Copilot CLI as postToolUse
// additionalContext. Their other events leave the once-per-session marker.
func outageWarningNoticeOnly(sp spec) bool {
	return sp.connector == "claudecode" || sp.connector == "codex" || copilotCLIOutageNotice(sp)
}

// copilotCLIOutageNotice reports a Copilot CLI hook (not the VS Code local
// surface, whose results have another shape). Copilot CLI shows nothing a
// hook prints on an allow except a postToolUse additionalContext, which it
// adds under the tool's output (rel-1-0-4 GAP-1320).
func copilotCLIOutageNotice(sp spec) bool {
	return sp.connector == "copilot" && sp.dialect != copilotVSCodeLocalSurface
}

func perUserGatewayDownNotice(opts Options, sp spec, reason string) string {
	if opts.ManagedEnterprise || opts.ManagedUnixSocket != "" {
		return ""
	}
	var events []string
	field := "systemMessage"
	switch {
	case sp.connector == "claudecode":
		// Only the interactive terminal shows a SessionStart systemMessage;
		// Claude Cowork, the IDE extensions and claude -p (the Agent SDK
		// stream) drop it, so the warning waits for the first prompt or tool
		// call, which every Claude Code surface shows (cowork-1-0-8 GAP-0040).
		events = []string{"UserPromptSubmit", "PreToolUse"}
	case sp.connector == "codex":
		// Codex shows a UserPromptSubmit systemMessage too ("surfaced as a
		// warning", Codex hooks reference; user-prompt-submit.command.output
		// of codex-cli 0.169). A session that was running when the gateway
		// stopped and whose next turn is a prompt with no tool call got no
		// warning at all: its model request then failed on the stopped
		// route with only Codex's own "Reconnecting" (rel-1-0-10 GAP-1168).
		// The once-per-session marker keeps a new session at one warning
		// (its SessionStart takes it). Secure Client keeps its established
		// events, as its shell render keeps its pinned bytes.
		events = []string{"SessionStart", "UserPromptSubmit", "PreToolUse"}
		if opts.SecureClient {
			events = []string{"SessionStart", "PreToolUse"}
		}
	case copilotCLIOutageNotice(sp):
		events, field = []string{"postToolUse"}, "additionalContext"
	default:
		return ""
	}
	if !slices.ContainsFunc(events, func(event string) bool { return strings.EqualFold(event, strings.TrimSpace(opts.Event)) }) {
		return ""
	}
	text := perUserOutageOpenText(opts, reason)
	if text == "" {
		return ""
	}
	return `{"` + field + `":` + mustJSONString(text) + `}`
}

// perUserOutageDoctorHint ends every per-user outage warning: the command
// that finds and repairs what keeps the gateway down.
const perUserOutageDoctorHint = " If it does not start, run `defenseclaw doctor`."

// perUserOutageOpenText is the one warning a per-user hook gives when it lets
// a call through because this account's gateway is down (OutageFailMode
// open): the cause and the fix. "" for a reason that is no outage.
func perUserOutageOpenText(opts Options, reason string) string {
	cause := ""
	startCommand := "start"
	lastHint := perUserOutageDoctorHint
	switch {
	case reason == "gateway unreachable":
		cause = "this account's gateway is not running"
	case reason == perUserGatewayRestartingReason:
		cause = "this account's gateway is restarting or not running (no answer within 3 seconds)"
	case reason == perUserGatewayNoAnswerReason:
		cause = "this account's gateway is running but did not answer in time"
		startCommand = "restart"
		lastHint = " If it stays unresponsive, run `defenseclaw doctor`."
	case strings.HasPrefix(reason, coldStartFailedReason) && fileExists(filepath.Join(opts.Home, gatewayStoppedMarker)):
		cause = "this account's gateway was stopped with `defenseclaw-gateway stop`"
	case strings.HasPrefix(reason, coldStartFailedReason):
		// The logged reason carries the cause of the failed start (GAP-0480).
		cause = "this account's gateway is not running and could not be started"
	default:
		return ""
	}
	return "DefenseClaw is not checking this session: " + cause + ", so calls run unchecked (fail mode open " +
		"for an outage). Run `defenseclaw-gateway " + startCommand + "` to resume protection." + perUserGatewayStatusHint +
		lastHint
}

// perUserGatewayStatusHint ends a per-user gateway-down notice: the command
// that shows the gateway's state (GAP-0093), as the Unix hooks say it.
const perUserGatewayStatusHint = " `defenseclaw-gateway status` shows its state."

// unreachableLead starts the unreachable line. Another account's process on
// the gateway port answers, so the gateway is not "unreachable" there; the
// line names the blocked or allowed event instead, a prompt rather than a
// tool for UserPromptSubmit (GAP-1706).
func unreachableLead(opts Options, sp spec, reason, verdict string) string {
	if perUserPeerRefusal(reason) {
		return verdict + " this " + hookEventSubject(opts.Event)
	}
	return "gateway unreachable, " + verdict + " " + sp.subject
}

// perUserNotOutageNote names a listener DefenseClaw could not verify.
const perUserNotOutageNote = "not a gateway outage, so it is blocked in every fail mode"

// unreachableModeNote names, in the blocked unreachable line and text, why
// the call was blocked. A verified no-status deadline follows the per-user
// outage mode, so a block says "fail mode closed". A listener DefenseClaw
// cannot verify is not an outage and says so (GAP-1735).
func unreachableModeNote(opts Options, reason string) string {
	notOutage := perUserPeerRefusal(reason)
	if notOutage && !opts.perUserOutage && !opts.ManagedEnterprise && opts.ManagedUnixSocket == "" &&
		!opts.SecureClient && !opts.StrictAvailability && !perUserInstallWindow(opts) {
		return perUserNotOutageNote
	}
	return "fail mode closed"
}

// unreachableDetail is the text after the colon of the unreachable line. The
// lead already says "gateway unreachable", so a per-user hook names the next
// step instead of repeating it (GAP-1204); a managed hook's gateway is not the
// user's to restart, and every other reason is kept.
func unreachableDetail(opts Options, reason string) string {
	if opts.ManagedEnterprise || opts.ManagedUnixSocket != "" {
		return reason
	}
	if perUserInstallWindowNamesTheInstall(opts, reason) {
		return perUserInstallWindowDetail
	}
	switch reason {
	case "gateway unreachable":
		return "check `defenseclaw-gateway status`, or run `defenseclaw-gateway restart`"
	case perUserGatewayRestartingReason:
		return "this account's gateway is restarting or not running (no answer within 3 seconds); " +
			"try again in a moment, or check `defenseclaw-gateway status`"
	case perUserGatewayNoAnswerReason:
		return "this account's gateway did not answer in time (it may be restarting or busy); " +
			"try again in a moment, or check `defenseclaw-gateway status`"
	}
	return reason
}

// perUserInstallWindowDetail is the stderr detail of a per-user call blocked
// while this account's installer holds the data directory: the same cause
// the agent is shown (perUserGatewayDownText), not "restarting or not
// running" (GAP-2394).
const perUserInstallWindowDetail = "DefenseClaw is being installed or upgraded for this account, and its gateway " +
	"starts again when that is done; try again in a moment, or run the installer again if it has stopped"

// perUserInstallWindowNamesTheInstall reports a per-user failure whose
// answer names the install window (perUserGatewayDownText): this account's
// installer holds the data directory, and the failure is neither the
// gateway's own error answer nor a listener DefenseClaw cannot verify,
// which keep their cause.
func perUserInstallWindowNamesTheInstall(opts Options, reason string) bool {
	return opts.gatewayRefusal == "" && !perUserPeerRefusal(reason) && perUserInstallWindow(opts)
}

// perUserGatewayDownText is what a per-user hook that fails closed because
// this account's gateway is not running shows in the agent: the agents that
// display the structured denial (Codex, OpenCode, Cursor and the JSON-bodied
// hooks) never show stderr, so they showed only "DefenseClaw hook failed
// closed" with no cause or next step (GAP-1337). Managed hooks keep their own
// text (managedStandaloneFailClosedText).
func perUserGatewayDownText(opts Options, reason string) string {
	if opts.gatewayRefusal != "" {
		// The gateway answered with an error of its own (perUserRefusalText).
		return opts.gatewayRefusal
	}
	if perUserPeerRefusal(reason) && !opts.ManagedEnterprise {
		return "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": " + reason + "."
	}
	if opts.ManagedEnterprise || opts.ManagedUnixSocket != "" {
		return ""
	}
	if perUserInstallWindowNamesTheInstall(opts, reason) {
		return "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": DefenseClaw is being installed or " +
			"upgraded for this account, and its gateway starts again when that is done. Try again in a moment; " +
			"if the installer has stopped, run the installer again to finish or undo the interrupted install."
	}
	if reason == perUserGatewayRestartingReason {
		return "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": this account's DefenseClaw gateway is " +
			"restarting or not running and did not answer within 3 seconds (fail mode closed). Try again in a " +
			"moment; if this continues, check it with `defenseclaw-gateway status` and start it with " +
			"`defenseclaw-gateway start`."
	}
	if reason == perUserGatewayNoAnswerReason {
		return "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": this account's DefenseClaw gateway " +
			"did not answer in time (" + unreachableModeNote(opts, reason) + "); it may be restarting or busy. Try again in a moment; if " +
			"this continues, check it with `defenseclaw-gateway status`."
	}
	lead := "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": "
	switch {
	case reason == "gateway unreachable":
		return lead + "the DefenseClaw gateway is not running or not answering (fail mode closed). " +
			"Check it with `defenseclaw-gateway status`, start it with `defenseclaw-gateway start`, then try again."
	case strings.HasPrefix(reason, coldStartFailedReason) && fileExists(filepath.Join(opts.Home, gatewayStoppedMarker)):
		// The hook does not start a gateway the user stopped (GAP-0486:
		// the agent showed only the cold-start error).
		return lead + "the DefenseClaw gateway was stopped with `defenseclaw-gateway stop` (fail mode closed). " +
			"Start it with `defenseclaw-gateway start`, then try again." + perUserGatewayStatusHint
	case strings.HasPrefix(reason, coldStartFailedReason):
		return lead + "the DefenseClaw gateway is not running and could not be started (fail mode closed). " +
			"Run `defenseclaw-gateway start` to see why, then try again."
	}
	return ""
}

// gatewayStoppedMarker is the file `defenseclaw-gateway stop` leaves in the
// data directory; while it exists hooks do not start the gateway
// (internal/cli gatewayStoppedMarkerName).
const gatewayStoppedMarker = "gateway.stopped"

// emitPerUserGatewayDown renders perUserGatewayDownText in each connector's
// fail-closed shape; connectors without a structured body keep theirs.
func emitPerUserGatewayDown(opts Options, sp spec, text string) int {
	if sp.connector == "claudecode" && !opts.SecureClient {
		return emitPerUserClaudeGatewayDown(opts, text)
	}
	result := sp.unreachableStrict
	if sp.connector == "codex" {
		if result.exit == 0 {
			return emit(opts.Stdout, result)
		}
		return emitCodexBlock(opts, text)
	}
	if sp.connector == "devin" {
		result.body = strings.ReplaceAll(result.body, failedClosed, devinBlockText(text))
	} else if strings.Contains(result.body, failedClosed) {
		// The body is JSON for every other connector that has one; keep it valid.
		encoded := mustJSONString(text)
		if strings.Contains(result.body, `"`+failedClosed+`"`) {
			result.body = strings.ReplaceAll(result.body, `"`+failedClosed+`"`, encoded)
		} else {
			result.body = strings.ReplaceAll(result.body, failedClosed, text)
		}
	}
	return emitHookResult(opts, sp, result)
}

// managedSIDUnregisteredReason is enterprisehooks'
// WindowsManagedSIDUnregisteredReason: the account running the agent is not
// in the administrator's protected target set.
const managedSIDUnregisteredReason = "enterprise_managed_sid_unregistered"

// managedEnrollmentPendingReason is enterprisehooks'
// WindowsManagedEnrollmentPendingReason: the machine policy registers the
// account, but it has not signed in since, so it has no runtime yet.
const managedEnrollmentPendingReason = "enterprise_managed_enrollment_pending"

// managedRootDeniedReason is the Unix standalone gateway refusal of uid 0
// under enrollment.root: deny (internal/gateway managedHookReasonRootDenied).
const managedRootDeniedReason = "enterprise_managed_root_denied"

// rootDeniedExplanation is why root's call is blocked while the
// administrator's policy refuses root.
const rootDeniedExplanation = "your organization does not allow agents to run as root on this computer. " +
	"Run the agent from your own account (" + managedRootDeniedReason + ")"

// managedUIDUnregisteredReason is the Unix standalone gateway refusal of an
// account that is not enrolled (internal/gateway managedHookReasonUIDUnregistered).
const managedUIDUnregisteredReason = "enterprise_managed_uid_unregistered"

// unixUnenrolledAccountExplanation is why the call of an account the Linux or
// macOS enumerator has not enrolled is blocked.
const unixUnenrolledAccountExplanation = "this account is not enrolled in DefenseClaw on this computer yet. " +
	"DefenseClaw enrolls a new account within about five minutes of its first sign-in, so try again then; " +
	"if this continues, the policy may exclude this account, so ask your administrator"

// unixExcludedAccountExplanation is why the call of an account the Linux or
// macOS policy excludes (enterprise.enrollment.exclude_users) is blocked: it
// will not be enrolled, so waiting does not help (identity-round GAP-1181).
const unixExcludedAccountExplanation = "your organization's DefenseClaw policy excludes this account on this computer, " +
	"so DefenseClaw does not enroll it and trying again later will not help; ask your administrator if you need to use agents here"

// unenrolledAccountExplanation is why an unenrolled Windows account's call is
// blocked. It leads with the next step and the wait, because Claude Code
// shows only the first line's first 80-odd characters (GAP-0385): a new
// account waited 4-7 minutes behind "this account is not enrolled in
// DefenseClaw on t...". Enrollment follows the desktop sign-in and, for
// Claude Code, its first start, which records the build the enumerator
// verifies; the next cycle (within five minutes) then enrolls the account.
const unenrolledAccountExplanation = "this account is not enrolled yet; restart the agent in 5 minutes. " +
	"DefenseClaw enrolls an account within 5 minutes once you have signed in and the agent is installed " +
	"(console or Remote Desktop; not SSH, a scheduled task or runas). " +
	"For Claude Code, the wait starts at its first start if that is later. " +
	"If this continues, the policy may exclude this account: ask your administrator"

// pendingAccountExplanation is why a Windows standalone account that the
// machine policy registers but that has no runtime yet is blocked. The guardian
// publishes the runtime only in the account's own connected session, so a
// signed-out or disconnected account stays blocked until it signs in or
// reconnects, also when it was enrolled before (GAP-1026). It leads with the
// block and the way out within the first 80 characters, and keeps the
// prerequisites of unenrolledAccountExplanation.
const pendingAccountExplanation = "this account is not enrolled; blocked until you sign in. " +
	"A disconnected or signed-out account stays blocked until it signs in or reconnects: " +
	"DefenseClaw enrolls an account within 5 minutes once you have signed in and the agent is installed " +
	"(console or Remote Desktop; not SSH, a scheduled task or runas), and only in a connected session. " +
	"Then restart the agent. For Claude Code, the wait starts at its first start if that is later. " +
	"If this continues, the policy may exclude this account: ask your administrator"

// failEnrollmentRefusal blocks, like failUnreachable in closed mode, a tool
// call of an account the administrator has not enrolled (yet) or excludes, or
// of root under enrollment.root: deny, and says so: the gateway is up, and
// the refusal is the enrollment policy. An agent
// that shows its structured denial rather than stderr (Codex, Cursor and
// the JSON-bodied hooks) gets the same explanation instead of the generic
// failed-closed text.
func failEnrollmentRefusal(opts Options, sp spec, reason string) int {
	return failEnrollmentRefusalOf(opts, sp, reason, false)
}

// failEnrollmentRefusalOf is failEnrollmentRefusal; excluded words the Unix
// refusal of an account the policy excludes.
func failEnrollmentRefusalOf(opts Options, sp spec, reason string, excluded bool) int {
	if !sp.failOpenOnly && failClosedStopEvent(opts, sp) {
		// Nothing is refused, so no refusal is reported.
		return allowFailClosedStop(opts, sp, reason, "transport")
	}
	reportUnenrolledRefusal(opts, sp, reason)
	logHookFailure(opts, sp, reason, "transport", "closed", true)
	if code, handled := copilotFailClosed(opts, sp, "transport", reason); handled {
		return code
	}
	why := unenrolledAccountExplanation
	switch reason {
	case managedEnrollmentPendingReason:
		// An account that was enrolled and has no runtime now (disconnected or
		// signed out, its runtime revoked; GAP-1026): the text says the agent
		// is blocked and what ends that, not only "restart". A never-enrolled
		// account keeps the enrollment wait text.
		if opts.ManagedEnrolledPending && !opts.SecureClient {
			why = pendingAccountExplanation
		}
	case managedUIDUnregisteredReason:
		why = unixUnenrolledAccountExplanation
		if excluded {
			why = unixExcludedAccountExplanation
		}
	case managedRootDeniedReason:
		why = rootDeniedExplanation
	}
	explanation := "DefenseClaw: " + why
	if managedStandaloneHook(opts) && (reason == managedUIDUnregisteredReason || reason == managedRootDeniedReason) {
		explanation = "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": " + why + "."
	}
	return emitEnrollmentExplanation(opts, sp, explanation)
}

// managedCredentialPendingReason is the hook-failure reason of a Windows
// standalone call the gateway answered 401 after the resends of
// hookAuthRetries: the gateway has not accepted the account credentials
// yet. A new account holds its runtime before the gateway names it, and
// that can outlast the resends, which must stay inside the agent hook
// timeout (GAP-0722). The refusal report is the audit row that names the
// account; refusalpipe.ReasonCredentialPending is the same code.
const managedCredentialPendingReason = "enterprise_managed_credential_pending"

// credentialPendingExplanation is why such a call is blocked. It leads with
// the cause and the wait, as unenrolledAccountExplanation does.
const credentialPendingExplanation = "DefenseClaw has not accepted the credentials of this account yet, " +
	"which is usual in the first minutes after a new account signs in. Try again in a minute or two; " +
	"if this continues, contact your administrator"

// failGatewayUnauthorized ends a call the gateway answered 401 after the
// resends. A Windows standalone account (ExplainUnenrolledAccount) is
// blocked with credentialPendingExplanation and an audit report, in every
// fail mode, as any authentication refusal is closed; every other hook, and
// an event that cannot block, keeps the generic response failure.
func failGatewayUnauthorized(opts Options, sp spec, failMode string, payload []byte) int {
	reason := fmt.Sprintf("gateway returned HTTP %d", http.StatusUnauthorized)
	if !opts.ManagedEnterprise || !opts.ExplainUnenrolledAccount || opts.SecureClient || sp.failOpenOnly ||
		failClosedStopEvent(opts, sp) {
		return failResponse(opts, sp, failMode, reason)
	}
	if strings.TrimSpace(opts.Event) == "" {
		opts.Event = resolveHookEvent("", payload)
	}
	reportUnenrolledRefusal(opts, sp, managedCredentialPendingReason)
	logHookFailure(opts, sp, reason, "response", "closed", true)
	if code, handled := copilotFailClosed(opts, sp, "response", managedCredentialPendingReason); handled {
		return code
	}
	return emitEnrollmentExplanation(opts, sp, "DefenseClaw blocked this "+hookEventSubject(opts.Event)+": "+credentialPendingExplanation+".")
}

// emitEnrollmentExplanation delivers explanation as the block of a call the
// enrollment policy or a pending account refuses.
func emitEnrollmentExplanation(opts Options, sp spec, explanation string) int {
	// Claude Code shows a structured block without its hook-command prefix
	// (GAP-0554, GAP-0636).
	if sp.connector == "claudecode" && managedStandaloneHook(opts) {
		return emitManagedClaudeBlock(opts, explanation)
	}
	// The agent shows this line as the hook error, cut short: the explanation
	// leads, and the reason code stays in the hook-failure log (GAP-0385).
	fmt.Fprintln(opts.Stderr, explanation)
	if sp.connector == "codex" {
		return emitCodexBlock(opts, explanation)
	}
	result := sp.unreachableStrict
	result.body = strings.ReplaceAll(result.body, failedClosed, explanation)
	return emitHookResult(opts, sp, result)
}

// unenrolledRefusalReportBudget bounds the refusal report of an unenrolled
// account; the refusal itself never waits for the gateway.
const unenrolledRefusalReportBudget = 500 * time.Millisecond

// sendUnenrolledRefusal delivers a refusal report to the gateway's refusal
// pipe (a no-op off Windows); tests replace it.
var sendUnenrolledRefusal = refusalpipe.Send

// reportUnenrolledRefusal reports the Windows standalone hook's refusal of
// an account the administrator excludes or has not enrolled yet, so the
// gateway writes the audit row an administrator reviews (GAP-1242). The
// gateway names the account from the pipe client token; the report carries
// only the connector, the reason and the event and tool the agent sent. It
// is best effort: the refusal text and exit code do not depend on it, and
// nothing is written on disk. The Unix standalone gateway refuses and audits
// an unenrolled caller itself (managedUIDUnregisteredReason).
func reportUnenrolledRefusal(opts Options, sp spec, reason string) {
	if reason != managedSIDUnregisteredReason && reason != managedEnrollmentPendingReason &&
		reason != managedCredentialPendingReason {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), unenrolledRefusalReportBudget)
	defer cancel()
	// The refusal used to return before stdin was read; an agent that keeps
	// stdin open must not hold it, so the payload read gets part of the
	// budget and the report goes without the event and tool after that.
	read := make(chan []byte, 1)
	go func() {
		payload, overflow, err := readCapped(opts.Stdin, opts.MaxBody)
		if overflow || err != nil {
			payload = nil
		}
		read <- payload
	}()
	var payload []byte
	select {
	case payload = <-read:
	case <-time.After(unenrolledRefusalReportBudget / 2):
	}
	_ = sendUnenrolledRefusal(ctx, refusalpipe.Report{
		Connector: sp.connector,
		Reason:    reason,
		Event:     resolveHookEvent(opts.Event, payload),
		Tool:      payloadToolName(payload),
	})
}

// payloadToolName is the tool a hook payload names, when it names one.
func payloadToolName(payload []byte) string {
	var fields struct {
		ToolName      string `json:"tool_name"`
		ToolNameCamel string `json:"toolName"`
	}
	if len(payload) == 0 || json.Unmarshal(payload, &fields) != nil {
		return ""
	}
	if fields.ToolName != "" {
		return fields.ToolName
	}
	return fields.ToolNameCamel
}

func rawString(fields map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := fields[key]
	if !ok {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(value)), true
}

// Keep a known quarantine when the gateway cannot attest a release. A
// validated event can also acquire a quarantine while its request is pending.
func quarantineOnGatewayFailure(opts Options, sp spec) bool {
	return opts.quarantineFallbackVersion > 0 ||
		(opts.quarantineChecked && !opts.renderOnly && agentQuarantineEngagedBeforeReply(opts, sp))
}

// failResponse mirrors the response-layer failure path: honor FAIL_MODE.
func failResponse(opts Options, sp spec, failMode, reason string) int {
	if quarantineOnGatewayFailure(opts, sp) {
		return emitAgentQuarantine(opts, sp)
	}
	failMode = closeDuringInstall(&opts, failMode)
	if sp.connector == "copilot" && perUserInstallWindow(opts) {
		if code, blocked := blockPerUserCopilotInstall(opts, sp); blocked {
			return code
		}
	}
	// The gateway answered, or a local check failed: never an outage.
	failMode = managedNonOutageMode(&opts, failMode)
	if failMode == "closed" {
		// As in failUnreachable: a closed result stays closed for Hermes.
		opts.FailMode = "closed"
	}
	if !managedStandaloneHook(opts) && !opts.ExplainUnenrolledAccount && !quietManagedFailureStderr(opts) {
		// The standalone hook socket carries no token, so the token-drift
		// advice does not apply there. The Windows standalone hook runs as
		// a standard user, who can run neither command (GAP-0680); its
		// fail-closed text already says to contact the administrator. A
		// Secure Client endpoint is repaired by the installer and the
		// Guardian, not by the user.
		reason = responseFailureReason(reason)
	}
	closes := !sp.failOpenOnly && failMode != "open"
	if closes && failClosedStopEvent(opts, sp) {
		return allowFailClosedStop(opts, sp, reason, "response")
	}
	logHookFailure(opts, sp, reason, "response", failMode, closes)
	if closes && managedPlainFailClosed(opts, sp) {
		return failManagedStandaloneClosed(opts, sp, sp.responseClosed, "response", reason)
	}
	writeFailureDiagnostic(opts, closes, "defenseclaw: %s hook error: %s\n", sp.errLabel, reason)
	if code, handled := hermesFailClosed(opts, sp, "response", reason); handled {
		return code
	}
	if !managedCopilotOpen(opts, sp, failMode) {
		if code, handled := copilotFailClosed(opts, sp, "response", reason); handled {
			return code
		}
	}
	if sp.failOpenOnly || failMode == "open" {
		return emitFailOpenAllow(opts, sp, reason)
	}
	if opts.gatewayRefusal != "" {
		return emitPerUserGatewayDown(opts, sp, opts.gatewayRefusal)
	}
	return emitHookResult(opts, sp, sp.responseClosed)
}

// closeDuringInstall is the one install check of a native hook call: Run
// reads it when the call starts, after the agent's payload is in and when
// the gateway has answered (or failed to); decide reads it once the whole
// body is in, and every failure answer reads it again when it answers.
// While the installer holds the per-user data directory
// (perUserInstallInProgress), and on a managed host while its lifecycle
// runs (managedLifecycleActive), the call is closed, with strict
// availability, so an install or upgrade that starts during a call closes
// it as well (GAP-0893, GAP-0894, GAP-0916, GAP-1074, GAP-1075). It returns
// the fail mode to answer with. A Secure Client hook stays open through its
// lifecycle (secureClientFailsOpen).
func closeDuringInstall(opts *Options, failMode string) string {
	if secureClientFailsOpen(*opts) {
		return secureClientOpen(opts, failMode)
	}
	perUser := perUserInstallInProgress(*opts)
	esRes := emergencyLatchCheck(*opts)
	if !perUser && !managedLifecycleActive(*opts) && !esRes.Held {
		return failMode
	}
	if perUser {
		opts.installWindowSeen = true
	}
	if esRes.Held {
		opts.emergencyLatchSeen = true
		opts.emergencyLatchEpoch = esRes.Epoch
	}
	opts.FailMode = "closed"
	opts.StrictAvailability = true
	return "closed"
}

// perUserInstallInProgress forces closed while the account's installer owns
// its data directory (installLockHeld).
func perUserInstallInProgress(opts Options) bool {
	if opts.ManagedEnterprise || opts.SecureClient || opts.Home == "" {
		return false
	}
	return installLockHeld(opts.Home)
}

// installLockLstat reads the install lock; a variable for tests.
var installLockLstat = os.Lstat

// installLockHeld reports whether the installer holds the per-user data
// directory home: its .install.lock exists, as any file type (a symlink
// marker too, so changing its type cannot open a hook during install or
// upgrade), or it cannot be read for any reason but its absence, and it is
// not stale (installLockStale: its installer is proven gone). A lock whose
// state cannot be verified is held (GAP-0862).
func installLockHeld(home string) bool {
	return installLockHeldBy(installLockLstat, home)
}

func installLockHeldBy(lstat func(string) (fs.FileInfo, error), home string) bool {
	info, err := lstat(filepath.Join(home, ".install.lock"))
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	return !installLockStale(lstat, home, info)
}

// InstallLockHeld is installLockHeld for the hook command, which answers
// some failures before Run (hookPreRunFailsClosed).
func InstallLockHeld(home string) bool {
	return strings.TrimSpace(home) != "" && installLockHeld(home)
}

func responseFailureReason(reason string) string {
	if strings.Contains(reason, "HTTP 401") || strings.Contains(reason, "HTTP 403") {
		return reason + " (gateway auth failed; possible token drift. Run `defenseclaw doctor --fix` or `defenseclaw-gateway restart`.)"
	}
	return reason
}

// failManagedCodexBinding keeps the shell hook's binding-error wording in
// Codex's native denial body. A mismatched registered event is an integrity
// refusal, including when the administrator allows outages to fail open.
// A registered Stop event still gets the neutral Stop rule, as in
// failResponse: blocking Stop keeps Codex running and repeats the failing
// hook (#1140).
func failManagedCodexBinding(opts Options, sp spec, reason string) int {
	reason = "codex hook binding error: " + reason
	if failClosedStopEvent(opts, sp) {
		return allowFailClosedStop(opts, sp, reason, "response")
	}
	logHookFailure(opts, sp, reason, "response", "closed", true)
	fmt.Fprintln(opts.Stderr, "defenseclaw: "+reason)
	return emitCodexBlock(opts, "DefenseClaw blocked this "+hookEventSubject(opts.Event)+": "+reason)
}

// invalidManagedCopilotBindingReason is the hook-failure reason of a managed
// Copilot hook whose command binds no reviewed Copilot event.
const invalidManagedCopilotBindingReason = "enterprise_managed_copilot_event_binding_invalid"

// failInvalidManagedCopilotBinding answers a managed standalone Copilot hook
// whose command binds no reviewed Copilot event: a registration DefenseClaw
// did not render (verify reports DefenseClaw's drop-in not intact, or an
// event it does not publish, and ensure rewrites it). It is an integrity
// failure, closed in every fail mode. Copilot's hook contract has a deny
// only for preToolUse (permissionDecision) and permissionRequest (behavior),
// and its stdin bodies do not name the event, so the hook writes both deny
// fields: whichever of the two events Copilot ran it for, its deny is there.
// Every other Copilot event (sessionStart, sessionEnd, userPromptSubmitted,
// postToolUse, errorOccurred and the rest) cannot block in Copilot's
// contract and ignores them. The answer is never an allow decision.
func failInvalidManagedCopilotBinding(opts Options, sp spec) int {
	reason := invalidManagedCopilotBindingReason
	return refuseInvalidCopilotBinding(opts, sp, "managed "+sp.subject, reason,
		"DefenseClaw blocked this Copilot call: its DefenseClaw hook is registered without a Copilot event DefenseClaw reviewed. "+
			"Ask your administrator to run ensure, which rewrites the DefenseClaw policy hook. ("+reason+")")
}

// failInvalidPerUserCopilotBinding answers a per-user Copilot CLI hook in fail
// mode closed whose command binds no reviewed Copilot event like
// failInvalidManagedCopilotBinding, with the per-user next step, as
// copilot-hook.sh does on Linux and macOS.
func failInvalidPerUserCopilotBinding(opts Options, sp spec) int {
	return refuseInvalidCopilotBinding(opts, sp, sp.subject, "missing or unsupported Copilot hook event binding",
		"DefenseClaw blocked this tool call: its DefenseClaw hook is registered without a Copilot event DefenseClaw reviewed. "+
			"Run `defenseclaw setup copilot` to register it again.")
}

// unboundAntigravityBindingReason is the hook-failure reason of an Antigravity
// hook whose registered command binds no reviewed event.
const unboundAntigravityBindingReason = "missing or unsupported Antigravity hook event binding"

// refuseClosedUnboundHook refuses a Copilot CLI or Antigravity hook that
// fails closed (a standalone managed hook, or a per-user hook in fail mode
// closed or strict availability) when its registered command binds no
// reviewed event. Neither agent names the event in its hook input, so such a
// hook would otherwise answer every failure as an event that cannot block.
// Copilot gets both of its denies (refuseInvalidCopilotBinding). Antigravity
// reads the same decision field on Stop, so it gets PreToolUse's deny for
// any input that may be a tool call; only an input that is clearly another
// event (antigravityNonToolInput) keeps the neutral answer. Secure Client
// hooks and hooks in fail mode open are not handled here.
func refuseClosedUnboundHook(opts *Options, sp spec, failMode string) (int, bool) {
	// A registration that lost its event is a broken install, never a
	// gateway outage: outside Secure Client it is refused, except a per-user
	// Antigravity call in a tier that opens it (perUserUnboundAntigravityOpen).
	if opts.SecureClient {
		return 0, false
	}
	switch {
	case sp.connector == "copilot" && !validCopilotEventForOptions(*opts):
		if managedNativeDecision(*opts) {
			return failInvalidManagedCopilotBinding(*opts, sp), true
		}
		closed := *opts
		closed.FailMode = "closed"
		if perUserCopilotFailsClosed(closed, sp) {
			return failInvalidPerUserCopilotBinding(closed, sp), true
		}
	case sp.connector == "antigravity" && !validAntigravityEvent(opts.Event):
		// Read the input here, then hand the same bytes to the rest of Run.
		data, err := io.ReadAll(io.LimitReader(opts.Stdin, opts.MaxBody+1))
		opts.Stdin = io.MultiReader(bytes.NewReader(data), opts.Stdin)
		if err == nil && antigravityNonToolInput(data, int64(len(data)) > opts.MaxBody) {
			return 0, false
		}
		if perUserUnboundAntigravityOpen(*opts) {
			// Balanced defaults (GAP-1321): in the default and permissive
			// tiers, where this account's config opens an outage, the call
			// runs with a warning and an audit entry, as antigravity-hook.sh
			// does. The gateway requires the event, so it is not asked.
			opts.FailMode = "open"
			logHookFailure(*opts, sp, unboundAntigravityBindingReason, "response", "open", false)
			fmt.Fprintln(opts.Stderr, "defenseclaw: DefenseClaw is not checking this Antigravity tool call: its hook is "+
				"registered without an Antigravity event DefenseClaw reviewed, so the call runs unchecked (fail mode open). "+
				"Run `defenseclaw setup antigravity` to register it again.")
			fmt.Fprintln(opts.Stdout, `{"decision":"allow","reason":`+mustJSONString(unboundAntigravityOpenText)+`}`)
			return 0, true
		}
		text := "DefenseClaw blocked this tool call: its DefenseClaw hook is registered without an Antigravity event DefenseClaw reviewed. " +
			"Run `defenseclaw setup antigravity` to register it again."
		if opts.ManagedEnterprise {
			text = "DefenseClaw blocked this tool call: its DefenseClaw hook is registered without an Antigravity event DefenseClaw reviewed. " +
				"Ask your administrator to run ensure, which rewrites the DefenseClaw hooks."
		}
		opts.FailMode = "closed"
		logHookFailure(*opts, sp, unboundAntigravityBindingReason, "response", "closed", true)
		fmt.Fprintf(opts.Stderr, "defenseclaw: blocking %s (fail mode closed): %s (event %q)\n",
			sp.subject, unboundAntigravityBindingReason, strings.TrimSpace(opts.Event))
		fmt.Fprintln(opts.Stdout, `{"decision":"deny","reason":`+mustJSONString(text)+`}`)
		return 0, true
	}
	return 0, false
}

// unboundAntigravityOpenText is the reason of the allow a per-user
// Antigravity hook gives a registration that lost its event when this
// account's tier opens it (perUserUnboundAntigravityOpen).
const unboundAntigravityOpenText = "DefenseClaw did not check this tool call: its DefenseClaw hook is registered without " +
	"an Antigravity event DefenseClaw reviewed. Run `defenseclaw setup antigravity` to register it again."

// perUserUnboundAntigravityOpen reports a per-user Antigravity hook (not
// managed, not Secure Client) whose registration lost its event, outside
// strict availability and this account's install window, whose config on
// disk gives Antigravity the open outage mode now (the default and
// permissive tiers). Such a call is allowed with a warning; strict,
// a closed tier and managed hooks deny it (refuseClosedUnboundHook).
func perUserUnboundAntigravityOpen(opts Options) bool {
	if opts.ManagedEnterprise || opts.ManagedUnixSocket != "" || opts.SecureClient || opts.StrictAvailability ||
		opts.OutageFailModeNow == nil || perUserInstallWindow(opts) {
		return false
	}
	return normalizeFailMode(opts.OutageFailModeNow()) == "open"
}

// antigravityNonToolInput reports an Antigravity hook input that is clearly
// not a tool call: a JSON object with a field of PreInvocation,
// PostInvocation or Stop and no tool field (toolCall, tool_call, stepIdx).
// Anything else (a missing or malformed toolCall, input that is not JSON or
// over the cap) may be a tool call. Antigravity's other events carry
// counters and short text only.
func antigravityNonToolInput(data []byte, overflow bool) bool {
	if overflow {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return false
	}
	for _, key := range []string{"toolCall", "tool_call", "stepIdx"} {
		if _, ok := fields[key]; ok {
			return false
		}
	}
	for _, key := range []string{"invocationNum", "initialNumSteps", "executionNum", "terminationReason", "fullyIdle"} {
		if _, ok := fields[key]; ok {
			return true
		}
	}
	return false
}

// refuseInvalidCopilotBinding writes both of Copilot's denies with text and
// logs the refusal closed: loggedFailMode counts a Copilot event it does not
// know as one that cannot block.
func refuseInvalidCopilotBinding(opts Options, sp spec, subject, reason, text string) int {
	opts.FailMode = "closed"
	logged := sp
	logged.failOpenOnly = false
	logHookFailure(opts, logged, reason, "response", "closed", true)
	message := mustJSONString(text)
	fmt.Fprintf(opts.Stderr, "defenseclaw: blocking %s (fail mode closed): %s (event %q)\n", subject, reason, strings.TrimSpace(opts.Event))
	fmt.Fprintln(opts.Stdout, `{"permissionDecision":"deny","permissionDecisionReason":`+message+`,"behavior":"deny","message":`+message+`}`)
	return 0
}

// copilotFailClosed denies a Copilot tool call when DefenseClaw itself cannot
// decide. Copilot has no fail-closed hook contract (its own timeouts and
// non-JSON errors allow), but it honors its native structured deny for
// preToolUse and permissionRequest, so a managed hook and a per-user hook in
// fail mode closed (perUserCopilotFailClosed) use it. layer is the failure
// layer (transport, response, oversized, policy) the per-user text names.
// Other events cannot block and keep the fail-open result.
//
// The same transport failure paths give a Hermes tool call that fails closed
// its block (hermesFailClosed): Hermes too has no fail-closed hook contract
// and blocks only through its native directive.
func copilotFailClosed(opts Options, sp spec, layer, reason string) (int, bool) {
	if sp.connector == "hermes" {
		return hermesFailClosed(opts, sp, "transport", reason)
	}
	if sp.connector != "copilot" {
		return 0, false
	}
	if !opts.ManagedEnterprise {
		return perUserCopilotFailClosed(opts, sp, layer, reason)
	}
	text := managedCopilotDenyMessage(reason)
	if reason == managedUIDUnregisteredReason {
		text = "DefenseClaw: " + unixUnenrolledAccountExplanation
	}
	if install := managedInstallWindowText(opts, "transport", reason); install != "" {
		text = install
	} else if reason == managedGatewayNotRunningReason || reason == managedGatewayPortHeldReason ||
		reason == managedGatewayRestartingReason {
		// Say the service is stopped and who starts it, that it is
		// restarting, or that another program holds its port
		// (managedPeerFailureReason, the foreign-hook guard).
		text = managedStandaloneFailClosedText(opts.Event, "transport", reason)
	}
	message := mustJSONString(text)
	var body string
	// Exact reviewed event names only: an unreviewed spelling never reaches
	// the gateway and never synthesizes enforcement.
	switch opts.Event {
	case "preToolUse":
		body = `{"permissionDecision":"deny","permissionDecisionReason":` + message + `}`
	case "permissionRequest":
		body = `{"behavior":"deny","message":` + message + `}`
	default:
		if copilotCLIPromptEvent(opts, sp) {
			body = copilotFailedPromptReplacement(text)
			break
		}
		if sp.dialect != copilotVSCodeLocalSurface {
			return 0, false
		}
		if body = copilotVSCodeLocalOutput(opts.Event, "block", text); body == "" {
			return 0, false
		}
	}
	if !quietManagedFailureStderr(opts) {
		// Copilot shows only the structured reason; a Secure Client hook
		// keeps even this log line off stderr (writeFailureDiagnostic).
		fmt.Fprintf(opts.Stderr, "defenseclaw: blocking managed %s (fail mode closed): %s\n", sp.subject, reason)
	}
	fmt.Fprintln(opts.Stdout, body)
	return 0, true
}

// perUserCopilotFailsClosed reports a per-user Copilot CLI hook that fails
// closed: its fail mode is not explicitly open, or strict availability is on.
// The VS Code Local surface has a fail-closed contract of its own.
func perUserCopilotFailsClosed(opts Options, sp spec) bool {
	return sp.connector == "copilot" && !opts.ManagedEnterprise && sp.dialect != copilotVSCodeLocalSurface &&
		(opts.StrictAvailability || normalizeFailMode(opts.FailMode) == "closed")
}

// perUserCopilotFailClosed denies a per-user Copilot CLI tool call or
// permission request that DefenseClaw could not check, in fail mode closed,
// with Copilot's native deny and a text that says why and what to do
// (perUserFailClosedText), as copilot-hook.sh does on Linux and macOS.
// handled is false for every other invocation.
func perUserCopilotFailClosed(opts Options, sp spec, layer, reason string) (int, bool) {
	if !perUserCopilotFailsClosed(opts, sp) {
		return 0, false
	}
	text := perUserFailClosedText(opts, layer, reason)
	message := mustJSONString(text)
	var body string
	switch {
	case opts.Event == "preToolUse":
		body = `{"permissionDecision":"deny","permissionDecisionReason":` + message + `}`
	case opts.Event == "permissionRequest":
		body = `{"behavior":"deny","message":` + message + `}`
	case copilotCLIPromptEvent(opts, sp):
		body = copilotFailedPromptReplacement(text)
	default:
		return 0, false
	}
	fmt.Fprintf(opts.Stderr, "defenseclaw: blocking %s (fail mode closed): %s\n", sp.subject, reason)
	fmt.Fprintln(opts.Stdout, body)
	return 0, true
}

// ForeignHookBlockedReasonPrefix starts the enterprise foreign-hook guard's
// denial reason (internal/enterprisepolicy.EvaluateForeignHooks). That reason
// names the unapproved hook file, its digest and the allowlist key and holds
// no secret.
const ForeignHookBlockedReasonPrefix = "enterprise_foreign_hook_blocked:"

// failForeignHookBlocked delivers the enterprise foreign-hook guard's
// denial as the connector's native block with the guard's reason as the
// message, so the user sees which file to remove and which allowlist key an
// administrator would use. Only the standalone guard sets this reason; the
// gateway's surface refusal (SurfaceUnverifiedReason) is delivered the
// same way. A
// stop or session-end event (NeutralLifecycleEvent) gets the connector's
// neutral allow instead, because a block there would keep the agent running;
// the block is still logged. Every other event gets a block. Commands that do
// not bind their event (the Cursor, Claude Code and Devin hooks) take it from
// the payload, as their gateway path does; an event the payload does not
// name unambiguously is blocked.
func failForeignHookBlocked(opts Options, sp spec, reason string) int {
	switch sp.connector {
	case "codex", "copilot", "antigravity":
		// These commands bind the reviewed event out of band.
	default:
		if strings.TrimSpace(opts.Event) == "" {
			if payload, overflow, err := readCapped(opts.Stdin, opts.MaxBody); err == nil && !overflow {
				opts.Event = resolveHookEvent("", payload)
			}
		}
	}
	if NeutralLifecycleEvent(sp.connector, opts.Event) {
		logDeliberateAllow(opts, sp, reason, "policy")
		fmt.Fprintf(opts.Stderr, "defenseclaw: not blocking the %s %s event (a block would keep the agent running); tool calls stay blocked: %s\n", sp.errLabel, strings.TrimSpace(opts.Event), reason)
		return emitHookResult(opts, sp, sp.openAllow)
	}
	if foreignHookCursorOpenEvent(sp.connector, opts.Event) {
		// Cursor has no block response for these events, and the generic
		// exit-2 block on the first start in a folder left cursor-agent on
		// "Trusting workspace..." with no message (GAP-1257). The session
		// block is already recorded, so the first prompt or tool call gets
		// the block and its reason.
		logDeliberateAllow(opts, sp, reason, "policy")
		fmt.Fprintf(opts.Stderr, "defenseclaw: not blocking the %s %s event (Cursor cannot show a block there); prompts and tool calls in this session stay blocked: %s\n", sp.errLabel, strings.TrimSpace(opts.Event), reason)
		return emitHookResult(opts, sp, sp.openAllow)
	}
	logHookFailure(opts, sp, reason, "policy", "closed", true)
	if code, handled := copilotFailClosed(opts, sp, "policy", reason); handled {
		return code
	}
	fmt.Fprintf(opts.Stderr, "defenseclaw: blocking %s: %s\n", sp.subject, reason)
	message := mustJSONString(reason)
	switch sp.connector {
	case "codex":
		return emitCodexBlock(opts, reason)
	case "cursor":
		fmt.Fprintln(opts.Stdout, cursorClosedOutput(opts, reason))
		return sp.unreachableStrict.exit
	case "antigravity":
		if strings.TrimSpace(opts.Event) == "PreToolUse" {
			fmt.Fprintln(opts.Stdout, `{"decision":"deny","reason":`+message+`}`)
			return 0
		}
	case "devin":
		fmt.Fprintln(opts.Stdout, devinBlockText(reason))
		return sp.unreachableStrict.exit
	case "opencode":
		fmt.Fprintln(opts.Stdout, openCodeDenyBody(reason))
		return sp.unreachableStrict.exit
	}
	if sp.failOpenOnly {
		return emitHookResult(opts, sp, sp.openAllow)
	}
	// Claude Code shows stderr on its exit-2 block; the rest keep their
	// strict failure response.
	return emitHookResult(opts, sp, sp.unreachableStrict)
}

// foreignHookCursorOpenEvent reports Cursor's workspaceOpen and sessionStart,
// which run while cursor-agent opens and trusts a folder.
func foreignHookCursorOpenEvent(connector, event string) bool {
	if connector != "cursor" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(event)) {
	case "workspaceopen", "sessionstart":
		return true
	}
	return false
}

// failClosedStopEvent reports a stop or session-end event
// (NeutralLifecycleEvent) of a hook that is about to fail closed. Failing
// such an event closed denies nothing; it keeps the agent running (Codex,
// Claude Code, Devin and Copilot continue the turn when a stop hook blocks,
// Cursor submits the block as the next prompt), and every later turn fails
// closed and stops again, so the agent loops on model turns until
// DefenseClaw is back (#1140). Every fail-closed reason (gateway unreachable
// or unverified, missing token, hook socket or home, invalid runtime,
// unenrolled account, oversized payload, unusable response) therefore gives
// these events the connector's neutral allow, as the foreign-hook guard
// does, on the per-user hooks and on the Unix and Windows standalone
// managed hooks. Tool, prompt and session-start events still fail closed.
// The Secure Client profile keeps its results. The shell hooks apply the
// same rule (defenseclaw_failed_stop_event in _hardening.sh).
func failClosedStopEvent(opts Options, sp spec) bool {
	if opts.SecureClient || secureClientHook(opts) {
		return false
	}
	return NeutralLifecycleEvent(sp.connector, opts.Event)
}

// logDeliberateAllow records a failure that a reviewed rule answers with the
// connector's neutral allow (a stop/session-end event, or a Cursor event with
// no block response). The generic "inspection bypassed" warning is left out:
// the caller prints its own explanation, which is the first line the agent
// shows. Managed OpenCode background events have a diagnostic outcome.
func logDeliberateAllow(opts Options, sp spec, reason, category string) {
	quiet := opts
	quiet.Stderr = io.Discard
	logHookFailure(quiet, sp, reason, category, "open", false)
}

// allowFailClosedStop answers a stop event that would have failed closed
// with the connector's neutral allow; the failure is still logged, with the
// fail mode it got.
func allowFailClosedStop(opts Options, sp spec, reason, category string) int {
	logDeliberateAllow(opts, sp, reason, category)
	fmt.Fprintf(opts.Stderr,
		"DefenseClaw is not blocking the %s event, because a block there would keep the agent running; prompts and tool calls stay blocked until DefenseClaw is available. (%s)\n",
		strings.TrimSpace(opts.Event), reason)
	return emitHookResult(opts, sp, sp.openAllow)
}

// managedStandaloneHook reports a Unix standalone managed hook. Per-user
// hooks, the Secure Client profile and Windows never set ManagedStandalone.
func managedStandaloneHook(opts Options) bool {
	return opts.ManagedEnterprise && opts.ManagedStandalone
}

// managedPlainFailClosed reports a managed hook whose fail-closed result
// uses the plain text of managedStandaloneFailClosedText: the Unix
// standalone hook and the Windows standalone hook (ExplainUnenrolledAccount;
// Copilot keeps its own denial). Secure Client keeps its text.
func managedPlainFailClosed(opts Options, sp spec) bool {
	if managedStandaloneHook(opts) {
		return true
	}
	return opts.ManagedEnterprise && opts.ExplainUnenrolledAccount && sp.connector != "copilot"
}

// ManagedEnrollmentGap reports a managed runtime failure reason that says
// the account is not enrolled yet: absent from the protected target set, or
// registered with no runtime the Guardian has published. Both come from
// machine-side state, never from the account's own files.
func ManagedEnrollmentGap(reason string) bool {
	return reason == managedSIDUnregisteredReason || reason == managedEnrollmentPendingReason
}

// ManagedRuntimeDriftReason is enterprisehooks'
// WindowsManagedRuntimeDriftReason: runtime state that drifted (permissions,
// size, a stale selector or generation, a short-path invocation, a Cursor
// adapter mode, a busy lock) without any integrity finding.
const ManagedRuntimeDriftReason = "enterprise_managed_runtime_drift"

// managedRuntimeFailureMode is the fail mode of a managed runtime failure.
// A Secure Client hook is open for every runtime failure (an account not
// enrolled yet, drifted state, a missing or invalid runtime): it never fails
// closed (secureClientFailsOpen). Every failure outside Secure Client fails
// closed.
func managedRuntimeFailureMode(opts Options, _ string) string {
	if secureClientFailsOpen(opts) {
		return "open"
	}
	return "closed"
}

// managedPeerFailMode is the fail mode of a managed peer-verification
// failure. A Secure Client hook is open for every peer failure
// (secureClientFailsOpen): its hooks never fail closed, and nothing was sent
// to the port. A standalone hook (managedNativeDecision) whose gateway
// service is proven not running follows the administrator's fail mode (owner
// decision 2026-10-20); every other peer failure (another owner of the
// gateway port, an owner that stayed unconfirmed, an unreadable service, a
// refused connection to an existing socket, a peer that failed the
// structural checks) fails closed.
func managedPeerFailMode(opts Options, failMode string, err error) string {
	if secureClientFailsOpen(opts) {
		return "open"
	}
	if errors.Is(err, errManagedGatewayPortHeld) {
		return "closed"
	}
	if errors.Is(err, errManagedGatewayNotRunning) && managedNativeDecision(opts) {
		return failMode
	}
	return "closed"
}

// ManagedOutageFailsOpen reports whether err, from a gateway contact a
// managed hook makes before its hook request (the foreign-hook guard's
// session exchange), is an outage that the hook's open fail mode lets
// through (GAP-0346). It holds only for a standalone hook outside Secure
// Client (managedNativeDecision) whose administrator chose open for the
// connector (opts.FailMode, which the managed runtime sets), without strict
// availability or a runtime failure, and only when err proves the gateway
// service is not running. Every other error (a peer
// DefenseClaw cannot verify, another program on the gateway port, an
// unusable answer), any failure after an HTTP error reply
// (Options.answeredErrorStatus) and every
// closed or unset mode keep the refusal.
// A lifecycle transition (managedLifecycleActive) keeps it too: an install,
// upgrade, repair or lifecycle restart is not an outage (GAP-0993, GAP-1074,
// GAP-1075).
func ManagedOutageFailsOpen(opts Options, err error) bool {
	if err == nil || !managedNativeDecision(opts) || opts.StrictAvailability || opts.answeredErrorStatus != 0 ||
		strings.TrimSpace(opts.ManagedRuntimeFailure) != "" || normalizeFailMode(opts.FailMode) != "open" {
		return false
	}
	if errors.Is(err, errManagedGatewayPortHeld) || errors.Is(err, errAnswerBudgetSpentLocally) {
		return false
	}
	// Only a proven stopped service is an outage; a restart or a missing
	// answer keeps the refusal.
	if !errors.Is(err, errManagedGatewayNotRunning) {
		return false
	}
	return !managedLifecycleActive(opts)
}

// managedCopilotOpen reports a managed GitHub Copilot hook whose delivery
// mode is open: an authenticated Secure Client hook (#1163), or a standalone
// hook whose administrator chose open. A proven stopped service may allow
// the call under open; an unanswered or unverified gateway stays closed.
// A closed mode (configured, strict availability, or another program on the
// gateway port) and the enrollment and policy refusals still deny.
func managedCopilotOpen(opts Options, sp spec, failMode string) bool {
	return sp.connector == "copilot" && ((opts.SecureClient && secureClientHook(opts)) || managedNativeDecision(opts)) &&
		!opts.StrictAvailability && normalizeFailMode(failMode) == "open"
}

// managedPeerFailureReason is the hook-failure reason of a managed
// peer-verification failure: every managed hook says when the gateway
// service is proven not running (a stopped Windows service, or a Unix
// standalone socket missing in a trusted directory), and a Secure Client hook
// says when the service's status cannot be read
// (managedGatewayServiceUnreadableReason) or the listener owner stayed
// unconfirmed (managedGatewayPeerUnconfirmedReason); any other
// Secure Client peer failure keeps managedGatewayPeerUnverifiedReason.
func managedPeerFailureReason(opts Options, err error) string {
	if errors.Is(err, errManagedGatewayNotRunning) {
		return managedGatewayNotRunningReason
	}
	if errors.Is(err, errManagedGatewayServiceUnreadable) && opts.SecureClient && secureClientHook(opts) {
		return managedGatewayServiceUnreadableReason
	}
	if errors.Is(err, errManagedGatewayPeerUnconfirmed) && opts.SecureClient && secureClientHook(opts) {
		return managedGatewayPeerUnconfirmedReason
	}
	if managedStandaloneHook(opts) && errors.Is(err, errManagedHookSocketSELinuxDenied) {
		return managedHookSocketSELinuxDeniedReason
	}
	if managedStandaloneHook(opts) && errors.Is(err, errManagedHookSocketDirectoryUntrusted) {
		return managedHookSocketDirectoryUntrustedReason
	}
	if opts.ExplainUnenrolledAccount && errors.Is(err, errManagedGatewayPortHeld) {
		return managedGatewayPortHeldReason
	}
	return managedGatewayPeerUnverifiedReason
}

// ManagedGatewayNotRunningReason is the reason code of a managed hook whose
// gateway service is not running.
const ManagedGatewayNotRunningReason = managedGatewayNotRunningReason

// ErrManagedGatewayNotRunning is wrapped by every managed hook transport
// error that means the gateway service is not running.
var ErrManagedGatewayNotRunning = errManagedGatewayNotRunning

// ErrManagedHookSocketDirectoryUntrusted is wrapped by a Unix standalone
// hook transport error whose hook socket directory is not trusted.
var ErrManagedHookSocketDirectoryUntrusted = errManagedHookSocketDirectoryUntrusted

// ManagedGatewayNotRunning reports an error from a managed hook transport
// (ExchangeForeignHookSession included) that means the gateway service is
// not running: a stopped Windows service, or a missing or refusing Unix hook
// socket.
func ManagedGatewayNotRunning(err error) bool {
	return errors.Is(err, errManagedGatewayNotRunning)
}

// ManagedHookSocketDirectoryUntrustedReason is the reason of a Unix
// standalone managed hook whose hook socket directory is not trusted.
const ManagedHookSocketDirectoryUntrustedReason = managedHookSocketDirectoryUntrustedReason

// ManagedHookSocketDirectoryUntrusted reports a managed hook transport error
// (ExchangeForeignHookSession included) whose cause is a hook socket
// directory not owned by root or the gateway account, or writable by others.
func ManagedHookSocketDirectoryUntrusted(err error) bool {
	return errors.Is(err, errManagedHookSocketDirectoryUntrusted)
}

// ManagedGatewayPortHeldReason is the reason code of a Windows standalone
// managed hook that found another process on the gateway API port.
const ManagedGatewayPortHeldReason = managedGatewayPortHeldReason

// ManagedGatewayPortHeld reports a managed hook transport error that means
// another process holds the gateway API port while the service runs.
func ManagedGatewayPortHeld(err error) bool {
	return errors.Is(err, errManagedGatewayPortHeld)
}

// ManagedTransportFailureText is the plain text of a standalone hook that
// failed closed because its gateway is stopped or its port is held, for a
// caller that shows the guard's reason as is (the OpenCode plugin); ok is
// false for any other reason.
func ManagedTransportFailureText(event, reason string) (string, bool) {
	if reason != managedGatewayNotRunningReason && reason != managedGatewayPortHeldReason &&
		reason != managedGatewayRestartingReason && reason != managedGatewayNoAnswerReason &&
		reason != managedHookSocketDirectoryUntrustedReason {
		return "", false
	}
	return managedStandaloneFailClosedText(event, "transport", reason), true
}

// failManagedStandaloneClosed delivers a Unix standalone managed hook's
// fail-closed result with the plain text of managedStandaloneFailClosedText:
// on stderr (the block message Claude Code shows) and as the reason in the
// connector's native block body where it has one. The exit codes are the
// connector's usual fail-closed ones.
func failManagedStandaloneClosed(opts Options, sp spec, result failResult, layer, reason string) int {
	text := managedFailClosedText(opts, layer, reason)
	if sp.connector == "claudecode" {
		return emitManagedClaudeBlock(opts, text)
	}
	fmt.Fprintln(opts.Stderr, text)
	switch sp.connector {
	case "codex":
		if result.exit == 0 {
			return emit(opts.Stdout, result)
		}
		return emitCodexBlock(opts, text)
	case "cursor":
		fmt.Fprintln(opts.Stdout, cursorClosedOutput(opts, text))
		return cursorClosedExit(opts, result.exit)
	case "devin":
		fmt.Fprintln(opts.Stdout, devinBlockText(text))
		return result.exit
	case "opencode":
		fmt.Fprintln(opts.Stdout, openCodeDenyBody(text))
		return result.exit
	case "antigravity":
		if strings.TrimSpace(opts.Event) == "PreToolUse" {
			fmt.Fprintln(opts.Stdout, `{"decision":"deny","reason":`+mustJSONString(text)+`}`)
			return 0
		}
		return emitHookResult(opts, sp, result)
	}
	return emitHookResult(opts, sp, result)
}

// emitPerUserClaudeGatewayDown delivers perUserGatewayDownText to Claude
// Code. Claude Code shows a failed hook's stderr after the hook's whole
// command line, and on Windows that line is the cmd.exe launcher guard with
// its own "launcher is missing" sentence, so the user read reinstall advice
// for a launcher that exists (rel-1-0-2 GAP-0486). A prompt or tool call
// gets the structured block of a policy verdict, and a session start (which
// cannot be blocked) a systemMessage, so only the text shows. A session end
// or subagent start cannot be blocked either and has nothing to show: it
// exits 0 with no output (as Codex's do, emitCodexBlock), so Claude Code
// does not print that hook's command line after the prompt's block
// (rel-1-0-3 GAP-0203). The failure is in hook-failures.jsonl.
func emitPerUserClaudeGatewayDown(opts Options, text string) int {
	switch strings.TrimSpace(opts.Event) {
	case "SessionStart":
		fmt.Fprintln(opts.Stdout, `{"systemMessage":`+mustJSONString(text)+`}`)
		return 0
	case "SessionEnd", "SubagentStart":
		return 0
	}
	return emitManagedClaudeBlock(opts, text)
}

// emitManagedClaudeBlock uses the same structured block shapes as a gateway
// policy verdict, so Claude Code shows the reason without a hook-command
// prefix (managed hooks, and per-user hooks whose gateway is down).
func emitManagedClaudeBlock(opts Options, reason string) int {
	encoded := mustJSONString(reason)
	switch opts.Event {
	case "UserPromptSubmit", "UserPromptExpansion":
		fmt.Fprintf(opts.Stdout, "{\"decision\":\"block\",\"reason\":%s}\n", encoded)
	case "PreToolUse":
		fmt.Fprintf(opts.Stdout, "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":%s}}\n", encoded)
	case "PostToolUse", "PostToolUseFailure", "PostToolBatch":
		if !opts.eventBound {
			// The event came from the payload, where a duplicated key can
			// name another event than the one Claude Code runs: only exit 2
			// blocks every event.
			fmt.Fprintln(opts.Stderr, reason)
			return blockExit
		}
		// The block a policy verdict gives these events. An exit-2 block
		// made Claude Code print the whole registered command before the
		// reason: on Windows the cmd.exe hook-guard line with its paths
		// (GAP-1107). The reason reaches the model; the user sees only
		// systemMessage (GAP-0605).
		fmt.Fprintf(opts.Stdout, "{\"decision\":\"block\",\"reason\":%s,\"systemMessage\":%s}\n", encoded, encoded)
	default:
		fmt.Fprintln(opts.Stderr, reason)
		return blockExit
	}
	return 0
}

// managedFailClosedText is the fail-closed text of a managed hook:
// managedInstallWindowText while the enterprise lifecycle holds the
// gateway, else managedStandaloneFailClosedText.
func managedFailClosedText(opts Options, layer, reason string) string {
	if text := managedInstallWindowText(opts, layer, reason); text != "" {
		return text
	}
	return managedStandaloneFailClosedText(opts.Event, layer, reason)
}

// withStandaloneGatewayService is opts with the standalone gateway service
// as the managed gateway service when the call resolved none, as every
// runtime-state or enrollment refusal does (the service name is the compiled-in
// standalone one, never read from user-controlled state).
func withStandaloneGatewayService(opts Options) Options {
	if strings.TrimSpace(opts.ManagedGatewayServiceName) == "" {
		opts.ManagedGatewayServiceName = managed.StandaloneWindowsGatewaySvc
	}
	return opts
}

// managedInstallWindowText is what a managed hook says when the gateway is
// stopped, restarting or silent while an enterprise lifecycle run (a package
// install or upgrade, ensure, repair or rollback: managedLifecycleActive)
// holds it: that DefenseClaw is being installed or upgraded, to try again and,
// if it continues, to have the administrator run the status command (a run
// stopped before it finished leaves the same marker, GAP-0509). It said "the
// gateway is not available" or "is restarting to apply a change", which did
// not name the upgrade (GAP-2173). "" for any other failure: a refusal
// with its own cause (another program on the port, SELinux, a sandboxed
// agent, a missing DefenseClaw folder) keeps its text. The runtime-state
// refusals that say only "not set up correctly"
// (managedLifecycleRuntimeStateReason) name the run too: a Setup or package
// run rewrites that state (the runtime generation, the hook socket, the
// machine registrations) while it holds the gateway, so a call between two
// of its steps read half-written state, not a broken install (GAP-2462,
// GAP-2459). Such a refusal resolved no gateway service, so the Windows
// marker is read on the standalone gateway service.
func managedInstallWindowText(opts Options, layer, reason string) string {
	if layer != "transport" {
		return ""
	}
	if managedLifecycleRuntimeStateReason(reason) {
		opts = withStandaloneGatewayService(opts)
	} else if !managedOutageShapedReason(reason) {
		return ""
	}
	if !managedLifecycleActive(opts) {
		return ""
	}
	// The marker stays after a Setup or package run that was stopped before
	// it finished (a killed Setup leaves the transaction pending and the
	// gateway service disabled), and no run is left to start the gateway
	// again. The hook cannot tell the two apart, so the text does not
	// promise a restart and names the status command, which says whether a
	// run is still going or the transaction needs Setup's recovery
	// (GAP-0509). The outage code goes last, as in the other refusals.
	text := "DefenseClaw blocked this " + hookEventSubject(opts.Event) + ": DefenseClaw is being installed or " +
		"upgraded on this computer, and its gateway is stopped until that run finishes or is recovered. Try again in a moment; " +
		"if this continues, ask your administrator to check DefenseClaw on this computer: `" +
		managedStatusCommand(runtime.GOOS) + "` names what to do."
	if managedLifecycleRuntimeStateReason(reason) {
		// The runtime-state refusal keeps its code in the window too
		// (rel-1-0-3 GAP-0303).
		return text + " (" + reason + ")"
	}
	switch reason {
	case managedGatewayNotRunningReason, managedGatewayRestartingReason, managedGatewayNoAnswerReason:
		text += " (" + reason + ")"
	}
	return text
}

// managedLifecycleRuntimeStateReason reports a managed runtime-state
// refusal that managedStandaloneFailClosedText words "DefenseClaw is not set
// up correctly on this computer": an invalid or missing runtime generation or
// descriptor, a missing hook socket, an untrusted machine-policy summary.
// Refusals with a cause of their own (a missing DefenseClaw folder, a disable
// sentinel) are not.
func managedLifecycleRuntimeStateReason(reason string) bool {
	switch reason {
	case managedRuntimeHomeMissingReason, managedRuntimeDisableSentinelReason:
		return false
	}
	return strings.HasPrefix(reason, "enterprise_managed_runtime") ||
		reason == "enterprise_managed_hook_socket_missing" ||
		reason == "enterprise_machine_policy_summary_untrusted"
}

// managedOutageShapedReason reports a transport failure reason that a
// stopped, restarting or silent gateway gives: the managed outage codes, and
// the plain transport errors (no enterprise_ code) that
// managedStandaloneFailClosedText calls "not available". A refusal with its
// own cause (an unregistered account, another program on the port, SELinux,
// a sandboxed agent, a missing DefenseClaw folder, a bad hook input) is not.
func managedOutageShapedReason(reason string) bool {
	switch reason {
	case managedGatewayNotRunningReason, managedGatewayRestartingReason, managedGatewayNoAnswerReason,
		managedGatewayPeerUnverifiedReason:
		return true
	case MalformedHookPayloadReason, managedHermesEventConflictReason, missingNativeAskReason,
		unboundAntigravityBindingReason:
		return false
	}
	return reason != "" && !strings.HasPrefix(reason, "enterprise_")
}

// managedStandaloneFailClosedText is what a standalone managed hook (Unix or
// Windows, managedPlainFailClosed) says when it fails closed: that DefenseClaw blocked the prompt or tool
// call, why in plain words and what to do, e.g. "DefenseClaw blocked this
// prompt: the DefenseClaw gateway is not available. Try again in a moment;
// if this continues, contact your administrator." A documented refusal code
// goes last in parentheses (troubleshooting.mdx); any other internal reason
// goes to the hook-failure log only (GAP-0554).
func managedStandaloneFailClosedText(event, layer, reason string) string {
	var cause, advice, code string
	switch {
	case layer == "oversized":
		cause, advice = "it is too large for DefenseClaw to inspect", "Make it smaller and try again."
	case layer == "input":
		cause, advice = "its hook input names two different events, so DefenseClaw cannot tell what to check",
			"Try again; if this continues, contact your administrator."
	case reason == auditUnavailableReason:
		// As the gateway's own audit-failure answer says it (agent_hook.go
		// hookAuditFailureResponse), with what the administrator checks
		// (rel-1-0-6 GAP-0174).
		cause, advice = "DefenseClaw could not write the call's audit record (the disk that holds its audit log may be full)",
			"Try again later; if this continues, ask your administrator to check DefenseClaw on this computer: `"+
				managedStatusCommand(runtime.GOOS)+"` names what to do."
	case layer == "response":
		cause, advice = "the DefenseClaw gateway returned an answer DefenseClaw could not use",
			"Try again; if this continues, contact your administrator."
	case reason == managedGatewayNotRunningReason:
		cause, advice = "the DefenseClaw gateway service is not running on this computer",
			// The service is also stopped while a lifecycle transaction is
			// pending, which starting it does not fix (GAP-0509).
			"Try again in a moment; if this continues, ask your administrator to check DefenseClaw on this computer: `"+
				managedStatusCommand(runtime.GOOS)+"` names what to do."
		// The documented refusal code goes last, as in the shell hooks'
		// text, so an administrator can look it up (GAP-1179).
		code = reason
	case reason == managedGatewayRestartingReason:
		cause, advice = "the DefenseClaw gateway is restarting to apply a change on this computer",
			"Try again in a few seconds; if this continues, contact your administrator."
		code = reason
	case reason == managedGatewayNoAnswerReason || reason == managedGatewayBusyRefusal:
		// The gateway gave no decision within the answer budget (GAP-0155),
		// or kept refusing the call with 429. A stopped or restarting
		// gateway has its own reason above, so this is a gateway that runs
		// and is at capacity (or hung): say capacity, not policy, and where
		// the load shows (owner decision on H1, S8 DESIGN 18).
		cause, advice = "DefenseClaw on this computer is at capacity or not responding, so it could not finish checking this "+
			hookEventSubject(event)+" in time. This is not a policy decision",
			"Try again in a few seconds; if this keeps happening, ask your administrator to check DefenseClaw on this computer: `"+
				managedStatusCommand(runtime.GOOS)+"` shows the recent hook load."
		code = managedGatewayNoAnswerReason
	case reason == managedCallerOverLimitRefusal:
		// One account sent more hook calls than its own budget allows (a
		// loop, many parallel agents): the gateway kept refusing this call
		// until its answer budget ended. Other accounts are not affected.
		cause, advice = "this account sent more agent hook calls than its DefenseClaw limit allows at once, so DefenseClaw could not check this "+
			hookEventSubject(event)+" in time. This is not a policy decision",
			"Wait a few seconds or run fewer agents or parallel tool calls at once; if this keeps happening, ask your administrator: `"+
				managedStatusCommand(runtime.GOOS)+"` shows the recent hook load."
		code = callerBusyReason
	case reason == managedGatewayPortHeldReason:
		cause, advice = "another program is using the DefenseClaw gateway's port on this computer, so DefenseClaw cannot check it",
			"Ask your administrator to check DefenseClaw on this computer: `"+managedStatusCommand(runtime.GOOS)+"` names the program."
		code = reason
	case reason == ManagedUserNamespaceReason:
		// The setup is fine; the agent's process is the problem (GAP-0923).
		cause, advice = "this agent runs in a private user namespace (for example one started with unshare or a sandbox tool), where DefenseClaw cannot check it or reach its hook socket",
			"Start the agent from your normal login session; if this continues, contact your administrator."
	case reason == ManagedTracedProcessReason:
		cause, advice = "this agent's hook is being traced, so another process may change the policy paths it reads",
			"Start the agent without a tracer; if this continues, contact your administrator."
	case reason == ManagedProcessContextUnknownReason:
		cause, advice = "DefenseClaw cannot verify this agent's Linux process context and managed policy view",
			"Start the agent from your normal login session; if this continues, contact your administrator."
	case reason == managedHookSocketDirectoryUntrustedReason:
		// The words of the managed shell hooks for the same check (GAP-0715,
		// GAP-2405); the gateway may well be running. Like every other
		// peer failure of the native hook, the internal peer reason code
		// is not shown.
		cause, advice = "the DefenseClaw hook socket directory is not owned by root or the gateway account, so DefenseClaw cannot trust the gateway it would reach",
			"Ask your administrator to run `"+managedRepairCommand(runtime.GOOS)+"`."
	case reason == managedHookSocketSELinuxDeniedReason:
		cause, advice = "SELinux does not let your account reach the DefenseClaw gateway on this computer",
			"Ask your administrator to run `enterprise linux repair`, which loads the DefenseClaw SELinux module that SELinux-confined accounts need."
	case reason == managedRuntimeHomeMissingReason:
		// It said only "not set up correctly" (GAP-0759); the guardian
		// normally puts the folder back on its own.
		cause, advice = "your DefenseClaw folder (.defenseclaw in your user profile) is missing",
			"DefenseClaw normally puts it back on its own; try again in a minute. If this continues, contact your administrator."
		code = reason
	case strings.HasPrefix(reason, "enterprise_managed_runtime") ||
		reason == "enterprise_managed_hook_socket_missing" ||
		reason == "enterprise_machine_policy_summary_untrusted":
		cause, advice = "DefenseClaw is not set up correctly on this computer", "Contact your administrator."
		// The documented code goes last, so an administrator can look it
		// up and a sampler can count the refusal by its cause (a missing
		// runtime descriptor during an uninstall and reinstall said only
		// "not set up correctly", rel-1-0-3 GAP-0303).
		code = reason
	default:
		cause, advice = "the DefenseClaw gateway is not available",
			"Try again in a moment; if this continues, contact your administrator."
	}
	text := "DefenseClaw blocked this " + hookEventSubject(event) + ": " + cause + ". " + advice
	if code != "" {
		text += " (" + code + ")"
	}
	return text
}

// managedStatusCommand is the lifecycle status command of the platform the
// hook runs on, which the block text of a stopped gateway names: a Linux
// developer was told to run `enterprise windows status` (GAP-1179).
func managedStatusCommand(goos string) string {
	switch goos {
	case "windows":
		return "enterprise windows status"
	case "darwin":
		return "enterprise macos status"
	}
	return "enterprise linux status"
}

// managedRepairCommand is the lifecycle repair command of the platform the
// hook runs on.
func managedRepairCommand(goos string) string {
	return strings.TrimSuffix(managedStatusCommand(goos), " status") + " repair"
}

// hookEventSubject names what an agent hook event carries, in the words a
// user knows: a prompt, a tool call or a tool result.
func hookEventSubject(event string) string {
	event = strings.TrimSpace(event)
	switch strings.ToLower(event) {
	case "userpromptsubmit", "beforesubmitprompt", "userpromptsubmitted", "userprompttransformed":
		return "prompt"
	case "pretooluse", "permissionrequest", "beforeshellexecution", "beforemcpexecution",
		"beforereadfile", "beforetabfileread", "tool.execute.before", "pre_tool_call":
		return "tool call"
	case "posttooluse", "posttoolusefailure", "aftershellexecution", "aftermcpexecution",
		"afterfileedit", "tool.execute.after":
		return "tool result"
	case "sessionstart":
		return "session start"
	case "":
		return "request"
	default:
		return event + " event"
	}
}

// resolveManagedStandaloneFailureEvent names the event of a managed
// standalone invocation (Unix, or the Windows standalone binary,
// managedPlainFailClosed) that fails before its payload is read. The Claude
// Code, Cursor and Devin commands do not bind their event, so it comes from
// the payload, as in failForeignHookBlocked; the Codex, Copilot and
// Antigravity commands bind it out of band. Without it a Windows Cursor hook
// whose gateway service was stopped answered {} (Cursor's response for an
// event it cannot name), and Cursor ran the tool call (GAP-1032). Other
// invocations, Secure Client included, are left untouched, so their stdin is
// never read here.
func resolveManagedStandaloneFailureEvent(opts *Options, sp spec) {
	if opts == nil || !opts.ManagedEnterprise || strings.TrimSpace(opts.Event) != "" ||
		(!opts.ManagedStandalone && !opts.ExplainUnenrolledAccount) {
		return
	}
	switch sp.connector {
	case "codex", "copilot", "antigravity":
		return
	}
	if payload, overflow, err := readCapped(opts.Stdin, opts.MaxBody); err == nil && !overflow {
		opts.Event = resolveHookEvent("", payload)
	}
}

// managedCopilotDenyMessage is the text Copilot shows for a managed local
// denial. Copilot surfaces only the structured reason (not stderr), so a
// foreign-hook guard denial carries its own reason and the user learns which
// file to remove; every other local failure keeps the generic text.
func managedCopilotDenyMessage(reason string) string {
	reason = strings.TrimSpace(reason)
	if strings.HasPrefix(reason, ForeignHookBlockedReasonPrefix) {
		return reason
	}
	return "DefenseClaw policy service is unavailable."
}

// emit writes the connector-native failure body (if any) and returns its exit
// code. Hermes failure results are always empty exit-0 allows.
func emit(out io.Writer, r failResult) int {
	if r.body != "" {
		fmt.Fprintln(out, r.body)
	}
	return r.exit
}

// emitHookResult supplies event-specific stdout contracts on local, transport,
// and response fallbacks. Cursor accepts different fields per event and treats
// exit 2 as a generic block. Antigravity only documents structured PreToolUse
// blocking, so its native bridge exits successfully after emitting that body.
func emitHookResult(opts Options, sp spec, result failResult) int {
	if sp.connector == "codex" {
		if result.exit == 0 {
			return emit(opts.Stdout, result)
		}
		reason := failedClosed
		if strings.Contains(result.body, tooLarge) {
			reason = tooLarge
		}
		return emitCodexBlock(opts, reason)
	}
	if sp.connector == "cursor" {
		if result.closed || result.exit != 0 {
			fmt.Fprintln(opts.Stdout, cursorClosedOutput(opts, result.body))
		} else {
			fmt.Fprintln(opts.Stdout, cursorFallbackOutput(opts.Event, false, result.body))
		}
		if result.closed || result.exit != 0 {
			return cursorClosedExit(opts, result.exit)
		}
		return result.exit
	}
	if sp.dialect == copilotVSCodeLocalSurface {
		return emitCopilotVSCodeLocalResult(opts, sp, result)
	}
	if sp.connector != "antigravity" {
		return emit(opts.Stdout, result)
	}
	closed := result.closed || result.exit != 0
	var body string
	switch strings.TrimSpace(opts.Event) {
	case "PreToolUse":
		if closed {
			body = `{"decision":"deny","reason":"DefenseClaw policy service is unavailable."}`
		} else {
			body = `{"decision":"allow"}`
		}
	case "Stop":
		body = `{"decision":"allow"}`
	default:
		body = `{}`
	}
	fmt.Fprintln(opts.Stdout, body)
	return 0
}

func codexEventCanControl(contractID, event string) bool {
	switch strings.TrimSpace(event) {
	case "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "Stop":
		// These controls predate the protected contract flag. Preserve exact
		// failure behavior for upgraded legacy registrations whose command has
		// not yet been reconciled.
		return true
	case "SessionStart", "SubagentStop", "PreCompact", "PostCompact":
		return contractID == "codex-hooks-v3" ||
			contractID == "codex-hooks-v3-generic" ||
			contractID == "codex-hooks-v4"
	default:
		return false
	}
}

// emitCodexBlock translates local fail-closed and missing structured gateway
// responses into the exact event-specific Codex control schema. Structured
// stdout exits successfully because current Codex treats a non-zero
// UserPromptSubmit status as hook failure rather than a policy decision.
func emitCodexBlock(opts Options, reason string) int {
	if !codexEventCanControl(opts.HookContractID, opts.Event) {
		switch strings.TrimSpace(opts.Event) {
		case "SessionEnd", "SubagentStart":
			return 0
		default:
			// Fail loud without inventing a control schema for a legacy,
			// missing, invalid, or future contract.
			return blockExit
		}
	}
	if reason == "" {
		reason = failedClosed
	}
	encodedReason := mustJSONString(reason)
	switch strings.TrimSpace(opts.Event) {
	case "SessionStart", "PreCompact", "PostCompact":
		fmt.Fprintf(opts.Stdout, "{\"continue\":false,\"stopReason\":%s}\n", encodedReason)
	case "PermissionRequest":
		return emitPermissionRequestBlock(opts, reason)
	case "UserPromptSubmit", "PostToolUse", "SubagentStop", "Stop":
		fmt.Fprintf(opts.Stdout, "{\"decision\":\"block\",\"reason\":%s}\n", encodedReason)
	case "PreToolUse":
		fmt.Fprintf(opts.Stdout,
			"{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":%s}}\n",
			encodedReason,
		)
	default:
		// An unknown event cannot safely receive a guessed JSON shape. Preserve
		// the old non-zero failure signal so Codex reports the hook failure.
		return blockExit
	}
	return 0
}

// Claude Code and Codex use the same native PermissionRequest decision.
func emitPermissionRequestBlock(opts Options, reason string) int {
	fmt.Fprintf(opts.Stdout,
		"{\"hookSpecificOutput\":{\"hookEventName\":\"PermissionRequest\",\"decision\":{\"behavior\":\"deny\",\"message\":%s}}}\n",
		mustJSONString(reason),
	)
	return 0
}

func withDefaults(o Options) Options {
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.MaxBody <= 0 {
		o.MaxBody = defaultMaxBody
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Home == "" {
		if home, err := os.UserHomeDir(); err == nil {
			o.Home = filepath.Join(home, ".defenseclaw")
		}
	}
	if o.HookDir == "" {
		o.HookDir = filepath.Join(o.Home, "hooks")
	}
	return o
}

// ClaudeCodeHookTimeoutSeconds returns the timeout written into Claude Code's
// hook registration for event. The native HTTP path uses the same source of
// truth so a 60- or 90-second registered event is never capped at 10 seconds.
func ClaudeCodeHookTimeoutSeconds(event string) int {
	switch strings.TrimSpace(event) {
	case "MessageDisplay":
		return 10
	case "SessionEnd":
		return 60
	case "PostToolBatch", "Stop", "SubagentStop":
		return 90
	default:
		return 30
	}
}

func resolveHookEvent(explicit string, payload []byte) string {
	if event := strings.TrimSpace(explicit); event != "" {
		return event
	}
	var envelope struct {
		HookEventName string `json:"hook_event_name"`
		Event         string `json:"event"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return ""
	}
	event, _ := pickHookEvent(envelope.HookEventName, envelope.Event)
	return event
}

// pickHookEvent names the event of an invocation whose command binds none
// from the payload's two top-level fields: either one alone, or both when
// they agree. Two fields that name different events name no event, and
// conflict is true.
func pickHookEvent(hookEventName, event string) (resolved string, conflict bool) {
	hookEventName, event = strings.TrimSpace(hookEventName), strings.TrimSpace(event)
	if hookEventName != "" && event != "" && !strings.EqualFold(hookEventName, event) {
		return "", true
	}
	if hookEventName != "" {
		return hookEventName, false
	}
	return event, false
}

// hookEventFieldsConflict reports a payload whose top-level hook_event_name
// and event fields name different events (pickHookEvent).
func hookEventFieldsConflict(payload []byte) bool {
	var envelope struct {
		HookEventName string `json:"hook_event_name"`
		Event         string `json:"event"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return false
	}
	_, conflict := pickHookEvent(envelope.HookEventName, envelope.Event)
	return conflict
}

func validateCodexInvocationBinding(
	explicitEvent string,
	contractID string,
	payload []byte,
) (string, error) {
	event := strings.TrimSpace(explicitEvent)
	if event == "" {
		return "", errors.New("Codex hook command is missing its installer-bound event") //nolint:staticcheck // Match the shipped hook diagnostic.
	}
	contractID = strings.TrimSpace(contractID)
	if contractID == "" {
		return "", errors.New("Codex hook command is missing its installer-bound contract") //nolint:staticcheck // Match the shipped hook diagnostic.
	}
	var envelope struct {
		HookEventName string `json:"hook_event_name"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return "", errors.New("Codex hook stdin is not valid JSON") //nolint:staticcheck // Match the shipped hook diagnostic.
	}
	stdinEvent := strings.TrimSpace(envelope.HookEventName)
	if stdinEvent == "" {
		return "", errors.New("Codex hook stdin is missing hook_event_name") //nolint:staticcheck // Match the shipped hook diagnostic.
	}
	if stdinEvent != event {
		return "", fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			"Codex hook stdin event %q does not match installer-bound event %q",
			stdinEvent,
			event,
		)
	}
	if !codexContractAllowsEvent(contractID, event) {
		return "", fmt.Errorf( //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			"Codex hook event %q is not registered by installer-bound contract %q",
			event,
			contractID,
		)
	}
	return event, nil
}

func codexContractAllowsEvent(contractID, event string) bool {
	switch strings.TrimSpace(contractID) {
	case "codex-hooks-v1":
		switch event {
		case "SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "Stop":
			return true
		}
	case "codex-hooks-v2":
		switch event {
		case "SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "PreCompact", "PostCompact", "Stop":
			return true
		}
	case "codex-hooks-v3", "codex-hooks-v3-generic":
		switch event {
		case "SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "SubagentStart", "SubagentStop", "PreCompact", "PostCompact", "Stop":
			return true
		}
	case "codex-hooks-v4":
		switch event {
		case "SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse", "SubagentStart", "SubagentStop", "PreCompact", "PostCompact", "Stop", "SessionEnd":
			return true
		}
	}
	return false
}

// RequestTimeout is the total budget a hook invocation for connector and
// event has before the agent's own hook timeout.
func RequestTimeout(connector, event string) time.Duration {
	return hookRequestTimeout(connector, event)
}

func hookRequestTimeout(connector, event string) time.Duration {
	if strings.EqualFold(strings.TrimSpace(connector), "codex") &&
		strings.EqualFold(strings.TrimSpace(event), "SessionEnd") {
		// Codex caps SessionEnd command hooks at three seconds. Finish the
		// gateway round-trip with one second left for stdout flushing and the
		// native Windows PowerShell Start-Process -Wait wrapper to observe the
		// hook executable's exit, preventing the child from outliving the host.
		return 3*time.Second - hookResponseGrace
	}
	if strings.EqualFold(strings.TrimSpace(connector), "antigravity") ||
		strings.EqualFold(strings.TrimSpace(connector), "copilot") {
		// Setup registers every official Antigravity and Copilot handler with
		// timeout=30.
		// Keep one second for the parent runtime to receive and parse stdout.
		return 29 * time.Second
	}
	if !strings.EqualFold(strings.TrimSpace(connector), "claudecode") {
		return defaultHookRequestTimeout
	}
	if strings.TrimSpace(event) == "" {
		// A malformed/unknown payload may still be a 10-second MessageDisplay
		// event. Use the shortest registered budget so Claude can receive our
		// failure response instead of killing the hook first.
		return 10*time.Second - hookResponseGrace
	}
	registeredBudget := time.Duration(ClaudeCodeHookTimeoutSeconds(event)) * time.Second
	if registeredBudget <= hookResponseGrace {
		return registeredBudget
	}
	// Return control before Claude Code reaches its own process deadline so the
	// hook can still emit the configured fail-open/fail-closed response.
	return registeredBudget - hookResponseGrace
}

// defaultHTTPClient applies the supplied total request budget.
//
// CheckRedirect refuses to follow redirects, mirroring `curl` without `-L`
// (the .sh hooks never passed -L). The gateway hook endpoints never legitimately
// redirect, so a 3xx is surfaced to doRequest as a non-2xx response (handled by
// FAIL_MODE) instead of being followed. This keeps the hook from chasing a
// redirect to a different host/port — which would otherwise widen the SSRF
// surface and could leak the gateway bearer token to an unintended target if the
// configured gateway address were ever tampered with.
func defaultHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHookRequestTimeout
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: hookDialTimeout}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// normalizeFailMode resolves a hook's fail mode as the config resolver does
// (config.GuardrailConfig.EffectiveHookFailMode): only an explicit "open"
// opens; empty (a hook command without --fail-mode whose sidecar is missing
// or names no mode) and any other value fail closed.
func normalizeFailMode(m string) string {
	if strings.EqualFold(strings.TrimSpace(m), "open") {
		return "open"
	}
	return "closed"
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// suppressCursorCompatibilityImport mirrors the early no-op in
// claude-code-hook.sh for Cursor's Claude Code hook compatibility layer. The
// payload marker alone is insufficient: a genuine Claude Code hook must keep
// flowing when the Cursor connector is inactive. The scoped Cursor token plus
// a live (v1+) managed Cursor script are the setup/teardown-owned proof that
// DefenseClaw's native Cursor bridge is installed. Teardown writes a v0
// tombstone and may leave the token behind, so v0 must never suppress.
func suppressCursorCompatibilityImport(opts Options, payload []byte) bool {
	if !strings.EqualFold(strings.TrimSpace(opts.Connector), "claudecode") {
		return false
	}

	var origin struct {
		CursorVersion string `json:"cursor_version"`
	}
	if err := json.Unmarshal(payload, &origin); err != nil || origin.CursorVersion == "" {
		return false
	}
	if opts.ManagedCursorBridge != nil {
		return managedCursorBridgeActive(opts)
	}
	if !fileExists(filepath.Join(opts.HookDir, ".hook-cursor.token")) {
		return false
	}
	return liveManagedCursorHook(filepath.Join(opts.HookDir, "cursor-hook.sh"))
}

func managedCursorBridgeActive(opts Options) bool {
	// Suppression requires positive proof. An absent or stalled enrollment
	// read leaves the authenticated Claude hook on its normal path.
	return !heldWithin(func() bool { return !opts.ManagedCursorBridge() }, quarantineReplyCheckWait)
}

// liveManagedCursorHook reads only the bounded script header and accepts the
// generated line-2 marker when its schema version begins at v1 or later. The
// v0 marker is reserved for teardown's disabled tombstone.
func liveManagedCursorHook(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	header, err := io.ReadAll(io.LimitReader(f, 512))
	if err != nil {
		return false
	}
	lines := bytes.SplitN(header, []byte{'\n'}, 3)
	if len(lines) < 2 {
		return false
	}
	const prefix = "# defenseclaw-managed-hook v"
	marker := string(lines[1])
	if !strings.HasPrefix(marker, prefix) {
		return false
	}
	version := marker[len(prefix):]
	return len(version) > 0 && version[0] >= '1' && version[0] <= '9'
}

// missingTokenFile names the token file a user can find and restore: the
// connector-scoped one Setup writes, else the legacy shared one (GAP-1425).
func missingTokenFile(hookDir, connector, legacy string) string {
	if name := strings.ToLower(strings.TrimSpace(connector)); name != "" {
		return filepath.Join(hookDir, ".hook-"+name+".token")
	}
	return legacy
}

func hookTokenFile(hookDir, connector string) (string, bool) {
	scoped := filepath.Join(hookDir, ".hook-"+strings.ToLower(strings.TrimSpace(connector))+".token")
	if fileExists(scoped) {
		return scoped, true
	}
	return filepath.Join(hookDir, ".token"), false
}

// readTokenFile parses DEFENSECLAW_GATEWAY_TOKEN out of a token sidecar,
// which setup writes as `DEFENSECLAW_GATEWAY_TOKEN="<token>"` (Go-quoted). An
// unreadable/empty file yields an empty token (loopback no-auth path).
const managedHookTokenMaxBytes int64 = 64 << 10

func readTokenFile(path string, allowRaw bool) string {
	return readTokenFileForMode(path, allowRaw, false)
}

func readTokenFileForMode(
	path string,
	allowRaw bool,
	managedEnterprise bool,
) string {
	token, _ := readTokenFileForModeE(path, allowRaw, managedEnterprise)
	return token
}

// readTokenFileForModeE reports the underlying read error alongside the
// parsed token so managed callers can distinguish an unreadable/rejected
// sidecar from a legitimately empty file. Non-managed callers continue to
// treat any error as an empty token (loopback no-auth path).
func readTokenFileForModeE(
	path string,
	allowRaw bool,
	managedEnterprise bool,
) (string, error) {
	var (
		data []byte
		err  error
	)
	if managedEnterprise {
		data, err = readManagedTokenFile(path, managedHookTokenMaxBytes)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	return parseTokenFile(data, allowRaw), nil
}

func parseTokenFile(data []byte, allowRaw bool) string {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "export ")
		const key = "DEFENSECLAW_GATEWAY_TOKEN="
		if !strings.HasPrefix(line, key) {
			continue
		}
		val := strings.TrimSpace(line[len(key):])
		if unq, err := strconv.Unquote(val); err == nil {
			return unq
		}
		return strings.Trim(val, `"'`)
	}
	if !allowRaw {
		return ""
	}
	raw := strings.TrimSuffix(string(data), "\n")
	if strings.ContainsAny(raw, "\r\n") {
		return ""
	}
	return raw
}

// rawStringOr returns the JSON string value at key, or def when the key is
// missing, null, or not a string (matching jq's `.key // "def"`).
func rawStringOr(m map[string]json.RawMessage, key, def string) string {
	raw, ok := m[key]
	if !ok {
		return def
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return def
	}
	if s == "" {
		return def
	}
	return s
}

// compactField returns the compact JSON of m[field], or "" when the field is
// missing or JSON null (matching jq's `.field // empty`).
func compactField(m map[string]json.RawMessage, field string) string {
	if field == "" {
		return ""
	}
	raw, ok := m[field]
	if !ok {
		return ""
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return trimmed
	}
	return buf.String()
}

// removedConnectorNotice is connector.RemovedConnectorNotice (this package
// cannot import connector).
const removedConnectorNotice = "OpenHands/OmniGent support was removed in 1.0.5; DefenseClaw no longer guards it."

// removedConnector reports whether a hook names OpenHands or OmniGent, which
// DefenseClaw no longer guards (until 1.1; connector.IsRemovedConnector).
func removedConnector(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "openhands", "open-hands", "open_hands", "omnigent":
		return true
	}
	return false
}

// decodeDecision pulls the `decision` string from an already-compact JSON
// object (the connector's hook_output) for the Devin deny/block path.
func decodeDecision(output string) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &m); err != nil {
		return ""
	}
	return rawStringOr(m, "decision", "")
}

// devinBlockText is the stdout of a Devin hook that exits 2. Devin shows that
// stdout verbatim as the rejection ("Tool rejected: <stdout>") instead of
// parsing it, so a block prints its reason on one plain line, not the
// {"decision":"block"} object; exit 2 alone is the veto.
func devinBlockText(reason string) string {
	return strings.Join(strings.Fields(reason), " ")
}

// decodeReason pulls the `reason` string from an already-compact JSON
// object (the connector's hook_output).
func decodeReason(output string) string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &m); err != nil {
		return ""
	}
	return rawStringOr(m, "reason", "")
}

// attributedReason is a block reason as the harness shows it: DefenseClaw's
// own reasons name it already ("Blocked by DefenseClaw rule ..."), any other
// one gets the "defenseclaw: " prefix (kiro-hook.sh kiro_block_reason).
func attributedReason(reason string) string {
	if strings.Contains(strings.ToLower(reason), "defenseclaw") {
		return reason
	}
	return "defenseclaw: " + reason
}

// mustJSONString returns s as a JSON string literal (quoted + escaped).
func mustJSONString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// copilotVSCodeLocalOutput is the VS Code Local harness body for a block or
// confirm on an event that has one (connector.CopilotVSCodeLocalHookOutput),
// or "". The harness reads stdout only on exit 0.
func copilotVSCodeLocalOutput(event, action, reason string) string {
	message := mustJSONString(reason)
	switch strings.TrimSpace(event) {
	case "PreToolUse":
		decision := "deny"
		if action == "confirm" {
			decision = "ask"
		}
		// The Copilot CLI also runs this hook file and reads only the
		// top-level permissionDecision; VS Code reads only
		// hookSpecificOutput (connector.CopilotVSCodeLocalHookOutput).
		return `{"permissionDecision":"deny","permissionDecisionReason":` + message +
			`,"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"` + decision +
			`","permissionDecisionReason":` + message + `}}`
	case "UserPromptSubmit":
		if action == "block" {
			return `{"continue":false,"stopReason":` + message + `}`
		}
	}
	return ""
}

// emitCopilotVSCodeLocalResult delivers a local failure result to the VS
// Code Local harness. A closed result denies the tool call or stops the
// prompt with the structured body and exit 0, which does not depend on the
// Windows PowerShell wrapper preserving exit 2. Every other event cannot be
// denied, and a non-zero exit there only surfaces a warning, so it gets no
// output and exit 0.
func emitCopilotVSCodeLocalResult(opts Options, sp spec, result failResult) int {
	if !result.closed && result.exit == 0 {
		return emit(opts.Stdout, result)
	}
	reason := strings.TrimSpace(result.body)
	if reason == "" {
		reason = failedClosed
	}
	if body := copilotVSCodeLocalOutput(opts.Event, "block", reason); body != "" {
		fmt.Fprintln(opts.Stdout, body)
	}
	return 0
}
