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
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/daemon"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
)

// The require-sandbox gate (plan §6.1, spec §2.11).
//
// On a standalone managed host, a connector the caller's sandbox floor F
// lists in required_for runs only in a sandbox. Its host hooks are refused
// at the first blockable event (SessionStart where the agent honours a
// block there, else the prompt and every pre-tool event) before anything
// is evaluated, with a paste-ready `defenseclaw sandbox run` command. Where
// a sandbox can't run for the caller (sandbox_availability.go), the run is
// refused with the "not available" text, or allowed and alerted under
// when_unavailable: alert. Exempt users (enterprise.enrollment.exempt_users)
// are never refused on the host.
//
// The gate decides from what the gateway verified, never from what the
// hook sent: a wrapper bypass (DEFENSECLAW_NO_SANDBOX=1) or a forged
// nested-run variable (DEFENSECLAW_SANDBOX_ID, DEFENSECLAW_SANDBOX_TOKEN)
// only turns a run into a host run, which the gate refuses, because host
// hooks never read those variables and a hook-socket request carries no
// bearer the gateway honours. The only hook it lets through is one whose
// context the managed gateway rebuilt from a live sandbox registration
// (relayedSandboxRequest), or that the actor listener verified as an Agent
// Substrate actor's (isSubstrateActorRequest). The surface a hook names
// (app, extension) only words the refusal.
//
// It is a policy control on the agents whose hooks the machine owns
// (Claude Code, Codex, Cursor, Copilot), not an exec deny: an agent whose
// hooks the user can switch off is outside it (SandboxAdvisories says so).
//
// The gate fails closed: a panic anywhere in it (reading the live
// configuration, the floor, the probe, rendering the refusal) refuses the
// host run of a connector some floor requires as policy_unloadable.

// Outcomes of the gate, recorded on the hook's audit row as
// require_sandbox=<outcome> by finalizeAgentHookAnswer.
const (
	// requireSandboxRefused: a sandbox can run; the host run is refused.
	requireSandboxRefused = "refused"
	// requireSandboxUnavailable: no sandbox can run; refused (Q1).
	requireSandboxUnavailable = "unavailable_refused"
	// requireSandboxAlert: no sandbox can run; allowed and alerted
	// (when_unavailable: alert).
	requireSandboxAlert = "unavailable_alert"
	// requireSandboxExempt: an exempt user's host run, allowed.
	requireSandboxExempt = "exempt"
	// requireSandboxUnloadable: the floor can't be computed for a
	// connector some floor requires, or the gate failed; refused, closed.
	requireSandboxUnloadable = "policy_unloadable"
)

// requireSandboxReasonRequired is the telemetry reason code of a refused
// host run: the caller's floor lists the connector in required_for.
const requireSandboxReasonRequired = "required_for"

// sandboxSlotHolder answers who holds the managed OpenShell gateway listener,
// which is the same slot signal used by sandbox ready and start. Cache the
// kernel/process lookup briefly: a required_for hook runs on every prompt and
// tool call, while the listener cannot change without a process transition.
var sandboxSlotCache struct {
	sync.Mutex
	port int
	uid  int
	held bool
	at   time.Time
}

var sandboxSlotAccountCache struct {
	sync.Mutex
	uid  int
	name string
	at   time.Time
}

var sandboxSlotUnknownCache struct {
	sync.Mutex
	auth   *sandboxAuthority
	ownUID int
	holder int
	known  bool
	at     time.Time
}

var sandboxSlotDial = func(port int) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

var sandboxSlotFindPortHolder = daemon.FindPortHolder

// A process name can be truncated by /proc/comm. Unknown names are kept
// busy so a failed process inspection cannot turn a held slot into an allow.
func managedSandboxSlotHolder(holder daemon.PortHolder) bool {
	name := strings.ToLower(strings.TrimSpace(holder.Command))
	return name == "" || (len(name) >= len("openshell-gate") && strings.HasPrefix("openshell-gateway", name))
}

var sandboxSlotHolder = func(port int) (int, bool) {
	now := time.Now()
	sandboxSlotCache.Lock()
	if sandboxSlotCache.held && sandboxSlotCache.port == port && now.Sub(sandboxSlotCache.at) < time.Second {
		uid := sandboxSlotCache.uid
		sandboxSlotCache.Unlock()
		return uid, true
	}
	sandboxSlotCache.Unlock()
	// Most hooks see no listener. A refused loopback connection avoids lsof
	// on macOS and the /proc descriptor walk on Linux; other dial errors
	// still go through the authoritative holder lookup.
	dialErr := sandboxSlotDial(port)
	if errors.Is(dialErr, syscall.ECONNREFUSED) {
		return 0, false
	}
	holder, err := sandboxSlotFindPortHolder("127.0.0.1", port)
	held := err == nil && holder.UID >= 0 && managedSandboxSlotHolder(holder)
	if err != nil && dialErr == nil {
		// A restricted process table can hide the other account's UID
		// even though the listener accepted our connection.
		holder.UID, held = -1, true
	}
	sandboxSlotCache.Lock()
	sandboxSlotCache.port, sandboxSlotCache.uid = port, holder.UID
	sandboxSlotCache.held, sandboxSlotCache.at = held, time.Now()
	sandboxSlotCache.Unlock()
	return holder.UID, held
}

// The managed gateway's registration store is a trusted host-side signal
// for a sandbox owned by this UID. A port UID alone is not one: ProtectProc
// hides other processes' command lines from the managed gateway on Linux.
var sandboxSlotRegistered = func(a *APIServer, uid int) (bool, error) {
	if uid <= 0 {
		return false, nil // root cannot register a managed sandbox
	}
	auth, err := a.sandboxAuth()
	if err != nil {
		return false, err
	}
	regs, err := auth.store.List(uid)
	if err != nil {
		return false, err
	}
	now := time.Now()
	for _, reg := range regs {
		if sandboxSlotRegistrationActive(reg, now) {
			return true, nil
		}
	}
	return false, nil
}

func sandboxSlotRegistrationActive(reg sandboxreg.Registration, now time.Time) bool {
	state := sandboxreg.EffectiveState(reg, now)
	return state == sandboxreg.StateLive || state == sandboxreg.StatePending
}

// A restricted process table can hide the UID of a reachable listener.
// The trusted registration store identifies a holder only when exactly one
// other account has an effective live or pending managed sandbox and the
// caller has none. A caller's registration makes an unseen listener
// ambiguous: an old registration from another account cannot name its owner.
var sandboxSlotRegisteredOther = func(a *APIServer, ownUID int) (int, bool, error) {
	auth, err := a.sandboxAuth()
	if err != nil {
		return 0, false, err
	}
	now := time.Now()
	sandboxSlotUnknownCache.Lock()
	if sandboxSlotUnknownCache.auth == auth && sandboxSlotUnknownCache.ownUID == ownUID &&
		now.Sub(sandboxSlotUnknownCache.at) < 200*time.Millisecond {
		holder, known := sandboxSlotUnknownCache.holder, sandboxSlotUnknownCache.known
		sandboxSlotUnknownCache.Unlock()
		return holder, known, nil
	}
	sandboxSlotUnknownCache.Unlock()
	regs, err := auth.store.ListAll()
	if err != nil {
		return 0, false, err
	}
	holder := 0
	for _, reg := range regs {
		if reg.UID <= 0 {
			continue
		}
		// A stopped (or otherwise inactive) caller registration can still
		// belong to the hidden listener. Do not attribute it to someone else.
		if reg.UID == ownUID {
			holder = 0
			break
		}
		if !sandboxSlotRegistrationActive(reg, now) {
			continue
		}
		if holder != 0 && holder != reg.UID {
			holder = 0
			break
		}
		holder = reg.UID
	}
	sandboxSlotUnknownCache.Lock()
	sandboxSlotUnknownCache.auth, sandboxSlotUnknownCache.ownUID = auth, ownUID
	sandboxSlotUnknownCache.holder, sandboxSlotUnknownCache.known, sandboxSlotUnknownCache.at = holder, holder != 0, time.Now()
	sandboxSlotUnknownCache.Unlock()
	return holder, holder != 0, nil
}

func sandboxSlotAccountName(uid int) string {
	now := time.Now()
	sandboxSlotAccountCache.Lock()
	if sandboxSlotAccountCache.uid == uid && now.Sub(sandboxSlotAccountCache.at) < 5*time.Second {
		name := sandboxSlotAccountCache.name
		sandboxSlotAccountCache.Unlock()
		return name
	}
	sandboxSlotAccountCache.Unlock()
	name, err := sandboxAccountNow(uid)
	if err != nil || name == "" {
		name = fmt.Sprintf("uid %d", uid)
	}
	name = sanitizeLLMEventUser(name)
	sandboxSlotAccountCache.Lock()
	sandboxSlotAccountCache.uid, sandboxSlotAccountCache.name, sandboxSlotAccountCache.at = uid, name, time.Now()
	sandboxSlotAccountCache.Unlock()
	return name
}

// requireSandboxOutcome is the gate's decision for one hook. Outcome ""
// means the gate does not apply.
type requireSandboxOutcome struct {
	Outcome string
	// Notice is true only on the first alert for this caller's session.
	Notice bool
	// Message is the refusal text the agent shows (refusing outcomes).
	Message string
	// Why is the reason no sandbox can run (unavailable outcomes).
	Why string
	// HolderAccount and Recovery are the verified slot owner and advice
	// recorded on the administrator's unavailable/alert row.
	HolderAccount string
	Recovery      string
	// Code is the registered reason code of Why, or required_for for a
	// refused host run, for the sandbox telemetry.
	Code string
	// Failed marks a gate that panicked (policy_unloadable).
	Failed bool
	// Profile is the caller's guardrail profile match the floor came from
	// (refused and unavailable outcomes), for the telemetry record.
	Profile profileDecision
}

type requireSandboxAlertSessions struct {
	sync.Mutex
	seen      map[[sha256.Size]byte]time.Time
	lastSweep time.Time
}

func requireSandboxAlertKey(parts ...string) [sha256.Size]byte {
	h := sha256.New()
	var length [8]byte
	for _, part := range parts {
		binary.LittleEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(part))
	}
	var key [sha256.Size]byte
	copy(key[:], h.Sum(nil))
	return key
}

// first separately decides the user notice and administrator record. The
// notice appears once per verified caller, connector and session; a changed
// reason or holder creates a new administrator record in that session. Some
// hooks have no session id, so their fallback is a day-scoped session.
// Old entries are swept on a later alert, at most once per minute.
func (s *requireSandboxAlertSessions) first(caller, connector, session, reason, holder string) (notice, record bool) {
	now := time.Now().UTC()
	if session == "" {
		session = "day:" + now.Format("2006-01-02")
	}
	noticeKey := requireSandboxAlertKey("notice", caller, connector, session)
	recordKey := requireSandboxAlertKey("record", caller, connector, session, reason, holder)
	s.Lock()
	defer s.Unlock()
	if s.seen == nil {
		s.seen = make(map[[sha256.Size]byte]time.Time)
	}
	// Retain every live key: clearing a full map could repeat an alert for
	// the same session. A fixed-size digest bounds the cost of each key,
	// and the sweep bounds retention to the 24-hour notice window.
	if now.Sub(s.lastSweep) >= time.Minute {
		for k, seen := range s.seen {
			if now.Sub(seen) > 24*time.Hour {
				delete(s.seen, k)
			}
		}
		s.lastSweep = now
	}
	first := func(key [sha256.Size]byte) bool {
		if seen, ok := s.seen[key]; ok && now.Sub(seen) <= 24*time.Hour {
			return false
		}
		s.seen[key] = now
		return true
	}
	return first(noticeKey), first(recordKey)
}

// refuses reports whether the outcome refuses the host run.
func (o requireSandboxOutcome) refuses() bool {
	switch o.Outcome {
	case requireSandboxRefused, requireSandboxUnavailable, requireSandboxUnloadable:
		return true
	}
	return false
}

// auditExtra is the outcome's fields on the hook's audit row.
func (o requireSandboxOutcome) auditExtra() map[string]string {
	if o.Outcome == "" {
		return nil
	}
	extra := map[string]string{"require_sandbox": o.Outcome}
	if o.Why != "" {
		extra["require_sandbox_unavailable"] = o.Why
	}
	if o.Failed {
		extra["require_sandbox_error"] = "internal"
	}
	return extra
}

// requireSandboxFloor is F, the caller's sandbox floor for profile ("" =
// openshell.admin alone): config.SandboxFloor (tests replace it).
var requireSandboxFloor = func(cfg *config.Config, profile string) (config.OpenShellAdminConfig, string, error) {
	return cfg.SandboxFloor(profile)
}

// relayedSandboxRequest reports a request whose context the managed
// gateway rebuilt from a live sandbox registration (spec §2.4, the
// relay-verified marker): the one hook the gate never refuses.
// It is isRelayedSandboxRequest (sandbox_relay.go); tests replace it.
var relayedSandboxRequest = isRelayedSandboxRequest

// sandboxedHookRequest reports a hook that runs in a sandbox the gateway
// verified, which the gate never refuses: a relayed OpenShell call
// (relayedSandboxRequest) or a verified Agent Substrate actor's call.
func sandboxedHookRequest(ctx context.Context) bool {
	return relayedSandboxRequest(ctx) || isSubstrateActorRequest(ctx)
}

// requireSandboxRecord is one gate decision for the managed sandbox
// telemetry (spec §2.10 and change log 3): log.sandbox.host_run_refused for
// a refused host run, log.sandbox.host_run_unavailable where no sandbox can
// run (Allowed under when_unavailable: alert). Its fields are those of
// audit.SandboxHostRunRefusedEvent and audit.SandboxHostRunUnavailableEvent:
// Connector is the sandbox identity's connector, Reason the registered
// code, Rule the required_for entry that matched, and the user the
// verified caller.
//
// Profile, ProfileDigest, ProfileMatch, MatchedGroup and Provisional are
// the caller's own guardrail profile match the floor came from.
type requireSandboxRecord struct {
	Unavailable, Allowed bool
	Connector            string
	Reason, Rule         string
	HolderAccount        string
	Recovery             string
	UserID, UserName     string
	Profile              string
	ProfileDigest        string
	ProfileMatch         string
	MatchedGroup         string
	Provisional          bool
}

// recordRequireSandbox emits one gate record (emitRequireSandboxRecord:
// log.sandbox.host_run_refused or log.sandbox.host_run_unavailable); tests
// replace it.
var recordRequireSandbox = emitRequireSandboxRecord

// requireSandboxEvent reports the events the gate judges: a session start,
// a prompt and every pre-tool event. Whether the agent honours a block on
// the event is the connector's (requireSandboxHostRun).
func requireSandboxEvent(event string) bool {
	return canonicalEvent(event) == "sessionstart" || isPromptLikeEvent(event) || isGenericToolInspectionEvent(event)
}

// requireSandboxSurface is the host surface a refusal names: an IDE
// extension for the Copilot VS Code Local dialect, else the surface the hook
// classified its caller as (hookexec.AgentSurfaceHeader), else the CLI.
// The hook can set it, so it only words the refusal.
func requireSandboxSurface(ctx context.Context, header http.Header) string {
	if copilotVSCodeLocalFromContext(ctx) {
		return connector.HostSurfaceExtension
	}
	if surface := connector.ValidHostSurface(header.Get(hookexec.AgentSurfaceHeader)); surface != "" {
		return surface
	}
	return connector.HostSurfaceCLI
}

// connectorListed reports whether list names connectorName.
func connectorListed(list []string, connectorName string) bool {
	for _, name := range list {
		if config.NormalizeConnectorName(name) == connectorName {
			return true
		}
	}
	return false
}

// requiredAnywhere reports whether openshell.admin or any profile's
// sandbox section requires connectorName.
func requiredAnywhere(cfg *config.Config, connectorName string) bool {
	if connectorListed(cfg.OpenShell.Admin.RequiredFor, connectorName) {
		return true
	}
	for _, p := range cfg.Guardrail.Profiles {
		if p.Sandbox != nil && connectorListed(p.Sandbox.RequiredFor, connectorName) {
			return true
		}
	}
	return false
}

// requireSandboxHostGate is the gate's rule for a host run: "" where the
// caller's floor does not require the connector (required: required_for
// lists it), requireSandboxExempt for an account exempt_users lists, else
// requireSandboxRefused, which requireSandboxDecision turns into an
// unavailable outcome where no sandbox can run. The hook decision and every
// policy view (enterprise policy show and verify, sandbox policy explain)
// take the host-run answer from it, so a view never says a host run is
// refused for an account whose host runs the hook allows (GAP-0555).
func requireSandboxHostGate(required, exempt bool) string {
	switch {
	case !required:
		return ""
	case exempt:
		return requireSandboxExempt
	}
	return requireSandboxRefused
}

// Host-run answers of RequireSandboxHostGate.
const (
	// RequireSandboxHostRunExempt: the floor requires it, but the account
	// is in enterprise.enrollment.exempt_users, so its host run is allowed.
	RequireSandboxHostRunExempt = requireSandboxExempt
	// RequireSandboxHostRunRefused: the host run is refused (or, where no
	// sandbox can run, handled by when_unavailable).
	RequireSandboxHostRunRefused = requireSandboxRefused
)

// RequireSandboxHostGate is requireSandboxHostGate for connectorName under a
// floor that requires requiredFor, for the administrator's policy views.
func RequireSandboxHostGate(requiredFor []string, connectorName string, exempt bool) string {
	return requireSandboxHostGate(connectorListed(requiredFor, config.NormalizeConnectorName(connectorName)), exempt)
}

// EnrollmentExemptFromSandbox reports whether enrollment exempts the Unix
// account uid/name from required_for as the hook socket does
// (managedHookAuthorizer.hostRunExempt): by its uid or account name, and in
// the gateway by its verified directory facts. A view that can't ask the
// gateway uses it.
func EnrollmentExemptFromSandbox(enrollment config.EnterpriseEnrollmentConfig, uid int, name string) bool {
	return (&managedHookAuthorizer{enrollment: enrollment}).hostRunExempt(managedHookPeer{UID: uid, Name: name})
}

// requireSandboxExemptUser reports an account enterprise.enrollment.exempt_users
// lists: the hook socket marks it (managedHookPeerAuth); a per-user
// credential (Windows) is matched here, as Windows enrollment matches it
// (requireSandboxAccountListed).
func requireSandboxExemptUser(ctx context.Context, cfg *config.Config) bool {
	if exempt, _ := ctx.Value(enterpriseExemptUserContextKey{}).(bool); exempt {
		return true
	}
	subject, ok := verifiedSubjectFromContext(ctx)
	if !ok || subject.Source != subjectSourceUserCredential {
		return false
	}
	return requireSandboxAccountListed(cfg.Enterprise.Enrollment.ExemptUsers, subject)
}

// requireSandboxAccountForID names the account of a SID and its domain
// (LookupAccountSid), as Windows enrollment looks them up; tests replace it.
var requireSandboxAccountForID = sandboxAccountForSID

// requireSandboxAccountListed reports whether list names the account of a
// per-user credential the way Windows enrollment does
// (enterprisehooks.windowsProfileEnrollmentDecision), so the gate and the
// enrollment never disagree on who is exempt: case-insensitively, by the
// SID, the profile folder's name, the account name or DOMAIN\account. The
// account and its domain are looked up from the SID only when an entry
// that is not a SID matched nothing else; where the lookup fails, the
// verified subject's account name and account domain stand in. An entry
// also names the account when it selects it as a guardrail users entry does
// (userEntryMatches): its SID, the sAMAccountName of a directory account,
// DOMAIN\name in its verified domain, its UPN or principal, whichever form
// its user signed in with (GAP-0533).
func requireSandboxAccountListed(list []string, subject VerifiedSubject) bool {
	names := []string{subject.UserID, subject.UserName}
	if home := userScopedIdentityHome(subject.UserID); home != "" {
		names = append(names, accountFolderName(home))
	}
	if requireSandboxListMatches(list, names) {
		return true
	}
	canonical := profileSubjectFromVerified(subject, false)
	if anyMatches(list, func(entry string) bool { return userEntryMatches(&canonical, entry) }) {
		return true
	}
	if !slices.ContainsFunc(list, func(entry string) bool {
		entry = strings.TrimSpace(entry)
		return entry != "" && !strings.HasPrefix(strings.ToUpper(entry), "S-1-")
	}) {
		return false
	}
	account, domain, ok := requireSandboxAccountForID(subject.UserID)
	if !ok {
		account, domain = subject.UserName, subject.Directory.AccountDomain
	}
	account, domain = strings.TrimSpace(account), strings.TrimSpace(domain)
	if account == "" {
		return false
	}
	names = append(names, account)
	if domain != "" {
		names = append(names, domain+`\`+account)
	}
	return requireSandboxListMatches(list, names)
}

// requireSandboxListMatches reports whether an entry of list names one of
// names, case-insensitively (windowsEnrollmentListMatches).
func requireSandboxListMatches(list, names []string) bool {
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		for _, name := range names {
			if name = strings.TrimSpace(name); name != "" && strings.EqualFold(entry, name) {
				return true
			}
		}
	}
	return false
}

// accountFolderName is the last element of a profile directory, with
// either separator (a Windows profile path read on any OS).
func accountFolderName(home string) string {
	home = strings.TrimRight(strings.TrimSpace(home), `\/`)
	if i := strings.LastIndexAny(home, `\/`); i >= 0 {
		return home[i+1:]
	}
	return home
}

// requestPeerUID is the kernel-verified uid of a hook-socket caller.
func requestPeerUID(ctx context.Context) (int, bool) {
	if peer, ok := managedHookPeerFromContext(ctx); ok {
		return peer.UID, true
	}
	if subject, ok := verifiedSubjectFromContext(ctx); ok && subject.Source == subjectSourcePeerCredentials {
		if uid, err := strconv.Atoi(subject.UserID); err == nil {
			return uid, true
		}
	}
	return 0, false
}

// requireSandboxCaller is the verified account a gate record is about.
func requireSandboxCaller(ctx context.Context) (id, name string) {
	if peer, ok := managedHookPeerFromContext(ctx); ok {
		return strconv.Itoa(peer.UID), peer.Name
	}
	if subject, ok := verifiedSubjectFromContext(ctx); ok {
		return subject.UserID, subject.UserName
	}
	return "", ""
}

// requireSandboxDecision is the gate's outcome for a hook of connectorName
// with event, working directory cwd and host surface, before the
// connector's ability to block the event is considered.
func (a *APIServer) requireSandboxDecision(ctx context.Context, connectorName, event, cwd, surface string) requireSandboxOutcome {
	cfg := a.liveBaseConfig(ctx)
	if cfg == nil || !cfg.StandaloneEnterprise() || !requireSandboxEvent(event) || sandboxedHookRequest(ctx) {
		return requireSandboxOutcome{}
	}
	connectorName = config.NormalizeConnectorName(connectorName)
	decision := a.resolveProfile(ctx)
	profile := decision.Name
	floor, _, err := requireSandboxFloor(cfg, profile)
	if err != nil {
		if requiredAnywhere(cfg, connectorName) {
			return requireSandboxOutcome{Outcome: requireSandboxUnloadable, Message: sandboxapi.PolicyUnloadable()}
		}
		return requireSandboxOutcome{}
	}
	// The exemption is looked up only for a required connector (on Windows
	// it can take an account lookup).
	required := connectorListed(floor.RequiredFor, connectorName)
	switch requireSandboxHostGate(required, required && requireSandboxExemptUser(ctx, cfg)) {
	case "":
		return requireSandboxOutcome{}
	case requireSandboxExempt:
		return requireSandboxOutcome{Outcome: requireSandboxExempt}
	}
	// When no assignment needs the missing directory fact, the default
	// profile can be provisional: this sandbox refusal says so and to retry.
	// A request whose assignment needs that fact is refused earlier and
	// names it (GAP-0293).
	provisional := decision.Match == profileMatchDefaultLookupFailed
	word := func(message string) string {
		if provisional {
			return sandboxapi.ProvisionalRefusal(message)
		}
		return message
	}
	// runtimes: [substrate] (E26): the agent runs in an Agent Substrate
	// actor, which the launcher starts; whether OpenShell could run here
	// does not matter, so the refusal points to `defenseclaw substrate run`.
	if floor.SubstrateOnly() {
		return requireSandboxOutcome{Outcome: requireSandboxRefused, Code: requireSandboxReasonRequired, Profile: decision,
			Message: word(sandboxapi.HostRunRefusedSubstrate(connectorName, surface, profile, floor.RequestAccess))}
	}
	uid, known := requestPeerUID(ctx)
	if known && uid > 0 {
		port := cfg.Enterprise.OpenShell.GatewayPort
		if port == 0 {
			port = config.DefaultEnterpriseOpenShellGatewayPort
		}
		holder, held := sandboxSlotHolder(port)
		if held && holder != uid {
			// An unattributed listener may be this account's idle gateway.
			// Without a trusted registration for another holder, the alert
			// floor must not turn required_for into an unsandboxed host run.
			unattributed := func() requireSandboxOutcome {
				advice := "The sandbox gateway port has a listener whose account cannot be verified; stop your other DefenseClaw gateway or ask your administrator to check the listener.\n"
				return requireSandboxOutcome{Outcome: requireSandboxRefused, Code: requireSandboxReasonRequired, Profile: decision,
					Message: word(advice + sandboxapi.HostRunRefusedOn(connectorName, surface, requiredByProfile(cfg, profile, connectorName), cwd, floor.RequestAccess))}
			}
			hidden := holder < 0
			var registered bool
			var err error
			if hidden {
				holder, registered, err = sandboxSlotRegisteredOther(a, uid)
			} else {
				registered, err = sandboxSlotRegistered(a, holder)
			}
			if err != nil {
				return unattributed()
			}
			if registered {
				account := sandboxSlotAccountName(holder)
				recovery := "Ask the account holding the slot to stop their sandboxes or use another host"
				why := "account " + account + " holds this host's sandbox slot; ask " + account + " to stop their sandboxes or use another host"
				if strings.TrimSpace(floor.WhenUnavailable) == config.OpenShellWhenUnavailableAlert {
					return requireSandboxOutcome{Outcome: requireSandboxAlert, Why: why, Code: sandboxAccountBusyCode, Profile: decision,
						HolderAccount: account, Recovery: recovery}
				}
				return requireSandboxOutcome{Outcome: requireSandboxUnavailable, Why: why, Code: sandboxAccountBusyCode, Profile: decision,
					HolderAccount: account, Recovery: recovery,
					Message: word(sandboxapi.HostRunUnavailable(connectorName, why, sandboxAccountBusyCode, floor.RequestAccess))}
			}
			// An unseen listener can be the caller's own. Its active
			// registration lets the normal required_for decision run.
			own := false
			if hidden {
				own, err = sandboxSlotRegistered(a, uid)
			}
			if !own || err != nil {
				return unattributed()
			}
		}
	}
	if avail := defaultSandboxAvailability.check(cfg, uid, known, floor); !avail.Available {
		if strings.TrimSpace(floor.WhenUnavailable) == config.OpenShellWhenUnavailableAlert {
			return requireSandboxOutcome{Outcome: requireSandboxAlert, Why: avail.Why, Code: avail.Code, Profile: decision}
		}
		return requireSandboxOutcome{Outcome: requireSandboxUnavailable, Why: avail.Why, Code: avail.Code, Profile: decision,
			Message: word(sandboxapi.HostRunUnavailable(connectorName, avail.Why, avail.Code, floor.RequestAccess))}
	}
	return requireSandboxOutcome{Outcome: requireSandboxRefused, Code: requireSandboxReasonRequired, Profile: decision,
		Message: word(sandboxapi.HostRunRefusedOn(connectorName, surface, requiredByProfile(cfg, profile, connectorName), cwd, floor.RequestAccess))}
}

// requiredByProfile is profile when the profile's own sandbox section lists
// connectorName in required_for (any member of a meet), and "" when the
// requirement comes from the organization's openshell.admin alone, so the
// refusal does not blame a profile that has no sandbox rule (GAP-2395).
func requiredByProfile(cfg *config.Config, profile, connectorName string) string {
	names := []string{profile}
	if members, ok := config.ProfileMeetMembers(profile); ok {
		names = members
	}
	for _, name := range names {
		if p, ok := cfg.Guardrail.Profiles[strings.TrimSpace(name)]; ok && p.Sandbox != nil &&
			connectorListed(p.Sandbox.RequiredFor, connectorName) {
			return profile
		}
	}
	return ""
}

// requireSandboxHostRun runs the gate for one host hook. When the outcome
// refuses and the connector honours a block on the event, it returns the
// refusal as the hook's response and true: the hook is then not evaluated.
// A refusing outcome on an event the agent can't block is dropped (the
// next blockable event refuses), so its audit row carries nothing. A
// panic anywhere in the gate is answered by requireSandboxGateFailed.
func (a *APIServer) requireSandboxHostRun(
	ctx context.Context,
	profile connector.HookProfile,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
	surface string,
) (outcome requireSandboxOutcome, resp agentHookResponse, gated bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			a.handleHookPanic(ctx, connectorName, req.HookEventName, fmt.Sprintf("require-sandbox gate panic: %v", recovered))
			outcome, resp, gated = a.requireSandboxGateFailed(ctx, profile, connectorName, req, rawBody, payload)
		}
	}()
	// The cd command names the folder the hook reported: the managed
	// gateway can't check a path under a home folder (req.CWD is then ""),
	// and the text is only pasted by the person in their own shell, quoted
	// by sandboxapi.HostRunRefused (GAP-0185, GAP-0187).
	cwd := req.ReportedCWD
	if cwd == "" {
		cwd = req.CWD
	}
	outcome = a.requireSandboxDecision(ctx, connectorName, req.HookEventName, cwd, surface)
	if !outcome.refuses() {
		if outcome.Outcome == requireSandboxAlert {
			// The final hook verdict can still block this call. Consume the
			// session notice only after it is known to reach an allowed reply.
			outcome.Notice = true
		} else {
			a.requireSandboxEmit(ctx, connectorName, outcome)
		}
		return outcome, agentHookResponse{}, false
	}
	action, wouldBlock := mapHookActionForProfile("block", "action", req.HookEventName, profile.Capabilities, profile, payload)
	if action != "block" {
		return requireSandboxOutcome{}, agentHookResponse{}, false
	}
	resp = agentHookResponse{
		Action: "block", RawAction: "block", Severity: "HIGH", Mode: "action",
		WouldBlock: wouldBlock, Reason: outcome.Message,
	}
	resp = a.renderSandboxVerdict(ctx, profile, req, rawBody, payload, resp, outcome.Message)
	a.requireSandboxEmit(ctx, connectorName, outcome)
	return outcome, resp, true
}

// requireSandboxGateFailed answers a hook whose gate panicked. For a
// judged event of a connector some floor requires it refuses the host run
// (policy_unloadable): the outcome the gate could not compute might have
// refused it. Any other hook is evaluated as usual. The refusal is
// rendered for the agent where that works, else it stays a bare block.
func (a *APIServer) requireSandboxGateFailed(
	ctx context.Context,
	profile connector.HookProfile,
	connectorName string,
	req agentHookRequest,
	rawBody []byte,
	payload map[string]interface{},
) (outcome requireSandboxOutcome, resp agentHookResponse, gated bool) {
	defer func() {
		if recovered := recover(); recovered != nil {
			// outcome, resp and gated keep what was set before the panic:
			// once the refusal is decided, a block with the callback-free
			// native denial.
			if gated {
				resp.Reason = outcome.Message
				resp.HookOutput = nativeFallbackOutput(profile, connectorName, req, "block", outcome.Message)
			}
			a.handleHookPanic(ctx, connectorName, req.HookEventName, fmt.Sprintf("require-sandbox refusal render panic: %v", recovered))
		}
	}()
	cfg := a.requireSandboxFallbackConfig(ctx)
	if cfg == nil || !cfg.StandaloneEnterprise() || !requireSandboxEvent(req.HookEventName) || sandboxedHookRequest(ctx) ||
		!requiredAnywhere(cfg, config.NormalizeConnectorName(connectorName)) {
		return requireSandboxOutcome{}, agentHookResponse{}, false
	}
	outcome = requireSandboxOutcome{Outcome: requireSandboxUnloadable, Message: sandboxapi.PolicyUnloadable(), Failed: true}
	resp = agentHookResponse{
		Action: "block", RawAction: "block", Severity: "HIGH", Mode: "action",
		WouldBlock: true, Reason: outcome.Message,
	}
	gated = true
	resp = a.renderSandboxVerdict(ctx, profile, req, rawBody, payload, resp, outcome.Message)
	return outcome, resp, gated
}

// requireSandboxFallbackConfig is the configuration a failed gate judges
// by: the live one, else (when reading it panics too) the start-time one.
func (a *APIServer) requireSandboxFallbackConfig(ctx context.Context) (cfg *config.Config) {
	if a == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			cfg = a.scannerCfg
		}
	}()
	return a.liveBaseConfig(ctx)
}

// requireSandboxEmit records a refused or unavailable outcome in the
// managed sandbox telemetry (requireSandboxRecord); other outcomes have no
// record of their own.
func (a *APIServer) requireSandboxEmit(ctx context.Context, connectorName string, o requireSandboxOutcome) {
	rec := requireSandboxRecord{Connector: config.NormalizeConnectorName(connectorName), Reason: o.Code,
		HolderAccount: o.HolderAccount, Recovery: o.Recovery}
	rec.Rule = rec.Connector
	switch o.Outcome {
	case requireSandboxRefused:
	case requireSandboxUnavailable:
		rec.Unavailable = true
	case requireSandboxAlert:
		rec.Unavailable, rec.Allowed = true, true
	default:
		return
	}
	rec.UserID, rec.UserName = requireSandboxCaller(ctx)
	p := o.Profile
	rec.Profile, rec.ProfileDigest, rec.ProfileMatch, rec.MatchedGroup = p.Name, p.Digest, p.Match, p.MatchedGroup
	rec.Provisional = p.Match == profileMatchDefaultLookupFailed
	recordRequireSandbox(ctx, a, rec)
}
