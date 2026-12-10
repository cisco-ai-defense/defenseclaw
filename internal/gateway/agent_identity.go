// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"hash/fnv"
	"os"
	osuser "os/user"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentidentity"
	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// agentIdentityFromContext returns the agent identity
// (defenseclaw.agent.identity.id) the hook path resolved for this request.
// verified is true only when every component of the ID came from a verified
// source: the platform machine id, a kernel- or credential-verified user (or
// the user a per-user gateway runs as), the route's connector, and the config
// root the gateway resolved for that user. Headers and payload fields never
// contribute. The ID is "" before the hook or authenticated OpenClaw inspect
// path resolves it, on other non-hook traffic and under Secure Client.
func agentIdentityFromContext(ctx context.Context) (id string, verified bool) {
	identity := AgentIdentityFromContext(ctx)
	if identity.IdentityID == "" {
		return "", false
	}
	return identity.IdentityID, identity.IdentityVerified
}

// agentIdentityFacts is everything the hook path knows about one agent
// identity: the ID, its components, and the claimed install hint.
type agentIdentityFacts struct {
	ID          string
	Verified    bool
	MachineHash string
	UserID      string
	UserName    string
	// UserDomain is the useridentity.AccountDomains of the user's verified
	// facts when the hook ran (agentIdentityAccountDomains), and
	// UserIncarnation the account token of the account that held the uid
	// (agentIdentityAccountToken).
	UserDomain      string
	UserIncarnation string
	// UserUPN is the account's UPN in the directory facts the gateway
	// cached for the uid or SID (agentIdentityAccountUPN). UPNUnavailable
	// distinguishes an absent, expired or failed cache answer from a
	// verified account with no UPN.
	UserUPN        string
	UPNUnavailable bool
	// UPNRead numbers the read of UserUPN (agentIdentityUPNSnapshot): a
	// hook that read the UPN earlier can reach the recorder after a later
	// one, and its older UPN must not replace the newer one.
	UPNRead   uint64
	Connector string
	InstallFP string
	// InstallHint is a config root the agent claimed (a CLAUDE_CONFIG_DIR or
	// CODEX_HOME style override seen in the payload) that differs from
	// InstallFP. It is recorded for operators and never moves the ID.
	InstallHint string
	// LegacyID is the identity 1.0.0 to 1.0.3 gave this agent
	// (agentidentity.LegacyAgentID), "" when it is ID. A guardrail profile
	// assignment may still name it (profileAgentBridge).
	LegacyID string
	// The legacy owner is checked only when a profile names LegacyID.
	account string
	self    bool
}

type hookIdentitySnapshotKey struct{}

// One accepted hook uses the same verified identity facts for correlation,
// evaluation and audit. Later hooks resolve afresh, including current UPN and
// account ownership, so a changed guardian record is seen on the next call.
func withHookIdentitySnapshot(ctx context.Context, facts agentIdentityFacts) context.Context {
	if facts.ID == "" {
		return ctx
	}
	return context.WithValue(ctx, hookIdentitySnapshotKey{}, facts)
}

// agentIdentityConfig is the config the gateway resolves connector config
// roots with. Set by NewSidecar and on every reload.
var agentIdentityConfig atomic.Pointer[config.Config]

// connectorConfigRootRel caches, per connector, its config root relative to
// a home directory. Cleared when the config changes.
var connectorConfigRootRel sync.Map

func setAgentIdentityConfig(cfg *config.Config) {
	agentIdentityConfig.Store(cfg)
	connectorConfigRootRel.Clear()
}

// agentIdentityUser is the user an agent identity is derived for.
type agentIdentityUser struct {
	ID       string
	Name     string
	Home     string
	Sandbox  string
	Self     bool // the account this per-user gateway runs as
	Verified bool
	// Connector is "<name>:<account id>" of the trusted connector that acts
	// for this person (trusted_connector.go); its agent identity is keyed on
	// it, so two connectors acting for one person get two identities.
	Connector string
}

// resolveHookAgentIdentity derives the agent identity of an authenticated
// hook request. It returns the zero value under the Secure Client
// integration, which emits no agent identity.
func resolveHookAgentIdentity(ctx context.Context, req agentHookRequest) agentIdentityFacts {
	if ManagedEnterpriseActive() {
		return agentIdentityFacts{}
	}
	connectorName := strings.ToLower(strings.TrimSpace(req.ConnectorName))
	if actor, ok := substrateActorFrom(ctx); ok && connectorName != "" {
		reg, _ := substrateRegistrationFrom(ctx)
		// GAP-0514: the identity is the registered connector's, not the one
		// the request names (the actor route already refuses a mismatch,
		// but the identity must not depend on that).
		if registered := strings.ToLower(strings.TrimSpace(reg.Connector)); registered != "" {
			connectorName = sandboxauth.CanonicalConnector(registered)
		}
		return substrateAgentIdentityFacts(actor, reg, connectorName)
	}
	user := hookAgentIdentityUser(ctx)
	if connectorName == "" || user.ID == "" {
		return agentIdentityFacts{}
	}
	if snapshot, ok := ctx.Value(hookIdentitySnapshotKey{}).(agentIdentityFacts); ok &&
		snapshot.Connector == connectorName && snapshot.UserID == agentidentity.NormalizeUserID(user.ID) {
		return snapshot.withInstallHint(req.Payload)
	}
	machine, machineVerified := agentidentity.HostMachineHash()
	account := agentIdentityAccount(user)
	upn, upnKnown, upnRead := agentIdentityUPNSnapshot(user.ID)
	facts := agentIdentityFacts{
		MachineHash: machine,
		UserID:      agentidentity.NormalizeUserID(user.ID),
		// The account as the host names it (an SSSD dcad-alice@dclab.test
		// stays qualified), so an agent-identities row can be passed back
		// to the other admin views. defenseclaw.user.name stays bare. The
		// account the ID is keyed on comes first: the listing tells a
		// removed account's identity by it (GAP-0947).
		UserName:        firstNonEmpty(account, user.Name),
		UserDomain:      agentIdentityAccountDomains(user.ID),
		UserIncarnation: agentIdentityAccountToken(agentidentity.NormalizeUserID(user.ID)),
		UserUPN:         upn,
		UPNUnavailable:  !upnKnown,
		UPNRead:         upnRead,
		Connector:       connectorName,
		InstallFP:       agentIdentityInstallFP(connectorName, user),
		account:         account,
		self:            user.Self,
	}
	inputs := agentidentity.Inputs{
		MachineHash: facts.MachineHash, UserID: facts.UserID, Account: account,
		Connector: facts.Connector, InstallFP: facts.InstallFP, Incarnation: agentIdentityAccountIncarnation(user),
	}
	facts.ID = agentidentity.AgentID(inputs)
	if facts.ID == "" {
		return agentIdentityFacts{}
	}
	facts.LegacyID = agentidentity.LegacyAgentID(inputs)
	facts.Verified = machineVerified && user.Verified
	return facts.withInstallHint(req.Payload)
}

func (facts agentIdentityFacts) withInstallHint(payload map[string]interface{}) agentIdentityFacts {
	facts.InstallHint = ""
	if !installRootTakesClaims(facts.InstallFP) {
		return facts
	}
	if hint := claimedInstallHint(payload); hint != "" &&
		agentidentity.NormalizeInstallFP(hint) != agentidentity.NormalizeInstallFP(facts.InstallFP) {
		facts.InstallHint = hint
	}
	return facts
}

// agentIdentityAccountDomains is the provenance an agent identity row keeps
// of the account a uid's hooks ran as: the useridentity.AccountDomains of
// the verified facts the gateway cached for the uid. "" for a SID, which no
// other account is given, and while no facts are cached.
func agentIdentityAccountDomains(userID string) string {
	userID = agentidentity.NormalizeUserID(userID)
	if userID == "" || agentidentity.IsSID(userID) {
		return ""
	}
	facts, _, ok := peerDirectoryCache().peek(userID)
	if !ok {
		return ""
	}
	return useridentity.AccountDomains(facts)
}

// agentIdentityUPNReads numbers the hook path's UPN reads
// (agentIdentityFacts.UPNRead).
var agentIdentityUPNReads atomic.Uint64

// agentIdentityUPNReadLocks make a UPN read and its number one step per
// account: of two hooks of one account, the one that read the UPN later
// gets the larger number, also when the other paused between its read and
// its number. Accounts share a lock only when their IDs hash alike.
var agentIdentityUPNReadLocks [64]sync.Mutex

// agentIdentityUPNReadHook, when a test sets it, runs between a UPN read
// of an account and its number.
var agentIdentityUPNReadHook atomic.Pointer[func(userID string)]

// agentIdentityUPNSnapshot is agentIdentityAccountUPN with the number of
// the read, taken under the account's lock.
func agentIdentityUPNSnapshot(userID string) (upn string, known bool, read uint64) {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(agentidentity.NormalizeUserID(userID)))
	lock := &agentIdentityUPNReadLocks[hash.Sum32()%uint32(len(agentIdentityUPNReadLocks))]
	lock.Lock()
	defer lock.Unlock()
	upn, known = agentIdentityAccountUPN(userID)
	if hook := agentIdentityUPNReadHook.Load(); hook != nil {
		(*hook)(userID)
	}
	return upn, known, agentIdentityUPNReads.Add(1)
}

// agentIdentityAccountUPN is the UPN of the account a uid or SID's hooks ran
// as. A current Windows guardian record wins before profile lookup refreshes
// the gateway cache. Otherwise only current cached directory facts may name
// it. A kept UPN (the last good answer profile matching keeps through an
// outage, GAP-0129 and GAP-0284) is not current, so the row leaves it out;
// a managed Unix uid's current guardian record decides that mark
// (unixSpoolUPNState). known is false when no current answer or directory
// UPN is available.
// This never looks the account up, so the hook path does not wait for it.
func agentIdentityAccountUPN(userID string) (upn string, known bool) {
	userID = agentidentity.NormalizeUserID(userID)
	if userID == "" {
		return "", false
	}
	facts, ok := peerDirectoryCache().peekCurrent(userID)
	if agentidentity.IsSID(userID) && currentIdentitySpoolDir() != "" {
		if record, current := readIdentitySpoolFacts(userID, time.Now()); current {
			if record.UPNKept() {
				return "", false
			}
			upn := strings.TrimSpace(record.Facts.UPN)
			return upn, upn != "" || record.Facts.Directory == useridentity.DirectoryLocal
		}
		// A withdrawn or unreadable guardian record cannot keep proving the
		// UPN that the gateway cached from an earlier guardian pass.
		if !ok || facts.GuardianRecord {
			return "", false
		}
	}
	if !ok {
		return "", false
	}
	if !agentidentity.IsSID(userID) && facts.GuardianRecord && currentIdentitySpoolDir() != "" {
		kept, current := unixSpoolUPNState(userID, facts, time.Now())
		if !current {
			return "", false
		}
		facts.UPNKept = kept
	}
	if facts.UPNKept {
		return "", false
	}
	upn = strings.TrimSpace(facts.UPN)
	if upn == "" && agentidentity.IsSID(userID) &&
		(facts.Directory == useridentity.DirectoryActiveDirectory || facts.Directory == useridentity.DirectoryEntraID) {
		// An unavailable directory UPN does not prove that this account
		// has none, even when the guardian has a current record.
		return "", false
	}
	return upn, upn != "" || facts.Directory == useridentity.DirectoryLocal || facts.GuardianRecord
}

// unixSpoolUPNState checks a managed Linux or macOS uid's cached facts,
// which merged the guardian's record as it was when they were resolved,
// against the guardian's record now. The policy cache acts only on a record
// that contradicts or adds to the facts (forgetOnSpoolChange), so a later
// pass that marked the same UPN kept (infopipe_kept) changes no profile
// match, but an agent identity row lists current facts only. current is
// false when the guardian has since withdrawn the identity or its current
// record names another UPN or none; kept is the current record's mark for
// the same UPN, or the cached one when no current record can be read (a
// missing or unreadable record withdraws nothing on Linux and macOS).
func unixSpoolUPNState(userID string, facts useridentity.DirectoryFacts, now time.Time) (kept, current bool) {
	if identitySpoolWithdrawnAt(userID, now).After(facts.SpoolSeenAt) {
		return false, false
	}
	record, ok := readIdentitySpoolFacts(userID, now)
	if !ok {
		return facts.UPNKept, true
	}
	if !strings.EqualFold(strings.TrimSpace(record.Facts.UPN), strings.TrimSpace(facts.UPN)) {
		return false, false
	}
	return record.UPNKept(), true
}

// hookAgentIdentityUser picks the user an agent identity belongs to, most
// trusted source first. Only the last case, a service-account gateway
// reached without a verified caller, falls back to the claimed identity
// headers, and it is never marked verified.
func hookAgentIdentityUser(ctx context.Context) agentIdentityUser {
	if af, ok := actingForFromContext(ctx); ok {
		// The person a trusted connector acts for. The tools run as the
		// connector's account, so its home (never the person's) is the
		// home; the install fingerprint names the connector.
		user := agentIdentityUser{
			ID: af.Person.UserID, Name: af.Person.UserName, Verified: true,
			Connector: af.Connector + ":" + af.ConnectorAccountID,
		}
		if peer, ok := managedHookPeerFromContext(ctx); ok {
			user.Home = peer.Home
		}
		return user
	}
	if binding, ok := sandboxauth.FromContext(ctx); ok {
		uid, _, name := sandboxBindingUser(binding)
		return agentIdentityUser{
			ID: uid, Name: name, Sandbox: firstNonEmpty(binding.SandboxID, binding.ID), Verified: uid != "",
		}
	}
	if peer, ok := managedHookPeerFromContext(ctx); ok {
		return agentIdentityUser{ID: strconv.Itoa(peer.UID), Name: peer.Name, Home: peer.Home, Verified: true}
	}
	if identity, _ := ctx.Value(verifiedUserScopedIdentityContextKey{}).(string); identity != "" {
		user := agentIdentityUser{ID: identity, Home: userScopedIdentityHome(identity), Verified: true}
		if bound := AgentIdentityFromContext(ctx); bound.UserID == identity {
			user.Name = bound.UserName
		}
		return user
	}
	if !gatewayRunsAsServiceAccount() {
		return gatewaySelfUser()
	}
	claimed := AgentIdentityFromContext(ctx)
	if claimed.UserID == "" {
		return agentIdentityUser{}
	}
	return agentIdentityUser{ID: claimed.UserID, Name: claimed.UserName, Home: userScopedIdentityHome(claimed.UserID)}
}

// agentIdentityAccount is the account a uid's agent identity is keyed on
// (agentidentity.Inputs.Account): the name the host's account database
// gives the uid now, or while it cannot answer the last name it gave, so a
// uid handed to a new account gets new agent identities and a directory
// outage moves none (GAP-0314, GAP-0947). A per-user gateway's own account
// is named once at start, a sandbox's host user by its binding, and a SID's
// account is not part of its ID. A name the request claims never counts: a
// hook could pick the identity, a removed account's included.
func agentIdentityAccount(user agentIdentityUser) string {
	if user.Self || agentidentity.IsSID(agentidentity.NormalizeUserID(user.ID)) {
		return user.Name
	}
	if name := agentIdentityAccountName(user.ID); name != "" {
		return name
	}
	if user.Sandbox != "" {
		return user.Name
	}
	return ""
}

// agentIdentityAccountIncarnation is the account incarnation a uid's agent
// identity is keyed on besides its name (agentidentity.Inputs.Incarnation):
// "" for the first account the gateway saw hold the uid, and the token of
// any other one (agentIdentityIncarnation). One bare name, uid and home in
// two domains derived one agent ID, so the second account got the first
// one's match.agents profile and its row of the agent identities ledger
// (review of GAP-0947). A per-user gateway's own account and a SID are never
// handed on.
func agentIdentityAccountIncarnation(user agentIdentityUser) string {
	if user.Self || agentidentity.IsSID(agentidentity.NormalizeUserID(user.ID)) {
		return ""
	}
	return agentIdentityIncarnation(user.ID)
}

var gatewaySelf struct {
	once sync.Once
	user agentIdentityUser
}

// gatewaySelfUser is the account a per-user gateway runs as. Only that
// account can read the gateway token a hook authenticates with, so it is the
// verified user of every authenticated hook.
func gatewaySelfUser() agentIdentityUser {
	gatewaySelf.once.Do(func() {
		self := agentIdentityUser{Self: true, Verified: true}
		if current, err := osuser.Current(); err == nil && current != nil {
			self.ID, self.Name, self.Home = current.Uid, current.Username, current.HomeDir
		}
		if self.ID == "" {
			if uid := os.Getuid(); uid >= 0 {
				self.ID = strconv.Itoa(uid)
			}
		}
		// Named as every verified hook caller is: the account database's
		// name for the uid or SID. That keeps an SSSD user@realm but gives
		// the bare Windows account, not os/user's DOMAIN\user, so agent
		// identities agree with the other per-user views (GAP-0107).
		if name := userScopedIdentityName(self.ID); name != "" {
			self.Name = name
		}
		if self.Home == "" {
			self.Home, _ = os.UserHomeDir()
		}
		self.Name = sanitizeLLMEventUser(self.Name)
		gatewaySelf.user = self
	})
	return gatewaySelf.user
}

// The install roots of a sandbox and of a trusted connector name a runtime
// scope, not a folder in a home, so a root the agent claims never splits them.
const (
	sandboxInstallRootPrefix          = "openshell-sandbox:"
	trustedConnectorInstallRootPrefix = "trusted-connector:"
)

// installRootTakesClaims reports whether an agent's claimed config root is
// recorded beside installFP: only for a config root in a user's home.
func installRootTakesClaims(installFP string) bool {
	return !strings.HasPrefix(installFP, sandboxInstallRootPrefix) &&
		!strings.HasPrefix(installFP, trustedConnectorInstallRootPrefix)
}

// agentIdentityInstallFP is the connector's config root for user, as the
// gateway resolves it. Both per-user and service-account gateways use a
// stable root under the verified user's home; the gateway startup environment
// says nothing reliable about the connector installation. Runtime overrides
// are recorded only as install hints. A sandbox names its own install.
func agentIdentityInstallFP(connectorName string, user agentIdentityUser) string {
	if user.Sandbox != "" {
		return sandboxInstallRootPrefix + user.Sandbox
	}
	if user.Connector != "" {
		return trustedConnectorInstallRootPrefix + user.Connector
	}
	cfg := agentIdentityConfig.Load()
	if user.Self {
		switch strings.ToLower(strings.TrimSpace(connectorName)) {
		case "claudecode", "codex", "hermes", "opencode":
		default:
			return filepath.Clean(cfg.ConnectorHomeDir(connectorName))
		}
	}
	if user.Home == "" {
		return ""
	}
	return filepath.Join(user.Home, connectorConfigRootRelative(cfg, connectorName))
}

// connectorConfigRootRelative is the connector's config root relative to a
// home directory: the default root the connector uses, without any
// environment override, or "."+connector for a connector whose root lies
// outside the home.
func connectorConfigRootRelative(cfg *config.Config, connectorName string) string {
	// These roots have runtime environment overrides in ConnectorHomeDir.
	// They must not become part of a verified identity after a restart.
	switch strings.ToLower(strings.TrimSpace(connectorName)) {
	case "claudecode":
		return ".claude"
	case "codex":
		return ".codex"
	case "hermes":
		if runtime.GOOS == "windows" {
			return filepath.Join("AppData", "Local", "hermes")
		}
		return ".hermes"
	case "opencode":
		return filepath.Join(".config", "opencode")
	}
	if cached, ok := connectorConfigRootRel.Load(connectorName); ok {
		return cached.(string)
	}
	rel := "." + connectorName
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if candidate, err := filepath.Rel(home, cfg.ConnectorHomeDir(connectorName)); err == nil &&
			candidate != "." && !filepath.IsAbs(candidate) && candidate != ".." &&
			!strings.HasPrefix(candidate, ".."+string(filepath.Separator)) {
			rel = candidate
		}
	}
	connectorConfigRootRel.Store(connectorName, rel)
	return rel
}

// maxInstallHintBytes bounds the recorded hint.
const maxInstallHintBytes = 512

// claimedInstallHint returns the config root the agent's payload implies: an
// explicit config-dir field, or the root a transcript path lives under
// (<root>/projects/... for Claude Code, <root>/sessions/... for Codex). It is
// agent-controlled and only ever recorded as a hint.
func claimedInstallHint(payload map[string]interface{}) string {
	if payload == nil {
		return ""
	}
	hint := firstString(payload, "config_dir", "configDir", "claude_config_dir", "codex_home")
	if hint == "" {
		// Find the marker on a slash-normalized copy but cut the original, so a
		// Windows hint keeps its backslashes like the install root beside it.
		transcript := firstString(payload, "transcript_path", "transcriptPath")
		normalized := strings.ReplaceAll(transcript, `\`, "/")
		for _, marker := range []string{"/projects/", "/sessions/"} {
			if i := strings.Index(normalized, marker); i > 0 {
				hint = transcript[:i]
				break
			}
		}
	}
	hint = strings.TrimSpace(displaySafeText(hint))
	if hint == "" || len(hint) > maxInstallHintBytes {
		return ""
	}
	return hint
}

// displaySafeText replaces what makes agent-claimed text render other than
// it reads on an admin's terminal with a space: C0 and C1 controls, and the
// bidi overrides, isolates and marks and other invisible format characters
// stripZeroWidth drops (GAP-0380).
func displaySafeText(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 0x80 && r <= 0x9F) || (r > 0x7F && stripZeroWidth(string(r)) == "") {
			return ' '
		}
		return r
	}, stripLogInjectionRunes(s))
}

// hookSubagentID is the sub-agent a hook belongs to, or "" for the session's
// root agent. A sub-agent that runs in a child session already has its own
// session instance, so only a sub-agent sharing its parent's session needs
// one derived. Claude Code and Codex report agent_id only inside a
// sub-agent; other connectors are treated as sub-agent hooks only when they
// say so.
func hookSubagentID(req agentHookRequest) string {
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" || strings.TrimSpace(req.ChildSessionID) != "" {
		return ""
	}
	switch event := canonicalEvent(req.HookEventName); {
	case event == "subagentstart" || event == "subagentstop":
		return agentID
	case subagentOnlyAgentIDConnector(req.ConnectorName):
		// These connectors report agent_id only inside a sub-agent, on every
		// hook of it (GAP-0137), not only on its start and stop. Any other
		// agent id is one correlation minted or restored for the main agent
		// on a session or turn boundary; keying the instance on it moved
		// ais- whenever a new one was minted, as on a resume after a
		// gateway restart.
		if reported, _, _ := extractAgentIdentityFromHookPayload(req.Payload); strings.TrimSpace(reported) == agentID {
			return agentID
		}
		return ""
	case strings.TrimSpace(req.ParentAgentID) != "" && strings.TrimSpace(req.ParentAgentID) != agentID:
		return agentID
	}
	return ""
}

// subagentOnlyAgentIDConnector reports whether name's hooks carry agent_id
// only inside a sub-agent: the main agent's hooks carry none. Claude Code
// and Codex (0.159 and later) do. Any hook of such a connector that names an
// agent belongs to a child of the session's main agent, whatever the event.
func subagentOnlyAgentIDConnector(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "claudecode", "codex":
		return true
	}
	return false
}

// payloadNamesSubagent reports whether a hook of source names agentID in its
// own payload and source reports agent_id only inside a sub-agent. An agent
// id that correlation minted or restored for the main agent is not in the
// payload, so it never counts.
func payloadNamesSubagent(source, agentID string, payload map[string]interface{}) bool {
	if agentID == "" || !subagentOnlyAgentIDConnector(source) {
		return false
	}
	reported, _, _ := extractAgentIdentityFromHookPayload(payload)
	return strings.TrimSpace(reported) == agentID
}

var (
	agentIdentityIDPattern     = lazyregexp.New(`^agt-[0-9a-f]{16}$`)
	agentIdentityHostIDPattern = lazyregexp.New(`^[0-9a-f]{64}$`)
)

// agentRootText is a config root (defenseclaw.agent.install.root or
// .claimed_root) as it may be emitted: display safe and at most
// maxInstallHintBytes, or "" when longer, so no cut path is ever reported
// (claimedInstallHint drops a longer hint the same way). Windows backslashes
// are kept.
func agentRootText(s string) string {
	s = strings.TrimSpace(displaySafeText(s))
	if len(s) > maxInstallHintBytes {
		return ""
	}
	return s
}

// agentIdentityV8 is defenseclaw.agent.identity.id for a generated record,
// absent unless id has the registered shape.
func agentIdentityV8(id string) observability.Optional[string] {
	if !agentIdentityIDPattern.MatchString(id) {
		return observability.Absent[string]()
	}
	return observability.Present(id)
}

// agentIdentityV8FromContext is agentIdentityV8 of the hook path's identity.
func agentIdentityV8FromContext(ctx context.Context) observability.Optional[string] {
	id, _ := agentIdentityFromContext(ctx)
	return agentIdentityV8(id)
}

// agentIdentityV8Facts holds the generated v8 correlation attributes that
// accompany defenseclaw.agent.identity.id on logs and spans (never metric
// labels). All five are absent under Secure Client or when ID is absent.
type agentIdentityV8Facts struct {
	ID          observability.Optional[string]
	Verified    observability.Optional[bool]
	InstallRoot observability.Optional[string]
	ClaimedRoot observability.Optional[string]
	HostID      observability.Optional[string]
}

func agentIdentityV8FactsFromIdentity(id string, identity AgentIdentity) agentIdentityV8Facts {
	idOpt := agentIdentityV8(id)
	if !idOpt.IsPresent() {
		return agentIdentityV8Facts{}
	}
	out := agentIdentityV8Facts{ID: idOpt}
	if identity.IdentityID == id {
		out.Verified = observability.Present(identity.IdentityVerified)
		if root := agentRootText(identity.InstallRoot); root != "" {
			out.InstallRoot = observability.Present(root)
		}
		if claimed := agentRootText(identity.ClaimedRoot); claimed != "" {
			out.ClaimedRoot = observability.Present(claimed)
		}
	}
	if host := agentIdentityHostID(); host != "" {
		out.HostID = observability.Present(host)
	}
	return out
}

// agentIdentityHostID is host.id: this machine's hash
// (agentidentity.HostMachineHash), never the raw machine ID, and only when it
// comes from the platform machine ID; the hostname fallback the agent ID uses
// is not a verified host fact. It is the host's even for an Agent Substrate
// actor, whose agent ID is keyed on a fixed namespace instead of the machine.
func agentIdentityHostID() string {
	if machine, verified := agentidentity.HostMachineHash(); verified && agentIdentityHostIDPattern.MatchString(machine) {
		return machine
	}
	return ""
}

func agentIdentityV8FactsFromContext(ctx context.Context) agentIdentityV8Facts {
	identity := AgentIdentityFromContext(ctx)
	return agentIdentityV8FactsFromIdentity(identity.IdentityID, identity)
}

func agentIdentityV8FactsForTraffic(ctx context.Context, identity AgentIdentity) agentIdentityV8Facts {
	return agentIdentityV8FactsFromIdentity(agentIdentityIDForTraffic(ctx, identity), identity)
}

var v8AgentIdentityFieldNames = [...]string{
	"DefenseClawAgentIdentityID",
	"DefenseClawAgentIdentityVerified",
	"DefenseClawAgentInstallRoot",
	"DefenseClawAgentInstallClaimedRoot",
	"HostID",
}

var v8AgentIdentityFieldIndex sync.Map // reflect.Type -> [5]int

func v8AgentIdentityIndexes(t reflect.Type) [len(v8AgentIdentityFieldNames)]int {
	if cached, ok := v8AgentIdentityFieldIndex.Load(t); ok {
		return cached.([len(v8AgentIdentityFieldNames)]int)
	}
	var indexes [len(v8AgentIdentityFieldNames)]int
	for i, name := range v8AgentIdentityFieldNames {
		indexes[i] = -1
		if field, ok := t.FieldByName(name); ok && len(field.Index) == 1 {
			indexes[i] = field.Index[0]
		}
	}
	v8AgentIdentityFieldIndex.Store(t, indexes)
	return indexes
}

func (f agentIdentityV8Facts) applyTo(input any) {
	if !f.ID.IsPresent() {
		return
	}
	value := reflect.ValueOf(input)
	for value.Kind() == reflect.Pointer && !value.IsNil() && value.Elem().Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return
	}
	target := value.Elem()
	indexes := v8AgentIdentityIndexes(target.Type())
	setStr := func(idx int, opt observability.Optional[string]) {
		if idx < 0 || !opt.IsPresent() {
			return
		}
		field := target.Field(idx)
		if field.CanSet() && field.Type() == reflect.TypeOf(opt) {
			field.Set(reflect.ValueOf(opt))
		}
	}
	setStr(indexes[0], f.ID)
	if indexes[1] >= 0 && f.Verified.IsPresent() {
		field := target.Field(indexes[1])
		if field.CanSet() && field.Type() == reflect.TypeOf(f.Verified) {
			field.Set(reflect.ValueOf(f.Verified))
		}
	}
	setStr(indexes[2], f.InstallRoot)
	setStr(indexes[3], f.ClaimedRoot)
	setStr(indexes[4], f.HostID)
}

// inventoryAgentIdentityID is the agent identity of the install of
// connectorName that userID, recorded as userName, owns: the ID the hook
// path derives for that user's hooks, so an inventory record joins the
// agent's decisions. "" when it cannot be derived, and for a record of an
// account whose uid another account holds now: the uid's home is then the
// new account's, not the install the record is about (GAP-0947).
func inventoryAgentIdentityID(connectorName, userID, userName string) string {
	connectorName = strings.ToLower(strings.TrimSpace(connectorName))
	if ManagedEnterpriseActive() || connectorName == "" || userID == "" {
		return ""
	}
	user := agentIdentityUser{ID: userID, Home: userScopedIdentityHome(userID)}
	if self := gatewaySelfUser(); !gatewayRunsAsServiceAccount() && self.ID == userID {
		user = self
	}
	account := agentIdentityAccount(user)
	if agentidentity.UIDReassigned(userID, userName, account) {
		return ""
	}
	machine, _ := agentidentity.HostMachineHash()
	return agentidentity.AgentID(agentidentity.Inputs{
		MachineHash: machine, UserID: agentidentity.NormalizeUserID(user.ID), Account: account,
		Connector: connectorName, InstallFP: agentIdentityInstallFP(connectorName, user),
		Incarnation: agentIdentityAccountIncarnation(user),
	})
}

// openClawInspectIdentity joins a token-authenticated, per-user OpenClaw
// inspect call to the same install identity its hook-based peers derive. The
// plugin's agent and session headers remain correlation claims; the install
// identity comes only from the gateway's verified subject.
func openClawInspectIdentity(ctx context.Context, connectorName string) context.Context {
	if connectorName != "openclaw" || !identityFactsEnabled.Load() || ManagedEnterpriseActive() {
		return ctx
	}
	subject, ok := verifiedSubjectFromContext(ctx)
	if !ok {
		return ctx
	}
	facts := resolveHookAgentIdentity(ctx, agentHookRequest{ConnectorName: connectorName})
	if !facts.Verified || facts.ID == "" || facts.UserID != agentidentity.NormalizeUserID(subject.UserID) {
		return ctx
	}
	identity := AgentIdentityFromContext(ctx)
	identity.IdentityID, identity.IdentityVerified = facts.ID, true
	identity.InstallRoot = agentRootText(facts.InstallFP)
	identity.ClaimedRoot = facts.InstallHint
	// The session's agent instance (ais-) is assigned here from the verified
	// identity and the session, as on the hook path, so the inspect audit row
	// and the findings it raises carry one key that a later request cannot
	// reuse for another identity. The plugin's agent ID stays a claim.
	if session := SessionIDFromContext(ctx); session != "" {
		if reg := SharedAgentRegistry(); reg != nil {
			if resolved, _ := reg.ResolveForAgentIdentity(ctx, facts.ID, session, identity.AgentID); resolved.AgentInstanceID != "" {
				identity.AgentInstanceID = resolved.AgentInstanceID
			}
		}
	}
	if identity.AgentID == "" {
		identity.AgentID = facts.ID
	}
	ctx = ContextWithAgentIdentity(ctx, identity)
	return refreshAuditEnvelopeFromIdentity(ctx, SessionIDFromContext(ctx), identity)
}

// withSessionAgentInstance joins a request outside the hook path (the Codex
// notify webhook) to the agent instance its session was seen under on the hook
// path, on the audit envelope, so its records carry the same ais- as the
// session's hook records. Like agentIdentityIDForTraffic it is a join, not a
// verification: it never sets the identity on the context (GAP-0203).
func withSessionAgentInstance(ctx context.Context, sessionID string) context.Context {
	identityID := agentIdentityIDForTraffic(ctx, AgentIdentityFromContext(ctx))
	if identityID == "" {
		return ctx
	}
	// The hook path keys a sandbox's sessions apart from the host's, so the
	// join must use the same key or it never finds a sandboxed session.
	instance := SharedAgentRegistry().peekAgentInstance(identityID, sandboxSessionStateKey(ctx, sessionID))
	if instance == "" {
		return ctx
	}
	return refreshAuditEnvelopeFromIdentity(ctx, "", AgentIdentity{AgentInstanceID: instance})
}

// agentIdentityIDForTraffic is the agent identity of a request outside the
// hook path (the LLM proxy, guardrail evaluate): the identity on ctx, else
// the one identity its session was seen under on the hook path. The session
// link is a join, not a verification, so it never feeds
// agentIdentityFromContext.
func agentIdentityIDForTraffic(ctx context.Context, identity AgentIdentity) string {
	if ctx.Value(acpUnboundAgentContextKey{}) != nil {
		return ""
	}
	return agentIdentityIDForSession(ctx, identity, firstNonEmpty(SessionIDFromContext(ctx), audit.EnvelopeFromContext(ctx).SessionID))
}

// agentIdentityIDForSession is agentIdentityIDForTraffic for traffic that
// names its session itself, as a native OTLP record does.
func agentIdentityIDForSession(ctx context.Context, identity AgentIdentity, sessionID string) string {
	if identity.IdentityID != "" {
		return identity.IdentityID
	}
	// A session id is caller supplied. The registry has no verified owner
	// mapping for a session-only join, so a shared gateway cannot attribute
	// its hook identity to another request by that id alone.
	if serviceAccountGatewayFromContext(ctx) || gatewayRunsAsServiceAccount() {
		return ""
	}
	reg := SharedAgentRegistry()
	if reg == nil {
		return ""
	}
	return reg.AgentIdentityForSession(ctx, sessionID)
}
