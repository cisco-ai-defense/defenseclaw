// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"

	osuser "os/user"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sandboxauth"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// llmEventUser is the end-user attribution DefenseClaw attaches to one v8
// record. Every field is optional; an unattributed record is emitted rather
// than a wrongly attributed one.
type llmEventUser struct {
	ID     string
	IDKind string
	Name   string
	Email  string
	// observedOwnerVerified is set only from the live, verified Secure Client caller.
	observedOwnerVerified bool
	// Identity is the directory and session attribution of the same
	// account (identity_subject.go); empty under Secure Client.
	Identity *llmEventIdentity
}

// userEmailCollectionEnabled mirrors ai_discovery.include_user_email at the
// gateway-package level so the two emission sites can consult it without
// threading config through every hook and inventory call path.
//
// Wired from ai_discovery by NewSidecar and applyConfigReload, alongside
// setManagedEnterpriseRedactionPosture. Reads use atomic.Bool so request hot
// paths stay lock-free.
var userEmailCollectionEnabled atomic.Bool

// SetUserEmailCollectionEnabled records whether identity telemetry may carry
// the end-user email address. Set from the ai_discovery wiring; tests may
// toggle it under t.Cleanup. Idempotent and atomic.
func SetUserEmailCollectionEnabled(v bool) { userEmailCollectionEnabled.Store(v) }

// UserEmailCollectionEnabled reports the flag set by
// SetUserEmailCollectionEnabled. Off means the address is never attached to a
// record, so a deployment whose privacy review has not approved collecting it
// emits the uid or SID and the account name alone.
func UserEmailCollectionEnabled() bool { return userEmailCollectionEnabled.Load() }

// managedServiceHosted records that the running deployment is
// managed_enterprise, in any profile. A managed gateway runs as a service
// account (LocalSystem or NT SERVICE\DefenseClawGateway on Windows, a daemon
// account on macOS, the defenseclaw account on Linux), so its own OS identity
// and home never describe the person using an agent. ManagedEnterpriseActive
// is narrower: it is the Secure Client AI Defense-only posture, which a
// standalone deployment does not run, so it cannot answer this question.
//
// Wired from deployment_mode by NewSidecar and applyConfigReloadSnapshot.
var managedServiceHosted atomic.Bool

// setManagedServiceHosted records whether the gateway runs as a managed
// service account. Tests may toggle it under t.Cleanup.
func setManagedServiceHosted(v bool) { managedServiceHosted.Store(v) }

// gatewayRunsAsServiceAccount reports whether the gateway's own OS identity
// belongs to a service principal rather than to the end user.
func gatewayRunsAsServiceAccount() bool {
	return managedServiceHosted.Load() || ManagedEnterpriseActive()
}

// resolveHookUserIdentity determines which end user a hook event belongs to.
//
// Precedence is deliberate. An authenticated request's verified subject is
// bound onto its agent identity (attachVerifiedSubject) and always wins.
// Otherwise the identity headers come from the hook process, which is the
// only participant that runs inside the user's session, so they are
// preferred. The hook payload is agent-controlled and is consulted only as a
// fallback for connectors that report a user natively. Both are attribution
// evidence, not authentication: the gateway's loopback listener is reachable
// by any local process.
func resolveHookUserIdentity(ctx context.Context, connector string, payload map[string]interface{}) llmEventUser {
	user := resolveHookUser(ctx, payload)
	if !isSandboxHookRequest(ctx) {
		// A sandbox payload is agent-controlled end to end: the binding's
		// host user is the only attribution, and no address is inferred.
		user.Email = hookUserEmail(connector, payload)
	}
	user.Identity = requestIdentityFor(ctx, user.ID)
	return user
}

// resolveHookUser resolves the identifier and account name without touching
// the filesystem. Callers that only need a registry join key use this: the
// address lookup in resolveHookUserIdentity reads a credential file, which is
// wasted work on a path that has nowhere to put the result.
func resolveHookUser(ctx context.Context, payload map[string]interface{}) llmEventUser {
	if user, ok := substrateRequestUser(ctx); ok {
		return user
	}
	if binding, ok := sandboxauth.FromContext(ctx); ok {
		return sandboxRequestUser(ctx, binding)
	}
	fromHeaders := AgentIdentityFromContext(ctx)
	// The two sources are ranked as pairs rather than field by field. The hook
	// helper omits the name header on its own whenever the account name fails
	// its allowlist, so merging per field would pair that hook's OS account id
	// with a name the agent supplied — a record naming one account and
	// identifying another.
	if fromHeaders.UserID != "" || fromHeaders.UserName != "" {
		return newLLMEventUser(fromHeaders.UserID, fromHeaders.UserName, fromHeaders.UserIDKind != "")
	}
	payloadID, payloadName := userFieldsFromHookPayload(payload)
	return newUntrustedLLMEventUser(payloadID, payloadName)
}

// resolveHTTPUserIdentity determines the end user behind a proxied or ingested
// HTTP request. The email is not resolved here: this path serves LLM proxy and
// OTLP ingest traffic, where the caller is a library rather than a connector
// with a local credential file to read.
func resolveHTTPUserIdentity(r *http.Request, rawBody []byte) llmEventUser {
	var user llmEventUser
	if su, ok := substrateRequestUser(r.Context()); ok {
		user = su
	} else if binding, ok := sandboxauth.FromContext(r.Context()); ok {
		user = sandboxRequestUser(r.Context(), binding)
	} else if subject, ok := verifiedSubjectFromContext(r.Context()); ok {
		// An authenticated caller's headers and body are claims; the
		// verified subject is who it is.
		user = newTrustedLLMEventUser(subject.UserID, subject.UserName)
	} else {
		user = resolveHTTPUser(r, rawBody)
	}
	user.Identity = requestIdentityFor(r.Context(), user.ID)
	return user
}

// sandboxRequestUser is the user the records of a sandbox request name. A
// verified Agent Substrate actor's records name its person, the subject the
// actor listener attached from the registration (attachSubstrateSubject):
// user.id, its namespace and directory facts at assurance verified with
// the sign-in source (requestIdentityFor). user.name is the bare name, as
// on the host's verified path: the email-shaped principal is a directory
// fact, never the name (substrate-1 GAP-0263). An actor with no bound person
// names nobody. Neither is the binding's host user: a Substrate binding has
// none, and the local fallback named the gateway pod's own account (uid
// 65532, nonroot) on every actor row (substrate-1 GAP-0263). Any other
// sandbox names the host user its binding recorded.
func sandboxRequestUser(ctx context.Context, binding sandboxauth.Binding) llmEventUser {
	if subject, ok := verifiedSubjectFromContext(ctx); ok && isSubstrateSubjectSource(subject.Source) {
		return llmEventUser{ID: subject.UserID, IDKind: subject.IDKind,
			Name: useridentity.BareAccountName(sanitizeLLMEventUser(subject.UserName))}
	}
	if _, ok := substrateActorFrom(ctx); ok {
		return llmEventUser{}
	}
	userID, _, userName := sandboxBindingUser(binding)
	return newLLMEventUser(userID, userName, userID != "")
}

func resolveHTTPUser(r *http.Request, rawBody []byte) llmEventUser {
	trustedID := r.Header.Get(llmEventUserIDHeader)
	trustedName := r.Header.Get(llmEventUserNameHeader)
	if trustedID != "" || trustedName != "" {
		return newTrustedLLMEventUser(trustedID, trustedName)
	}

	userID := firstNonEmpty(
		r.Header.Get("X-User-Id"),
		r.Header.Get("X-User-ID"),
		r.Header.Get("X-User"),
	)
	userName := firstNonEmpty(
		r.Header.Get("X-User-Name"),
		r.Header.Get("X-Username"),
	)
	// Keep each identity pair from one source. A partial header identity must
	// not be completed with an agent-controlled body field that can name a
	// different account.
	if userID != "" || userName != "" {
		return newUntrustedLLMEventUser(userID, userName)
	}
	if len(rawBody) > 0 {
		var body struct {
			User     string `json:"user"`
			UserID   string `json:"user_id"`
			UserName string `json:"user_name"`
			Username string `json:"username"`
		}
		if json.Unmarshal(rawBody, &body) == nil {
			userID = firstNonEmpty(body.UserID, body.User)
			userName = firstNonEmpty(body.UserName, body.Username)
		}
	}
	return newUntrustedLLMEventUser(userID, userName)
}

// substrateRequestUser is the user of a verified Agent Substrate actor's
// request (GAP-0485): the person or CI workload the launcher verified and
// bound to the actor (attachSubstrateSubject), so the record carries its
// principal, defenseclaw.user.identity.source and verified assurance.
// The actor's binding names no host
// account, and the gateway pod's own account (the fallback of an empty
// pair) is never the user of an actor's record: an actor with no bound
// person has no user. ok is false for a request that is not an actor's.
func substrateRequestUser(ctx context.Context) (llmEventUser, bool) {
	if _, ok := substrateActorFrom(ctx); !ok {
		return llmEventUser{}, false
	}
	subject, ok := verifiedSubjectFromContext(ctx)
	if !ok || !isSubstrateSubjectSource(subject.Source) {
		return llmEventUser{}, true
	}
	user := newTrustedLLMEventUser(subject.UserID, subject.UserName)
	user.IDKind = subject.IDKind
	return user, true
}

func newTrustedLLMEventUser(userID, userName string) llmEventUser {
	return newLLMEventUser(userID, userName, true)
}

func newUntrustedLLMEventUser(userID, userName string) llmEventUser {
	return newLLMEventUser(userID, userName, false)
}

// newLLMEventUser sanitizes a resolved pair and applies the local fallback.
// Identifier namespaces are emitted only for OS-derived transport identity;
// a numeric application-level user value is not proof of a POSIX uid.
func newLLMEventUser(userID, userName string, trustedID bool) llmEventUser {
	userID = sanitizeLLMEventUser(userID)
	userName = sanitizeLLMEventUser(userName)
	if trustedID && identityFactsEnabled.Load() {
		// New identity records use a bare account name. Secure Client keeps
		// the qualified passwd name that main reports.
		userName = verifiedAccountName(userID, userName)
	}
	if userID == "" && userName == "" {
		userID, userName = localProcessUser()
		trustedID = userID != ""
	}
	idKind := ""
	if trustedID {
		idKind = useridentity.KindForID(userID)
	}
	return llmEventUser{
		ID:     userID,
		IDKind: idKind,
		Name:   userName,
	}
}

func localAccountName(name string) string {
	if identityFactsEnabled.Load() {
		return useridentity.BareAccountName(name)
	}
	return name
}

func processAccountName(name string) string {
	if identityFactsEnabled.Load() {
		return useridentity.BareAccountName(name)
	}
	// main strips only a Windows-style domain prefix here.
	name = strings.TrimSpace(name)
	if idx := strings.LastIndexByte(name, '\\'); idx >= 0 && idx+1 < len(name) {
		return name[idx+1:]
	}
	return name
}

// localProcessUser reports the gateway's own OS user, and only when that is
// meaningful.
//
// Under a managed install, in either profile, the gateway runs as a service
// account (see managedServiceHosted), so its own identity is not the end
// user's, and reporting it would attribute every event on a multi-user
// endpoint to one service principal. Under an unmanaged install the gateway
// runs as the person using it, and its identity is the right answer for
// traffic that carries none of its own.
func localProcessUser() (string, string) {
	if gatewayRunsAsServiceAccount() {
		return "", ""
	}
	current, err := osuser.Current()
	if err != nil || current == nil {
		return "", ""
	}
	return sanitizeLLMEventUser(firstNonEmpty(current.Uid, current.Username)),
		sanitizeLLMEventUser(firstNonEmpty(processAccountName(current.Username), current.Name, current.Uid))
}

// userFieldsFromHookPayload pulls the user fields a connector may report in
// its own hook JSON. It performs no fallback: the caller ranks these below the
// hook's identity headers.
func userFieldsFromHookPayload(payload map[string]interface{}) (string, string) {
	if payload == nil {
		return "", ""
	}
	userID := firstNonEmpty(
		stringMapValue(payload, "user_id"),
		stringMapValue(payload, "user"),
		stringMapValue(payload, "actor"),
		stringMapValue(payload, "login"),
	)
	if userID == "" {
		if email := strings.TrimSpace(strings.ToLower(stringMapValue(payload, "user_email"))); email != "" {
			userID = stableLLMEventID("user", email)
		}
	}
	userName := firstNonEmpty(
		stringMapValue(payload, "user_name"),
		stringMapValue(payload, "username"),
		stringMapValue(payload, "user_login"),
	)
	return userID, userName
}

// hookUserEmail resolves the signed-in account for one hook event, and only
// from what the event itself carries.
//
// The address also lives in a file under the user's profile, but reading it
// needs a profile directory, and the only one available here would be derived
// from the user id the request supplied. Nothing authenticates that claim: the
// loopback listener is reachable by any local process holding a hook token,
// and hook tokens are scoped per connector rather than per user. A local
// account could therefore name another user's uid or SID and have the gateway
// — running as a service account under a managed install — open that profile's
// credential file and stamp its owner's address onto the caller's own event.
//
// The per-user inventory pass reads the same files without that exposure,
// because there the profile comes from the operator-configured roots and its
// owner is resolved by stat'ing the directory. That is where a file-backed
// address is attributed; see inventoryHomeOwner.
func hookUserEmail(connector string, payload map[string]interface{}) string {
	connector = strings.TrimSpace(connector)
	if connector == "" || !UserEmailCollectionEnabled() {
		return ""
	}
	// Cursor is currently the only connector that reports an address in its
	// hook payload. Avoid repeatedly marshalling large tool-result payloads for
	// every other connector only to receive ErrNoEmail.
	if !strings.EqualFold(connector, "cursor") {
		return ""
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	email, err := useridentity.EmailFromPayloadForConnector(connector, raw)
	if err != nil {
		return ""
	}
	return email
}

// v8UserEmailPattern mirrors the normalization override the telemetry registry
// declares for defenseclaw.user.email.
//
// It is duplicated here on purpose. The registry pattern is stricter than what
// useridentity accepts — it requires a dotted TLD — and a value the builder
// rejects is a build failure, not a dropped field. Checking first means an
// unusual address costs the record its email attribute rather than the whole
// record.
var v8UserEmailPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$`)

// v8UserEmailMaxBytes is the registry's max_utf8_bytes for the same attribute.
const v8UserEmailMaxBytes = 254

// v8UserEmail renders an address for a v8 builder input.
func v8UserEmail(email string) observability.Optional[string] {
	email = strings.TrimSpace(email)
	if email == "" || len(email) > v8UserEmailMaxBytes || !v8UserEmailPattern.MatchString(email) {
		return observability.Absent[string]()
	}
	return observability.Present(email)
}

// v8UserName renders the account name for defenseclaw.user.name through the
// shared normaliser (observability.UserName): a name in any script is kept
// when the gateway collects identity facts, and an ASCII name, and every name
// under Secure Client, keeps the rule of the producer.
func v8UserName(name string, ascii func(string) observability.Optional[string]) observability.Optional[string] {
	return observability.UserName(name, ascii)
}

// v8UserIDKind renders the id namespace for a v8 builder input. The attribute
// is a closed enum. Nested endpoint health targets use their own OS-only
// namespace, derived separately from the guardian target's account ID.
func v8UserIDKind(kind string) observability.Optional[string] {
	switch kind {
	case useridentity.KindWindowsSID, useridentity.KindPOSIXUID, substrateSubjectIDKind, substrateKubeUserIDKind:
		return observability.Present(kind)
	default:
		return observability.Absent[string]()
	}
}
