// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

var ErrModeMismatch = errors.New("ACP runtime mode does not match central policy")

// ErrGatewayNotReady is an authenticated HTTP 503: the gateway answered but
// cannot evaluate yet, for example while it loads the config change of an
// acp setup that just turned the guard on (GAP-2135).
var ErrGatewayNotReady = errors.New("ACP gateway is not ready to evaluate")

// ErrCredentialRejected is a gateway that refused the guard's ACP credential
// (HTTP 401 with no authenticated answer): it was revoked, replaced or never
// issued. It keeps the text the guard always logged.
var ErrCredentialRejected = errors.New("ACP gateway challenge authentication failed")

// ErrResponseAuthentication is an answer of the challenge or of an
// evaluation whose MAC does not verify: it is not known to come from the
// gateway, so it is never read as an outage (a managed guard refuses the
// frame and forgets an open fail mode).
var ErrResponseAuthentication = errors.New("ACP gateway response authentication failed")

// responseAuthError keeps the text the guard logged for each answer that
// failed authentication, as an ErrResponseAuthentication.
type responseAuthError string

func (e responseAuthError) Error() string        { return string(e) }
func (e responseAuthError) Is(target error) bool { return target == ErrResponseAuthentication }

// ErrBindingRefused is an authenticated HTTP 403: the gateway refused the
// client, agent or profile of this editor entry, for example after the
// administrator moved the pair to another profile. It used to read as a
// gateway that did not answer (GAP-0723, GAP-0354).
var ErrBindingRefused = errors.New("ACP gateway refused this editor entry")

// The reasons a gateway gives for a refused binding.
const (
	// RefusalProfileChanged: the pair now resolves to another profile.
	RefusalProfileChanged = "acp_profile_changed"
	// RefusalCredentialBinding: a managed credential was enrolled for
	// another binding than the one the guard asks for.
	RefusalCredentialBinding = "acp_credential_binding"
	// RefusalBinding: the binding is disabled or outside its profile.
	RefusalBinding = "acp_binding_refused"
	// RefusalEmergencyStop: an active Emergency Stop directive halted this session.
	RefusalEmergencyStop = "emergency_stop"
)

// BindingRefusedError is ErrBindingRefused with what the gateway said.
type BindingRefusedError struct {
	Code    string
	Message string
	// Profile and Mode are the profile the pair resolves to now.
	Profile, Mode string
	// CredentialProfile is the profile a managed credential was enrolled for.
	CredentialProfile string
}

func (e *BindingRefusedError) Error() string { return "ACP evaluator returned HTTP 403: " + e.Message }
func (e *BindingRefusedError) Unwrap() error { return ErrBindingRefused }

// refusalName keeps a name the gateway sent printable and bounded.
func refusalName(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 64 || !credentialScopeRE.MatchString(value) {
		return ""
	}
	return value
}

// ErrCredentialOtherAccount is an authenticated HTTP 401: the credential is
// valid, but was issued to another account than the one running the guard.
// It read as a revoked credential (GAP-0690).
var ErrCredentialOtherAccount = errors.New("ACP credential was issued to another account")

// RefusalOtherAccount is the code of that refusal.
const RefusalOtherAccount = "acp_credential_other_account"

// otherAccountRefusal reports a signed 401 that says the credential belongs
// to another account.
func otherAccountRefusal(status int, payload []byte) bool {
	var refusal struct {
		Code string `json:"code"`
	}
	return status == http.StatusUnauthorized && json.Unmarshal(payload, &refusal) == nil && refusal.Code == RefusalOtherAccount
}

// ErrACPDisabled is an authenticated HTTP 503 that says the ACP guard is
// turned off in the configuration. It is also ErrGatewayNotReady, as it was.
var ErrACPDisabled = errors.New("ACP guard is not enabled")

// acpDisabledError is ErrACPDisabled with the text and ErrGatewayNotReady
// identity the guard reported before it told the two apart.
type acpDisabledError struct{ status int }

func (e acpDisabledError) Error() string {
	return fmt.Sprintf("%v: ACP evaluator returned HTTP %d", ErrGatewayNotReady, e.status)
}

func (e acpDisabledError) Is(target error) bool {
	return target == ErrGatewayNotReady || target == ErrACPDisabled
}

// GatewayRefusedError is an authenticated answer other than a verdict that
// no more specific error names: the gateway was reached and refused the
// evaluation (for example HTTP 400 with its reason). It is not an outage and
// the editor is told what the gateway said, not that it did not answer.
type GatewayRefusedError struct {
	Status  int
	Message string
}

func (e *GatewayRefusedError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("ACP evaluator returned HTTP %d", e.Status)
	}
	return fmt.Sprintf("ACP evaluator returned HTTP %d: %s", e.Status, e.Message)
}

// marshalEvaluation encodes an evaluation without HTML escaping, so a frame
// the guard accepted reaches the gateway at its own size: escaped, a frame
// full of "<", ">" or "&" grew up to six times and the gateway refused it as
// larger than an ACP frame (GAP-1327).
func marshalEvaluation(in Evaluation) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(in); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

type Evaluation struct {
	Profile   string          `json:"profile"`
	Mode      Mode            `json:"mode"`
	AgentID   string          `json:"agent_id"`
	ClientID  string          `json:"client_id"`
	Direction Direction       `json:"direction"`
	Surface   Surface         `json:"surface"`
	Method    string          `json:"method,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	Aggregate bool            `json:"aggregate,omitempty"`
	// SessionCWD is the working directory the editor gave the session the
	// frame belongs to (session/new, session/load), as the guard saw it. A
	// terminal/create or a tool call that names no directory of its own runs
	// there, and its command is judged there (rel-1-0-10:GAP-0297). Empty
	// when the guard did not see the session start.
	SessionCWD string `json:"session_cwd,omitempty"`
	// ToolCallState holds the fields (kind, title, rawInput, locations) of
	// the tool call a session/update or a session/request_permission frame
	// names, as the agent reported them before this frame. The editor applies
	// a ToolCallUpdate onto the tool_call it names, so a frame that omits the
	// kind is the call that report gave (rel-1-0-10:GAP-0330).
	ToolCallState json.RawMessage `json:"tool_call_state,omitempty"`
}

type Verdict struct {
	Action     string `json:"action"`
	RawAction  string `json:"raw_action,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Reason     string `json:"reason,omitempty"`
	WouldBlock bool   `json:"would_block,omitempty"`
	// FailMode is the ACP profile's explicit fail_mode in the gateway's
	// config for an observe-mode profile: "open", "closed", or empty when
	// unset (action mode is always closed). A standalone managed guard in
	// observe mode lets a frame it could not evaluate through only after an
	// authenticated verdict of that session said "open"; any observe guard
	// refuses it after one said "closed" (observeRefuses, owner decision
	// 2026-10-20).
	FailMode string `json:"fail_mode,omitempty"`
	// Enforced marks a block the gateway enforces in every mode (identity
	// uncertainty): an observe-mode guard refuses the frame too instead of
	// passing it on as a would-block (GAP-2103).
	Enforced bool `json:"enforced,omitempty"`
}

// JudgedBlock reports a verdict that blocks or would have blocked: a block,
// the raw block of a frame allowed in observe mode, or the block of a tool
// call report the gateway allowed as an alert that would have blocked.
func (v Verdict) JudgedBlock() bool {
	return v.Action == "block" || v.RawAction == "block" || v.WouldBlock
}

type Evaluator interface {
	Evaluate(context.Context, Evaluation) (Verdict, error)
}

type AllowEvaluator struct{}

func (AllowEvaluator) Evaluate(context.Context, Evaluation) (Verdict, error) {
	return Verdict{Action: "allow", RawAction: "allow"}, nil
}

type HTTPEvaluator struct {
	endpoint          string
	challengeEndpoint string
	token             string
	client            *http.Client
}

type httpGatewayChallenge struct {
	ServerNonce string `json:"server_nonce"`
}

func NewHTTPEvaluator(endpoint, token string) (*HTTPEvaluator, error) {
	return newHTTPEvaluator(endpoint, token, false)
}

// NewManagedHTTPEvaluator is for an administrator-owned gateway service. It
// verifies the process behind the accepted socket before sending a challenge.
func NewManagedHTTPEvaluator(endpoint, token string) (*HTTPEvaluator, error) {
	return newHTTPEvaluator(endpoint, token, true)
}

func newHTTPEvaluator(endpoint, token string, managed bool) (*HTTPEvaluator, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("ACP evaluator endpoint must be an http loopback URL")
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("ACP evaluator endpoint must use a literal loopback address")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/api/v1/acp/evaluate"
	}
	challengeURL := *u
	challengeURL.Path = "/api/v1/acp/challenge"
	var client *http.Client
	if managed {
		client, err = managedGatewayClientFactory(10*time.Second, u.Host, managedGatewayServiceName())
		if err != nil {
			return nil, fmt.Errorf("verify managed ACP gateway transport: %w", err)
		}
	} else {
		// Authenticate the accepted socket before even the challenge's MAC
		// or the encrypted evaluation crosses a per-user account boundary.
		client, err = hookexec.NewPerUserGatewayHTTPClient(10*time.Second, u.Host)
		if err != nil {
			return nil, err
		}
	}
	return &HTTPEvaluator{
		endpoint:          u.String(),
		challengeEndpoint: challengeURL.String(),
		token:             token,
		client:            client,
	}, nil
}

var managedGatewayClientFactory = hookexec.NewManagedEnterpriseGatewayHTTPClient

func managedGatewayServiceName() string {
	switch runtime.GOOS {
	case "linux":
		return "defenseclaw-gateway.service"
	case "darwin":
		if secureClientHost() {
			return "com.cisco.secureclient.defenseclaw"
		}
		return "com.cisco.defenseclaw.gateway"
	default:
		return managed.StandaloneWindowsGatewaySvc
	}
}

func (e *HTTPEvaluator) Evaluate(ctx context.Context, in Evaluation) (Verdict, error) {
	keyID := HTTPAuthKeyID(e.token)
	challengeNonce, serverNonce, err := e.authenticateGateway(ctx, keyID)
	if err != nil {
		return Verdict{}, err
	}
	body, err := marshalEvaluation(in)
	if err != nil {
		return Verdict{}, err
	}
	requestNonce, err := NewHTTPAuthNonce()
	if err != nil {
		return Verdict{}, fmt.Errorf("create ACP evaluator request nonce: %w", err)
	}
	evaluationURL, err := url.Parse(e.endpoint)
	if err != nil {
		return Verdict{}, err
	}
	ciphertext, err := SealHTTPPayload(
		e.token, keyID, challengeNonce, serverNonce, requestNonce,
		http.MethodPost, evaluationURL.Path, body,
	)
	if err != nil {
		return Verdict{}, fmt.Errorf("encrypt ACP evaluation: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(ciphertext))
	if err != nil {
		return Verdict{}, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-DefenseClaw-Client", "defenseclaw-acp/1.0")
	// The guard runs as the user inside the IDE's session, so it reports
	// the session the way the hook runner does (claimed, never authority).
	// On a Secure Client host the hooks collect no session facts and the
	// guard collects none either: no klist, nothing written in the home
	// (issue #1092).
	if !secureClientHost() {
		if facts := useridentity.CurrentSessionFactsHeader(); facts != "" {
			req.Header.Set(useridentity.SessionFactsHeader, facts)
		}
	}
	req.Header.Set(AuthKeyIDHeader, keyID)
	req.Header.Set(AuthNonceHeader, requestNonce)
	req.Header.Set(AuthChallengeNonceHeader, challengeNonce)
	req.Header.Set(AuthServerNonceHeader, serverNonce)
	req.Header.Set(AuthRequestMACHeader, HTTPRequestMAC(e.token, keyID, requestNonce, req.Method, req.URL.Path, ciphertext))
	resp, err := e.client.Do(req)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, (64<<10)+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return Verdict{}, fmt.Errorf("read ACP verdict: %w", err)
	}
	if len(payload) > 64<<10 {
		return Verdict{}, errors.New("ACP evaluator response is too large")
	}
	if !VerifyHTTPResponseMAC(e.token, keyID, requestNonce, resp.StatusCode, payload, resp.Header.Get(AuthResponseMACHeader)) {
		return Verdict{}, responseAuthError("ACP evaluator response authentication failed")
	}
	if resp.StatusCode == http.StatusConflict {
		return Verdict{}, ErrModeMismatch
	}
	if otherAccountRefusal(resp.StatusCode, payload) {
		return Verdict{}, ErrCredentialOtherAccount
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		var refusal struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(payload, &refusal) == nil && refusal.Error == ErrACPDisabled.Error() {
			return Verdict{}, acpDisabledError{status: resp.StatusCode}
		}
		return Verdict{}, fmt.Errorf("%w: ACP evaluator returned HTTP %d", ErrGatewayNotReady, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusForbidden {
		var refusal struct {
			Error             string `json:"error"`
			Code              string `json:"code"`
			Profile           string `json:"profile"`
			Mode              string `json:"mode"`
			CredentialProfile string `json:"credential_profile"`
		}
		if json.Unmarshal(payload, &refusal) == nil && refusalName(refusal.Code) != "" {
			mode := refusal.Mode
			if mode != string(ModeObserve) && mode != string(ModeAction) {
				mode = ""
			}
			return Verdict{}, &BindingRefusedError{
				Code: refusal.Code, Message: boundedBlockReason(refusal.Error), Profile: refusalName(refusal.Profile),
				Mode: mode, CredentialProfile: refusalName(refusal.CredentialProfile),
			}
		}
	}
	if resp.StatusCode != http.StatusOK {
		// The gateway answered and signed it: it refused this evaluation,
		// it did not fail to answer (GAP-1327).
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(payload, &refusal)
		return Verdict{}, &GatewayRefusedError{Status: resp.StatusCode, Message: boundedBlockReason(refusal.Error)}
	}
	var verdict Verdict
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&verdict); err != nil {
		return Verdict{}, fmt.Errorf("decode ACP verdict: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Verdict{}, errors.New("decode ACP verdict: trailing JSON value")
	}
	if verdict.Action != "allow" && verdict.Action != "block" && verdict.Action != "confirm" && verdict.Action != "alert" {
		return Verdict{}, errors.New("ACP evaluator returned an invalid action")
	}
	return verdict, nil
}

func (e *HTTPEvaluator) authenticateGateway(ctx context.Context, keyID string) (string, string, error) {
	challengeNonce, err := NewHTTPAuthNonce()
	if err != nil {
		return "", "", fmt.Errorf("create ACP gateway challenge: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.challengeEndpoint, http.NoBody)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("X-DefenseClaw-Client", "defenseclaw-acp/1.0")
	req.Header.Set(AuthKeyIDHeader, keyID)
	req.Header.Set(AuthNonceHeader, challengeNonce)
	req.Header.Set(AuthRequestMACHeader, HTTPRequestMAC(e.token, keyID, challengeNonce, req.Method, req.URL.Path, nil))
	resp, err := e.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, (4<<10)+1))
	if err != nil {
		return "", "", fmt.Errorf("read ACP gateway challenge: %w", err)
	}
	if len(payload) > 4<<10 {
		return "", "", errors.New("ACP gateway challenge response is too large")
	}
	if !VerifyHTTPResponseMAC(e.token, keyID, challengeNonce, resp.StatusCode, payload, resp.Header.Get(AuthResponseMACHeader)) {
		if resp.StatusCode == http.StatusUnauthorized && resp.Header.Get(AuthResponseMACHeader) == "" {
			// The gateway answers a credential it does not hold unsigned.
			return "", "", ErrCredentialRejected
		}
		return "", "", responseAuthError("ACP gateway challenge authentication failed")
	}
	if otherAccountRefusal(resp.StatusCode, payload) {
		return "", "", ErrCredentialOtherAccount
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("ACP gateway challenge returned HTTP %d", resp.StatusCode)
	}
	var challenge httpGatewayChallenge
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&challenge); err != nil {
		return "", "", fmt.Errorf("decode ACP gateway challenge: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "", errors.New("decode ACP gateway challenge: trailing JSON value")
	}
	if decoded, err := hex.DecodeString(challenge.ServerNonce); err != nil || len(decoded) != 32 {
		return "", "", errors.New("ACP gateway challenge nonce is malformed")
	}
	return challengeNonce, challenge.ServerNonce, nil
}
