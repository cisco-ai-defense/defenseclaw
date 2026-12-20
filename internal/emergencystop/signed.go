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

package emergencystop

// Signed drop-in inbox seam (M5, standalone managed).
//
// A control plane (or an administrator's tooling) drops a signed envelope
// (emergency-stop-signed-v1) into <EmergencyStopDir>/inbox/. A dedicated
// low-latency trigger (systemd .path, launchd WatchPaths, Windows guardian
// loop) runs `enterprise emergency-stop ingest --inbox`, which verifies each
// envelope against the emergency-stop trust anchors and commits it through
// the single Apply writer with chained sequences required.
//
// The signature covers SignatureDomain followed by the directive payload
// bytes exactly as delivered (never re-encoded), so a key that also signs
// policy bundles can never have one of those signatures read as an
// emergency-stop directive. Every anchor key carries explicit purposes
// (engage, release) and the issuers it may speak for: an engage-only key can
// never forge a release and the reverse, and no key can speak for the local
// administrator issuer.
//
// Verification uses only the standard library so this package stays a leaf
// every enforcement layer can import (no internal/gateway, no
// internal/config); the CLI supplies the managed trust-anchor path and the
// owner/ACL trust check from internal/enterprisebundle.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

const (
	// SignedEnvelopeSchema is the signed drop-in envelope schema.
	SignedEnvelopeSchema = "emergency-stop-signed-v1"
	// SignedAnchorsSchema is the emergency-stop trust anchor file schema.
	SignedAnchorsSchema = "emergency-stop-anchors-v1"
	// IngestReceiptSchema is the per-file ingest receipt schema.
	IngestReceiptSchema = "emergency-stop-ingest-receipt-v1"
	// InboxDrainSchema is the inbox drain summary schema (inbox-receipt.json).
	InboxDrainSchema = "emergency-stop-inbox-drain-v1"

	// SignatureDomain prefixes the payload bytes every emergency-stop
	// signature covers (domain separation from bundle and other signatures).
	SignatureDomain = "defenseclaw-emergency-stop-v1\x00"

	// SignedAnchorsFileName is the trust anchor file name (in <etc>/trust/).
	SignedAnchorsFileName = "emergency-stop-anchors.json"
	// InboxReceiptFileName is the durable summary of the latest inbox drain.
	InboxReceiptFileName = "inbox-receipt.json"
	// InboxProcessedDirName and InboxRejectedDirName are siblings of the
	// inbox (never inside it, so a DirectoryNotEmpty trigger cannot re-fire
	// on archived files).
	InboxProcessedDirName = "processed"
	InboxRejectedDirName  = "rejected"
	inboxDrainLockName    = "inbox-drain.lock"

	// Signature algorithms (the same names the bundle anchors use).
	SigAlgEd25519         = "ed25519"
	SigAlgECDSAP256SHA256 = "ecdsa-p256-sha256"

	// Key purposes. A key lists one or both.
	KeyPurposeEngage  = "engage"
	KeyPurposeRelease = "release"

	// Key statuses. A revoked key verifies nothing.
	KeyStatusActive  = "active"
	KeyStatusRevoked = "revoked"

	// MaxSignedEnvelopeBytes bounds one envelope (a base64 MaxDirectiveBytes
	// payload plus the signature and envelope keys).
	MaxSignedEnvelopeBytes = 128 * 1024
	// MaxSignedAnchorsBytes bounds the trust anchor file.
	MaxSignedAnchorsBytes = 256 * 1024
	// MaxSignedAnchorKeys bounds the keys in the trust anchor file.
	MaxSignedAnchorKeys = 64
	// MaxSignedAnchorIssuers bounds the issuers one key may speak for.
	MaxSignedAnchorIssuers = 64
	// MaxInboxFilesPerDrain bounds the entries one drain handles; the rest
	// stay for the next trigger.
	MaxInboxFilesPerDrain = 256
	// MaxRetainedInboxRecords bounds archived entries kept in processed/ and
	// rejected/ (each entry also has a .receipt.json sidecar).
	MaxRetainedInboxRecords = 512

	// Ingest outcomes.
	IngestApplied  = "applied"
	IngestRejected = "rejected"
	IngestDeferred = "deferred"

	// DefaultPartialGrace is how long a drain waits for a writer's
	// in-progress dot-file to be renamed into place before rejecting it.
	DefaultPartialGrace = 30 * time.Second
	// stalePartialAge rejects a dot-file at once when it is already this
	// old (an abandoned write from before the drain started).
	stalePartialAge = 10 * time.Minute
	// partialPollInterval is how often a drain re-reads the inbox while it
	// waits for partial writes.
	partialPollInterval = 200 * time.Millisecond
	// defaultLockRetries is how many times an ingest retries a busy store lock.
	defaultLockRetries = 3
)

var (
	// ErrEnvelopeInvalid: the envelope is not strict emergency-stop-signed-v1.
	ErrEnvelopeInvalid = errors.New("EMERGENCY_STOP_ENVELOPE_INVALID")
	// ErrSignatureInvalid: the signature does not verify with the named key.
	ErrSignatureInvalid = errors.New("EMERGENCY_STOP_SIGNATURE_INVALID")
	// ErrUnknownKey: the envelope names a key the trust anchors do not hold.
	ErrUnknownKey = errors.New("EMERGENCY_STOP_UNKNOWN_KEY")
	// ErrKeyNotValid: the key is revoked or outside its validity window.
	ErrKeyNotValid = errors.New("EMERGENCY_STOP_KEY_NOT_VALID")
	// ErrKeyPurpose: the key is not authorized for the directive action.
	ErrKeyPurpose = errors.New("EMERGENCY_STOP_KEY_PURPOSE")
	// ErrIssuerUnauthorized: the key may not speak for the directive issuer.
	ErrIssuerUnauthorized = errors.New("EMERGENCY_STOP_ISSUER_UNAUTHORIZED")
	// ErrDirectiveInvalid: the signed payload is not a valid directive.
	ErrDirectiveInvalid = errors.New("EMERGENCY_STOP_DIRECTIVE_INVALID")
	// ErrAnchorsMissing: no emergency-stop trust anchor file is installed.
	ErrAnchorsMissing = errors.New("EMERGENCY_STOP_ANCHORS_MISSING")
	// ErrAnchorsInvalid: the trust anchor file is malformed or untrusted.
	ErrAnchorsInvalid = errors.New("EMERGENCY_STOP_ANCHORS_INVALID")
	// ErrSignedInboxDisabled: emergency_stop.signed_inbox is false.
	ErrSignedInboxDisabled = errors.New("EMERGENCY_STOP_SIGNED_INBOX_DISABLED")
	// ErrInboxEntryInvalid: an inbox entry is a symlink, not a regular
	// *.json file, too large or an abandoned partial write.
	ErrInboxEntryInvalid = errors.New("EMERGENCY_STOP_INBOX_ENTRY_INVALID")
)

var signedKeyIDPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ErrorCode returns the stable EMERGENCY_STOP_* code for err ("" for nil).
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrLockBusy):
		return "EMERGENCY_STOP_LOCK_BUSY"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "EMERGENCY_STOP_CANCELED"
	}
	for _, sentinel := range []error{
		ErrEnvelopeInvalid, ErrSignatureInvalid, ErrUnknownKey, ErrKeyNotValid,
		ErrKeyPurpose, ErrIssuerUnauthorized, ErrDirectiveInvalid, ErrAnchorsMissing,
		ErrAnchorsInvalid, ErrSignedInboxDisabled, ErrInboxEntryInvalid,
		ErrStateInvalid, ErrReplay, ErrChainGap, ErrExpiredDelivery,
		ErrDuplicateDirectiveID, ErrDisabled,
	} {
		if errors.Is(err, sentinel) {
			return sentinel.Error()
		}
	}
	return "EMERGENCY_STOP_INGEST_FAILED"
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

// SignedEnvelope is the wire form of a signed directive. Payload is the
// standard base64 of the directive JSON bytes the signature covers.
type SignedEnvelope struct {
	Schema    string `json:"schema"`
	KeyID     string `json:"key_id"`
	Alg       string `json:"alg"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// SignedMessage is the exact byte string an emergency-stop signature covers:
// SignatureDomain followed by the payload bytes as delivered.
func SignedMessage(payload []byte) []byte {
	msg := make([]byte, 0, len(SignatureDomain)+len(payload))
	msg = append(msg, SignatureDomain...)
	return append(msg, payload...)
}

// Marshal encodes the envelope as indented JSON with a trailing newline.
func (e *SignedEnvelope) Marshal() ([]byte, error) {
	raw, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// DecodeSignedEnvelope strictly decodes an envelope and returns it with its
// decoded payload and signature bytes. It does not verify the signature.
func DecodeSignedEnvelope(raw []byte) (*SignedEnvelope, []byte, []byte, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrEnvelopeInvalid, fmt.Sprintf(format, args...))
	}
	if len(raw) == 0 {
		return nil, nil, nil, bad("envelope is empty")
	}
	if len(raw) > MaxSignedEnvelopeBytes {
		return nil, nil, nil, bad("envelope exceeds %d bytes", MaxSignedEnvelopeBytes)
	}
	if !utf8.Valid(raw) || strings.HasPrefix(string(raw), "\xef\xbb\xbf") {
		return nil, nil, nil, bad("envelope must be UTF-8 JSON without BOM")
	}
	if err := checkStrictJSONKeys(raw, true); err != nil {
		return nil, nil, nil, bad("%v", err)
	}
	var env SignedEnvelope
	if err := decodeStrictObject(raw, &env); err != nil {
		return nil, nil, nil, bad("%v", err)
	}
	if env.Schema != SignedEnvelopeSchema {
		return nil, nil, nil, bad("schema must be %q (got %q)", SignedEnvelopeSchema, env.Schema)
	}
	if !signedKeyIDPattern.MatchString(env.KeyID) {
		return nil, nil, nil, bad("key_id: want 1-128 characters of [A-Za-z0-9._:-]")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, nil, nil, bad("payload: not standard base64")
	}
	if len(payload) == 0 || len(payload) > MaxDirectiveBytes {
		return nil, nil, nil, bad("payload must be 1-%d bytes", MaxDirectiveBytes)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Signature)
	if err != nil {
		return nil, nil, nil, bad("signature: not standard base64")
	}
	switch env.Alg {
	case SigAlgEd25519:
		if len(sig) != ed25519.SignatureSize {
			return nil, nil, nil, bad("signature: an ed25519 signature has %d bytes", ed25519.SignatureSize)
		}
	case SigAlgECDSAP256SHA256:
		if len(sig) < 8 || len(sig) > 72 {
			return nil, nil, nil, bad("signature: not a DER ECDSA P-256 signature")
		}
	default:
		return nil, nil, nil, bad("alg: want %s or %s", SigAlgEd25519, SigAlgECDSAP256SHA256)
	}
	return &env, payload, sig, nil
}

// decodeStrictObject decodes one JSON object into out, refusing unknown
// fields and any data after the object.
func decodeStrictObject(raw []byte, out any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Trust anchors
// ---------------------------------------------------------------------------

// SignedAnchors is emergency-stop-anchors.json: the keys that may sign
// emergency-stop directives, each with its purposes and issuers.
type SignedAnchors struct {
	Schema string            `json:"schema"`
	Keys   []SignedAnchorKey `json:"keys"`
}

// SignedAnchorKey is one directive-signing key. PublicKey is a DER
// SubjectPublicKeyInfo in standard base64 (Ed25519 or ECDSA P-256).
type SignedAnchorKey struct {
	KeyID     string   `json:"key_id"`
	Alg       string   `json:"alg"`
	PublicKey string   `json:"public_key"`
	Purposes  []string `json:"purposes"`
	Issuers   []string `json:"issuers"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	Status    string   `json:"status"`

	public    crypto.PublicKey
	notBefore time.Time
	notAfter  time.Time
}

// Key returns the key with id, or nil.
func (a *SignedAnchors) Key(id string) *SignedAnchorKey {
	if a == nil {
		return nil
	}
	for i := range a.Keys {
		if a.Keys[i].KeyID == id {
			return &a.Keys[i]
		}
	}
	return nil
}

// Public returns the parsed public key (set by DecodeSignedAnchors).
func (k *SignedAnchorKey) Public() crypto.PublicKey { return k.public }

// ValidAt reports whether the key is active and t is inside its validity
// window (both ends inclusive).
func (k *SignedAnchorKey) ValidAt(t time.Time) bool {
	return k.Status == KeyStatusActive && !t.Before(k.notBefore) && !t.After(k.notAfter)
}

// AllowsAction reports whether the key's purposes cover action.
func (k *SignedAnchorKey) AllowsAction(action Action) bool {
	for _, p := range k.Purposes {
		if p == string(action) {
			return true
		}
	}
	return false
}

// AllowsIssuer reports whether the key may speak for issuer. No key may
// speak for the local administrator issuer.
func (k *SignedAnchorKey) AllowsIssuer(issuer string) bool {
	if issuer == LocalAdminIssuer {
		return false
	}
	for _, i := range k.Issuers {
		if i == issuer {
			return true
		}
	}
	return false
}

// EncodeAnchorPublicKey returns the anchor public_key value (standard base64
// DER SubjectPublicKeyInfo) for an Ed25519 or ECDSA P-256 public key.
func EncodeAnchorPublicKey(public crypto.PublicKey) (string, error) {
	if _, err := signedKeyAlg(public); err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// DecodeSignedAnchors strictly decodes emergency-stop-anchors.json.
func DecodeSignedAnchors(raw []byte) (*SignedAnchors, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrAnchorsInvalid, fmt.Sprintf(format, args...))
	}
	if len(raw) == 0 {
		return nil, bad("trust anchor file is empty")
	}
	if len(raw) > MaxSignedAnchorsBytes {
		return nil, bad("larger than %d bytes", MaxSignedAnchorsBytes)
	}
	if !utf8.Valid(raw) || strings.HasPrefix(string(raw), "\xef\xbb\xbf") {
		return nil, bad("not UTF-8 JSON without a byte-order mark")
	}
	if err := checkStrictJSONKeys(raw, true); err != nil {
		return nil, bad("%v", err)
	}
	var a SignedAnchors
	if err := decodeStrictObject(raw, &a); err != nil {
		return nil, bad("%v", err)
	}
	if a.Schema != SignedAnchorsSchema {
		return nil, bad("schema must be %q (got %q)", SignedAnchorsSchema, a.Schema)
	}
	if len(a.Keys) == 0 || len(a.Keys) > MaxSignedAnchorKeys {
		return nil, bad("keys: want 1 to %d keys", MaxSignedAnchorKeys)
	}
	ids := make(map[string]bool, len(a.Keys))
	for i := range a.Keys {
		key := &a.Keys[i]
		field := fmt.Sprintf("keys[%d]", i)
		if !signedKeyIDPattern.MatchString(key.KeyID) {
			return nil, bad("%s.key_id: want 1-128 characters of [A-Za-z0-9._:-]", field)
		}
		if ids[key.KeyID] {
			return nil, bad("%s.key_id: %s is listed twice", field, key.KeyID)
		}
		ids[key.KeyID] = true
		if key.Alg != SigAlgEd25519 && key.Alg != SigAlgECDSAP256SHA256 {
			return nil, bad("%s.alg: want %s or %s", field, SigAlgEd25519, SigAlgECDSAP256SHA256)
		}
		der, err := base64.StdEncoding.Strict().DecodeString(key.PublicKey)
		if err != nil {
			return nil, bad("%s.public_key: not standard base64", field)
		}
		public, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, bad("%s.public_key: not a DER SubjectPublicKeyInfo", field)
		}
		alg, err := signedKeyAlg(public)
		if err != nil {
			return nil, bad("%s.public_key: %v", field, err)
		}
		if alg != key.Alg {
			return nil, bad("%s.public_key: the key is not an %s key", field, key.Alg)
		}
		key.public = public
		if len(key.Purposes) == 0 || len(key.Purposes) > 2 {
			return nil, bad("%s.purposes: want %q, %q or both", field, KeyPurposeEngage, KeyPurposeRelease)
		}
		seenPurpose := map[string]bool{}
		for _, p := range key.Purposes {
			if p != KeyPurposeEngage && p != KeyPurposeRelease {
				return nil, bad("%s.purposes: unknown purpose %q", field, p)
			}
			if seenPurpose[p] {
				return nil, bad("%s.purposes: %s is listed twice", field, p)
			}
			seenPurpose[p] = true
		}
		if len(key.Issuers) == 0 || len(key.Issuers) > MaxSignedAnchorIssuers {
			return nil, bad("%s.issuers: want 1 to %d issuers", field, MaxSignedAnchorIssuers)
		}
		seenIssuer := map[string]bool{}
		for _, iss := range key.Issuers {
			if !issuerPattern.MatchString(iss) {
				return nil, bad("%s.issuers: invalid issuer %q", field, iss)
			}
			if iss == LocalAdminIssuer {
				return nil, bad("%s.issuers: a signing key cannot speak for %q", field, LocalAdminIssuer)
			}
			if seenIssuer[iss] {
				return nil, bad("%s.issuers: %s is listed twice", field, iss)
			}
			seenIssuer[iss] = true
		}
		if key.notBefore, err = time.Parse(time.RFC3339, key.NotBefore); err != nil {
			return nil, bad("%s.not_before: want an RFC 3339 time", field)
		}
		if key.notAfter, err = time.Parse(time.RFC3339, key.NotAfter); err != nil {
			return nil, bad("%s.not_after: want an RFC 3339 time", field)
		}
		if !key.notAfter.After(key.notBefore) {
			return nil, bad("%s.not_after: not after not_before", field)
		}
		switch key.Status {
		case KeyStatusActive, KeyStatusRevoked:
		default:
			return nil, bad("%s.status: want %s or %s", field, KeyStatusActive, KeyStatusRevoked)
		}
	}
	return &a, nil
}

// LoadSignedAnchors reads the trust anchor file at path without following
// symlinks. trust (optional) is the managed owner/ACL check of the file and
// the folders above it. A missing file is ErrAnchorsMissing.
func LoadSignedAnchors(path string, trust TrustCheck) (*SignedAnchors, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: no trust anchor path", ErrAnchorsMissing)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrAnchorsMissing, path)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: inspect %s: %v", ErrAnchorsInvalid, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular non-symlink file", ErrAnchorsInvalid, path)
	}
	if trust != nil {
		if err := trust(path, "emergency-stop trust anchors"); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrAnchorsInvalid, err)
		}
	}
	raw, err := readRegularBounded(path, MaxSignedAnchorsBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrAnchorsInvalid, path, err)
	}
	return DecodeSignedAnchors(raw)
}

func signedKeyAlg(public crypto.PublicKey) (string, error) {
	switch key := public.(type) {
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return SigAlgEd25519, nil
		}
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P256() {
			return SigAlgECDSAP256SHA256, nil
		}
	}
	return "", errors.New("the key is not an Ed25519 or ECDSA P-256 key")
}

func verifySignedMessage(public crypto.PublicKey, alg string, payload, sig []byte) bool {
	msg := SignedMessage(payload)
	switch alg {
	case SigAlgEd25519:
		key, ok := public.(ed25519.PublicKey)
		return ok && len(key) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
			ed25519.Verify(key, msg, sig)
	case SigAlgECDSAP256SHA256:
		key, ok := public.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			return false
		}
		digest := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(key, digest[:], sig)
	}
	return false
}

// ---------------------------------------------------------------------------
// Sign & verify
// ---------------------------------------------------------------------------

// SignDirectivePayload signs payload (directive JSON bytes, which must decode
// as a valid directive) with signer (an Ed25519 or ECDSA P-256 key) and
// returns the envelope for keyID.
func SignDirectivePayload(payload []byte, signer crypto.Signer, keyID string) (*SignedEnvelope, error) {
	if signer == nil {
		return nil, errors.New("emergencystop: signer is nil")
	}
	if !signedKeyIDPattern.MatchString(keyID) {
		return nil, errors.New("emergencystop: key id: want 1-128 characters of [A-Za-z0-9._:-]")
	}
	if _, err := DecodeDirective(payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDirectiveInvalid, err)
	}
	alg, err := signedKeyAlg(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("emergencystop: %w", err)
	}
	msg := SignedMessage(payload)
	var sig []byte
	if alg == SigAlgEd25519 {
		sig, err = signer.Sign(rand.Reader, msg, crypto.Hash(0))
	} else {
		digest := sha256.Sum256(msg)
		sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		return nil, fmt.Errorf("emergencystop: sign directive: %w", err)
	}
	if !verifySignedMessage(signer.Public(), alg, payload, sig) {
		return nil, fmt.Errorf("%w: the new signature does not verify", ErrSignatureInvalid)
	}
	return &SignedEnvelope{
		Schema:    SignedEnvelopeSchema,
		KeyID:     keyID,
		Alg:       alg,
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// SignDirective marshals d as compact JSON, signs it with signer (for
// example an ed25519.PrivateKey) under keyID and returns the encoded
// envelope bytes ready to drop into the inbox.
func SignDirective(d *Directive, signer crypto.Signer, keyID string) ([]byte, error) {
	if d == nil {
		return nil, errors.New("emergencystop: directive is nil")
	}
	payload, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("emergencystop: marshal directive: %w", err)
	}
	env, err := SignDirectivePayload(payload, signer, keyID)
	if err != nil {
		return nil, err
	}
	return env.Marshal()
}

// VerifiedDirective is a directive whose envelope verified against the trust
// anchors.
type VerifiedDirective struct {
	Directive      *Directive
	KeyID          string
	Alg            string
	EnvelopeSHA256 string
	PayloadSHA256  string
}

// VerifySignedDirective decodes the envelope, verifies the signature with
// the named anchor key (active and valid at now), then decodes the payload
// strictly and checks the key's purpose against the action, the key's
// issuers against the directive issuer, and the required not_after delivery
// window (with SignedClockSkew). The signature is checked before the payload
// is parsed.
func VerifySignedDirective(raw []byte, anchors *SignedAnchors, now time.Time) (*VerifiedDirective, error) {
	if anchors == nil {
		return nil, fmt.Errorf("%w: no trust anchors loaded", ErrAnchorsMissing)
	}
	env, payload, sig, err := DecodeSignedEnvelope(raw)
	if err != nil {
		return nil, err
	}
	key := anchors.Key(env.KeyID)
	if key == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, env.KeyID)
	}
	if key.Alg != env.Alg {
		return nil, fmt.Errorf("%w: envelope alg %s is not the alg of key %s", ErrSignatureInvalid, env.Alg, env.KeyID)
	}
	if !key.ValidAt(now) {
		return nil, fmt.Errorf("%w: key %s is %s or outside %s..%s", ErrKeyNotValid, env.KeyID, key.Status, key.NotBefore, key.NotAfter)
	}
	if !verifySignedMessage(key.public, key.Alg, payload, sig) {
		return nil, fmt.Errorf("%w: the signature does not verify with key %s", ErrSignatureInvalid, env.KeyID)
	}
	d, err := DecodeDirective(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDirectiveInvalid, err)
	}
	if !key.AllowsAction(d.Action) {
		return nil, fmt.Errorf("%w: key %s is not authorized to %s (purposes %s)", ErrKeyPurpose, env.KeyID, d.Action, strings.Join(key.Purposes, ","))
	}
	if !key.AllowsIssuer(d.Issuer) {
		return nil, fmt.Errorf("%w: key %s may not sign for issuer %q", ErrIssuerUnauthorized, env.KeyID, d.Issuer)
	}
	if d.NotAfter == "" {
		return nil, fmt.Errorf("%w: signed directives require not_after", ErrDirectiveInvalid)
	}
	notAfter, err := time.Parse(time.RFC3339, d.NotAfter)
	if err != nil {
		return nil, fmt.Errorf("%w: not_after: %v", ErrDirectiveInvalid, err)
	}
	if now.After(notAfter.Add(SignedClockSkew)) {
		return nil, fmt.Errorf("%w: directive not_after %s exceeded", ErrExpiredDelivery, d.NotAfter)
	}
	envSum := sha256.Sum256(raw)
	paySum := sha256.Sum256(payload)
	return &VerifiedDirective{
		Directive:      d,
		KeyID:          env.KeyID,
		Alg:            env.Alg,
		EnvelopeSHA256: hex.EncodeToString(envSum[:]),
		PayloadSHA256:  hex.EncodeToString(paySum[:]),
	}, nil
}
