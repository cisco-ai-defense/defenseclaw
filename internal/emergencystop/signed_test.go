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

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var signedTestNow = time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)

type anchorSpec struct {
	id       string
	public   crypto.PublicKey
	purposes []string
	issuers  []string
	status   string
}

func newEd25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

func signedAnchorsJSON(t *testing.T, specs ...anchorSpec) []byte {
	t.Helper()
	a := SignedAnchors{Schema: SignedAnchorsSchema}
	for _, s := range specs {
		pk, err := EncodeAnchorPublicKey(s.public)
		if err != nil {
			t.Fatalf("encode public key: %v", err)
		}
		alg, err := signedKeyAlg(s.public)
		if err != nil {
			t.Fatalf("key alg: %v", err)
		}
		status := s.status
		if status == "" {
			status = KeyStatusActive
		}
		a.Keys = append(a.Keys, SignedAnchorKey{
			KeyID:     s.id,
			Alg:       alg,
			PublicKey: pk,
			Purposes:  s.purposes,
			Issuers:   s.issuers,
			NotBefore: "2026-01-01T00:00:00Z",
			NotAfter:  "2027-12-31T00:00:00Z",
			Status:    status,
		})
	}
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		t.Fatalf("marshal anchors: %v", err)
	}
	return raw
}

func signedTestAnchors(t *testing.T, specs ...anchorSpec) *SignedAnchors {
	t.Helper()
	anchors, err := DecodeSignedAnchors(signedAnchorsJSON(t, specs...))
	if err != nil {
		t.Fatalf("decode anchors: %v", err)
	}
	return anchors
}

func signedEngage(id, issuer string, seq, prev uint64) *Directive {
	return &Directive{
		Schema:   DirectiveSchema,
		ID:       id,
		Issuer:   issuer,
		Seq:      seq,
		PrevSeq:  uint64Ptr(prev),
		Action:   ActionEngage,
		Mode:     ModeDeny,
		Scope:    Scope{All: true},
		NotAfter: signedTestNow.Add(time.Hour).Format(time.RFC3339),
		Reason:   "signed incident response",
	}
}

func signedRelease(id, issuer string, seq, prev uint64, releaseIDs ...string) *Directive {
	return &Directive{
		Schema:     DirectiveSchema,
		ID:         id,
		Issuer:     issuer,
		Seq:        seq,
		PrevSeq:    uint64Ptr(prev),
		Action:     ActionRelease,
		ReleaseIDs: releaseIDs,
		NotAfter:   signedTestNow.Add(time.Hour).Format(time.RFC3339),
		Reason:     "signed all clear",
	}
}

func mustSign(t *testing.T, d *Directive, signer crypto.Signer, keyID string) []byte {
	t.Helper()
	raw, err := SignDirective(d, signer, keyID)
	if err != nil {
		t.Fatalf("sign directive %s: %v", d.ID, err)
	}
	return raw
}

func newSignedTestStore(t *testing.T, lockTimeout time.Duration) (*FileStore, Layout) {
	t.Helper()
	layout := OSSLayout(t.TempDir())
	return NewFileStore(FileStoreOptions{Layout: layout, LockTimeout: lockTimeout}), layout
}

func signedIngestOpts(store Store, anchors *SignedAnchors) IngestOptions {
	return IngestOptions{
		Store:          store,
		Anchors:        anchors,
		Actor:          "test",
		Now:            func() time.Time { return signedTestNow },
		LockRetries:    1,
		LockRetryDelay: time.Millisecond,
		// Leave in-progress dot-files in place unless a test sets a grace.
		PartialGrace: -1,
	}
}

func writeTestFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read dir %s: %v", dir, err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func countSuffix(names []string, suffix string) int {
	n := 0
	for _, name := range names {
		if strings.HasSuffix(name, suffix) {
			n++
		}
	}
	return n
}

func TestSignedEngageReleaseWithSeparateAndCombinedKeys(t *testing.T) {
	ctx := context.Background()
	engagePub, engagePriv := newEd25519Key(t)
	releasePub, releasePriv := newEd25519Key(t)
	bothPub, bothPriv := newEd25519Key(t)
	anchors := signedTestAnchors(t,
		anchorSpec{id: "soc-engage", public: engagePub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}},
		anchorSpec{id: "soc-release", public: releasePub, purposes: []string{KeyPurposeRelease}, issuers: []string{"soc"}},
		anchorSpec{id: "soc-both", public: bothPub, purposes: []string{KeyPurposeEngage, KeyPurposeRelease}, issuers: []string{"soc"}},
	)
	store, layout := newSignedTestStore(t, 0)
	opts := signedIngestOpts(store, anchors)
	dir := t.TempDir()

	steps := []struct {
		name       string
		d          *Directive
		signer     crypto.Signer
		keyID      string
		wantActive int
	}{
		{"engage-1", signedEngage("es-signed-1", "soc", 1, 0), engagePriv, "soc-engage", 1},
		{"release-1", signedRelease("es-signed-rel-1", "soc", 2, 1, "es-signed-1"), releasePriv, "soc-release", 0},
		{"engage-2", signedEngage("es-signed-2", "soc", 3, 2), bothPriv, "soc-both", 1},
		{"release-2", signedRelease("es-signed-rel-2", "soc", 4, 3, "es-signed-2"), bothPriv, "soc-both", 0},
	}
	for i, step := range steps {
		path := filepath.Join(dir, step.name+".json")
		writeTestFile(t, path, mustSign(t, step.d, step.signer, step.keyID))
		rec, err := IngestFile(ctx, path, opts)
		if err != nil {
			t.Fatalf("%s: ingest: %v (%+v)", step.name, err, rec)
		}
		if rec.Outcome != IngestApplied || rec.KeyID != step.keyID || rec.Seq != step.d.Seq ||
			rec.ActiveCount != step.wantActive || rec.Epoch != uint64(i+1) || rec.EnvelopeSHA256 == "" {
			t.Fatalf("%s: unexpected receipt %+v", step.name, rec)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("%s: IngestFile must not move the operator's file: %v", step.name, err)
		}
	}
	st, existed, err := store.LoadState()
	if err != nil || !existed || st.Floors["soc"] != 4 || len(st.ActiveDirectives) != 0 {
		t.Fatalf("unexpected final state existed=%v err=%v state=%+v", existed, err, st)
	}
	if _, err := os.Stat(layout.LatchPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("latch should be removed after final release, stat err=%v", err)
	}
	rec, ok, err := store.ReadReceipt()
	if err != nil || !ok || rec.DirectiveID != "es-signed-rel-2" || rec.Seq != 4 {
		t.Fatalf("unexpected store receipt ok=%v err=%v %+v", ok, err, rec)
	}
}

func TestSignedKeyPurposeSeparation(t *testing.T) {
	engagePub, engagePriv := newEd25519Key(t)
	releasePub, releasePriv := newEd25519Key(t)
	anchors := signedTestAnchors(t,
		anchorSpec{id: "engage-only", public: engagePub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}},
		anchorSpec{id: "release-only", public: releasePub, purposes: []string{KeyPurposeRelease}, issuers: []string{"soc"}},
	)
	// An engage-only key cannot sign a release.
	forgedRelease := mustSign(t, signedRelease("es-forged-rel", "soc", 1, 0, "es-x"), engagePriv, "engage-only")
	if _, err := VerifySignedDirective(forgedRelease, anchors, signedTestNow); !errors.Is(err, ErrKeyPurpose) {
		t.Fatalf("engage-only key signing a release: want ErrKeyPurpose, got %v", err)
	}
	// A release-only key cannot sign an engage.
	forgedEngage := mustSign(t, signedEngage("es-forged-eng", "soc", 1, 0), releasePriv, "release-only")
	if _, err := VerifySignedDirective(forgedEngage, anchors, signedTestNow); !errors.Is(err, ErrKeyPurpose) {
		t.Fatalf("release-only key signing an engage: want ErrKeyPurpose, got %v", err)
	}
	// Neither refused directive touches the store.
	store, _ := newSignedTestStore(t, 0)
	path := filepath.Join(t.TempDir(), "forged.json")
	writeTestFile(t, path, forgedRelease)
	rec, err := IngestFile(context.Background(), path, signedIngestOpts(store, anchors))
	if !errors.Is(err, ErrKeyPurpose) || rec.Outcome != IngestRejected || rec.Code != ErrKeyPurpose.Error() {
		t.Fatalf("want rejected EMERGENCY_STOP_KEY_PURPOSE, got err=%v rec=%+v", err, rec)
	}
	if _, existed, _ := store.LoadState(); existed {
		t.Fatal("a refused directive must not create state.json")
	}
}

func TestSignedDomainSeparation(t *testing.T) {
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}})
	payload, err := json.Marshal(signedEngage("es-domain-1", "soc", 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	envelopeFor := func(sig []byte) []byte {
		env := SignedEnvelope{
			Schema:    SignedEnvelopeSchema,
			KeyID:     "k1",
			Alg:       SigAlgEd25519,
			Payload:   base64.StdEncoding.EncodeToString(payload),
			Signature: base64.StdEncoding.EncodeToString(sig),
		}
		raw, merr := env.Marshal()
		if merr != nil {
			t.Fatal(merr)
		}
		return raw
	}
	// Positive control: the emergency-stop domain verifies.
	if _, err := VerifySignedDirective(envelopeFor(ed25519.Sign(priv, SignedMessage(payload))), anchors, signedTestNow); err != nil {
		t.Fatalf("correct domain should verify: %v", err)
	}
	for name, msg := range map[string][]byte{
		"bundle-domain": append([]byte("defenseclaw-bundle-manifest-v1\x00"), payload...),
		"no-domain":     payload,
		"no-nul":        append([]byte("defenseclaw-emergency-stop-v1"), payload...),
	} {
		if _, err := VerifySignedDirective(envelopeFor(ed25519.Sign(priv, msg)), anchors, signedTestNow); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("%s: want ErrSignatureInvalid, got %v", name, err)
		}
	}
}

func TestSignedReplayAndChainGap(t *testing.T) {
	ctx := context.Background()
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage, KeyPurposeRelease}, issuers: []string{"soc"}})
	store, _ := newSignedTestStore(t, 0)
	opts := signedIngestOpts(store, anchors)
	dir := t.TempDir()

	first := filepath.Join(dir, "first.json")
	writeTestFile(t, first, mustSign(t, signedEngage("es-chain-1", "soc", 1, 0), priv, "k1"))
	if _, err := IngestFile(ctx, first, opts); err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	// The same envelope again is a replay.
	if rec, err := IngestFile(ctx, first, opts); !errors.Is(err, ErrReplay) || rec.Code != ErrReplay.Error() {
		t.Fatalf("want ErrReplay, got %v (%+v)", err, rec)
	}
	// seq 3 with prev_seq 2 skips seq 2: chain gap.
	gap := filepath.Join(dir, "gap.json")
	writeTestFile(t, gap, mustSign(t, signedEngage("es-chain-3", "soc", 3, 2), priv, "k1"))
	if _, err := IngestFile(ctx, gap, opts); !errors.Is(err, ErrChainGap) {
		t.Fatalf("want ErrChainGap, got %v", err)
	}
	// A signed directive without prev_seq is a chain gap (chaining is required).
	unchained := signedEngage("es-chain-2", "soc", 2, 0)
	unchained.PrevSeq = nil
	noPrev := filepath.Join(dir, "noprev.json")
	writeTestFile(t, noPrev, mustSign(t, unchained, priv, "k1"))
	if _, err := IngestFile(ctx, noPrev, opts); !errors.Is(err, ErrChainGap) {
		t.Fatalf("missing prev_seq: want ErrChainGap, got %v", err)
	}
	st, _, err := store.LoadState()
	if err != nil || st.Floors["soc"] != 1 || len(st.ActiveDirectives) != 1 {
		t.Fatalf("refused directives must leave floor 1 and one active stop: err=%v %+v", err, st)
	}
}

func TestSignedNotAfterDeliveryWindow(t *testing.T) {
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}})

	expired := signedEngage("es-exp-1", "soc", 1, 0)
	expired.NotAfter = signedTestNow.Add(-SignedClockSkew - time.Minute).Format(time.RFC3339)
	if _, err := VerifySignedDirective(mustSign(t, expired, priv, "k1"), anchors, signedTestNow); !errors.Is(err, ErrExpiredDelivery) {
		t.Fatalf("want ErrExpiredDelivery, got %v", err)
	}
	withinSkew := signedEngage("es-exp-2", "soc", 1, 0)
	withinSkew.NotAfter = signedTestNow.Add(-SignedClockSkew / 2).Format(time.RFC3339)
	if _, err := VerifySignedDirective(mustSign(t, withinSkew, priv, "k1"), anchors, signedTestNow); err != nil {
		t.Fatalf("not_after within skew should verify: %v", err)
	}
	missing := signedEngage("es-exp-3", "soc", 1, 0)
	missing.NotAfter = ""
	if _, err := VerifySignedDirective(mustSign(t, missing, priv, "k1"), anchors, signedTestNow); !errors.Is(err, ErrDirectiveInvalid) {
		t.Fatalf("missing not_after: want ErrDirectiveInvalid, got %v", err)
	}
}

func TestSignedTamperAndKeyRefusals(t *testing.T) {
	pub, priv := newEd25519Key(t)
	revokedPub, revokedPriv := newEd25519Key(t)
	otherPub, otherPriv := newEd25519Key(t)
	anchors := signedTestAnchors(t,
		anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}},
		anchorSpec{id: "revoked", public: revokedPub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}, status: KeyStatusRevoked},
		anchorSpec{id: "other-team", public: otherPub, purposes: []string{KeyPurposeEngage}, issuers: []string{"ops"}},
	)
	good := mustSign(t, signedEngage("es-tamper-1", "soc", 1, 0), priv, "k1")
	var env SignedEnvelope
	if err := json.Unmarshal(good, &env); err != nil {
		t.Fatal(err)
	}
	remarshal := func(e SignedEnvelope) []byte {
		raw, err := e.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Tampered payload, same signature.
	tampered := signedEngage("es-tamper-1", "soc", 1, 0)
	tampered.Mode = ModeTerminate
	tamperedPayload, _ := json.Marshal(tampered)
	tp := env
	tp.Payload = base64.StdEncoding.EncodeToString(tamperedPayload)
	// Tampered signature.
	sigRaw, _ := base64.StdEncoding.DecodeString(env.Signature)
	sigRaw[0] ^= 0xff
	ts := env
	ts.Signature = base64.StdEncoding.EncodeToString(sigRaw)
	// Unknown key id.
	uk := env
	uk.KeyID = "nobody"
	// Alg mismatch.
	am := env
	am.Alg = SigAlgECDSAP256SHA256

	cases := map[string]struct {
		raw  []byte
		want error
	}{
		"tampered-payload":   {remarshal(tp), ErrSignatureInvalid},
		"tampered-signature": {remarshal(ts), ErrSignatureInvalid},
		"unknown-key":        {remarshal(uk), ErrUnknownKey},
		"alg-mismatch":       {remarshal(am), ErrSignatureInvalid},
		"unknown-field":      {[]byte(strings.Replace(string(good), `"schema"`, `"extra": 1, "schema"`, 1)), ErrEnvelopeInvalid},
		"duplicate-key":      {[]byte(strings.Replace(string(good), `"schema"`, `"key_id": "k1", "schema"`, 1)), ErrEnvelopeInvalid},
		"trailing-data":      {append(append([]byte{}, good...), []byte(`{}`)...), ErrEnvelopeInvalid},
		"wrong-schema":       {[]byte(strings.Replace(string(good), SignedEnvelopeSchema, "emergency-stop-signed-v0", 1)), ErrEnvelopeInvalid},
		"revoked-key":        {mustSign(t, signedEngage("es-tamper-2", "soc", 1, 0), revokedPriv, "revoked"), ErrKeyNotValid},
		"issuer-not-allowed": {mustSign(t, signedEngage("es-tamper-3", "soc", 1, 0), otherPriv, "other-team"), ErrIssuerUnauthorized},
		"local-admin-issuer": {mustSign(t, signedEngage("es-tamper-4", LocalAdminIssuer, 1, 0), priv, "k1"), ErrIssuerUnauthorized},
		"empty":              {nil, ErrEnvelopeInvalid},
	}
	for name, tc := range cases {
		if _, err := VerifySignedDirective(tc.raw, anchors, signedTestNow); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", name, tc.want, err)
		}
	}
	// A key outside its validity window is refused.
	if _, err := VerifySignedDirective(good, anchors, time.Date(2028, 1, 2, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrKeyNotValid) {
		t.Fatalf("expired key: want ErrKeyNotValid, got %v", err)
	}
	if _, err := VerifySignedDirective(good, nil, signedTestNow); !errors.Is(err, ErrAnchorsMissing) {
		t.Fatalf("nil anchors: want ErrAnchorsMissing, got %v", err)
	}
}

func TestSignedECDSAP256RoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	anchors := signedTestAnchors(t, anchorSpec{id: "hsm-1", public: &priv.PublicKey, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}})
	vd, err := VerifySignedDirective(mustSign(t, signedEngage("es-ecdsa-1", "soc", 1, 0), priv, "hsm-1"), anchors, signedTestNow)
	if err != nil || vd.Alg != SigAlgECDSAP256SHA256 || vd.Directive.ID != "es-ecdsa-1" {
		t.Fatalf("ecdsa verify: err=%v vd=%+v", err, vd)
	}
}

func TestSignDirectiveRefusesInvalidDirective(t *testing.T) {
	_, priv := newEd25519Key(t)
	bad := signedEngage("es-bad-1", "soc", 1, 0)
	bad.Reason = ""
	if _, err := SignDirective(bad, priv, "k1"); !errors.Is(err, ErrDirectiveInvalid) {
		t.Fatalf("want ErrDirectiveInvalid, got %v", err)
	}
	if _, err := SignDirective(signedEngage("es-bad-2", "soc", 1, 0), priv, "bad key id"); err == nil {
		t.Fatal("invalid key id must be refused")
	}
}

func TestSignedAnchorsStrictDecodeAndLoad(t *testing.T) {
	pub, _ := newEd25519Key(t)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}}
	mutate := func(fn func(*SignedAnchors)) []byte {
		var a SignedAnchors
		if err := json.Unmarshal(signedAnchorsJSON(t, base), &a); err != nil {
			t.Fatal(err)
		}
		fn(&a)
		raw, _ := json.Marshal(a)
		return raw
	}
	ecPK, _ := EncodeAnchorPublicKey(&ecPriv.PublicKey)
	cases := map[string][]byte{
		"unknown-purpose":    mutate(func(a *SignedAnchors) { a.Keys[0].Purposes = []string{"engage", "admin"} }),
		"duplicate-purpose":  mutate(func(a *SignedAnchors) { a.Keys[0].Purposes = []string{"engage", "engage"} }),
		"no-purpose":         mutate(func(a *SignedAnchors) { a.Keys[0].Purposes = nil }),
		"local-admin-issuer": mutate(func(a *SignedAnchors) { a.Keys[0].Issuers = []string{LocalAdminIssuer} }),
		"no-issuer":          mutate(func(a *SignedAnchors) { a.Keys[0].Issuers = nil }),
		"alg-mismatch":       mutate(func(a *SignedAnchors) { a.Keys[0].PublicKey = ecPK }),
		"bad-status":         mutate(func(a *SignedAnchors) { a.Keys[0].Status = "retired" }),
		"inverted-validity":  mutate(func(a *SignedAnchors) { a.Keys[0].NotAfter = "2025-01-01T00:00:00Z" }),
		"duplicate-key-id":   mutate(func(a *SignedAnchors) { a.Keys = append(a.Keys, a.Keys[0]) }),
		"wrong-schema":       mutate(func(a *SignedAnchors) { a.Schema = "bundle-anchors" }),
		"no-keys":            mutate(func(a *SignedAnchors) { a.Keys = nil }),
		"unknown-field":      []byte(strings.Replace(string(signedAnchorsJSON(t, base)), `"schema"`, `"tenant_id": "x", "schema"`, 1)),
	}
	for name, raw := range cases {
		if _, err := DecodeSignedAnchors(raw); !errors.Is(err, ErrAnchorsInvalid) {
			t.Errorf("%s: want ErrAnchorsInvalid, got %v", name, err)
		}
	}

	dir := t.TempDir()
	if _, err := LoadSignedAnchors(filepath.Join(dir, "missing.json"), nil); !errors.Is(err, ErrAnchorsMissing) {
		t.Fatalf("missing anchors: want ErrAnchorsMissing, got %v", err)
	}
	good := filepath.Join(dir, SignedAnchorsFileName)
	writeTestFile(t, good, signedAnchorsJSON(t, base))
	var trusted []string
	if _, err := LoadSignedAnchors(good, func(path, label string) error { trusted = append(trusted, path); return nil }); err != nil || len(trusted) != 1 {
		t.Fatalf("load anchors: err=%v trust calls=%v", err, trusted)
	}
	if _, err := LoadSignedAnchors(good, func(string, string) error { return errors.New("group writable") }); !errors.Is(err, ErrAnchorsInvalid) {
		t.Fatalf("untrusted anchors: want ErrAnchorsInvalid, got %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Logf("symlink unsupported here: %v", err)
		return
	}
	if _, err := LoadSignedAnchors(link, nil); !errors.Is(err, ErrAnchorsInvalid) {
		t.Fatalf("symlinked anchors: want ErrAnchorsInvalid, got %v", err)
	}
}

func TestIngestFileRefusesSymlinkAndOversize(t *testing.T) {
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}})
	store, _ := newSignedTestStore(t, 0)
	opts := signedIngestOpts(store, anchors)
	dir := t.TempDir()

	big := filepath.Join(dir, "big.json")
	writeTestFile(t, big, make([]byte, MaxSignedEnvelopeBytes+1))
	if _, err := IngestFile(context.Background(), big, opts); !errors.Is(err, ErrInboxEntryInvalid) {
		t.Fatalf("oversize: want ErrInboxEntryInvalid, got %v", err)
	}

	target := filepath.Join(dir, "real.json")
	writeTestFile(t, target, mustSign(t, signedEngage("es-link-1", "soc", 1, 0), priv, "k1"))
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported here: %v", err)
	}
	if rec, err := IngestFile(context.Background(), link, opts); !errors.Is(err, ErrInboxEntryInvalid) || rec.Outcome != IngestRejected {
		t.Fatalf("symlink: want rejected ErrInboxEntryInvalid, got %v (%+v)", err, rec)
	}
	if _, existed, _ := store.LoadState(); existed {
		t.Fatal("a refused symlink must not create state.json")
	}
}

func TestIngestInboxDirDrainOrderingArchivesAndReceipts(t *testing.T) {
	ctx := context.Background()
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage, KeyPurposeRelease}, issuers: []string{"soc"}})
	store, layout := newSignedTestStore(t, 0)
	opts := signedIngestOpts(store, anchors)
	inbox := layout.InboxDir

	first := mustSign(t, signedEngage("es-inbox-1", "soc", 1, 0), priv, "k1")
	second := mustSign(t, signedEngage("es-inbox-2", "soc", 2, 1), priv, "k1")
	// Out of order on purpose: seq 2 sorts before seq 1 and must still apply.
	writeTestFile(t, filepath.Join(inbox, "a-second.json"), second)
	writeTestFile(t, filepath.Join(inbox, "b-first.json"), first)
	tampered := []byte(strings.Replace(string(first), `"key_id": "k1"`, `"key_id": "k2"`, 1))
	writeTestFile(t, filepath.Join(inbox, "c-unknown-key.json"), tampered)
	writeTestFile(t, filepath.Join(inbox, "notes.txt"), []byte("hello"))
	writeTestFile(t, filepath.Join(inbox, "z-replay.json"), first)
	// A writer's in-progress temp file is left alone.
	writeTestFile(t, filepath.Join(inbox, ".incoming.json"), []byte("{"))
	if err := os.Chtimes(filepath.Join(inbox, ".incoming.json"), signedTestNow, signedTestNow); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(inbox, "subdir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	wantRejected := 4
	symlinkOK := os.Symlink(filepath.Join(inbox, "b-first.json"), filepath.Join(inbox, "d-link.json")) == nil
	if symlinkOK {
		wantRejected++
	}

	res, err := IngestInboxDir(ctx, opts)
	if err != nil {
		t.Fatalf("drain: %v (%+v)", err, res)
	}
	if res.Applied != 2 || res.Rejected != wantRejected || res.Deferred != 0 || res.Remaining != 1 {
		t.Fatalf("unexpected drain counts: %+v", res)
	}
	codes := map[string]string{}
	for _, r := range res.Receipts {
		codes[r.Source] = r.Code
		if r.Outcome != IngestDeferred && r.MovedTo == "" {
			t.Errorf("%s: receipt has no archive path: %+v", r.Source, r)
		}
	}
	if codes["c-unknown-key.json"] != ErrUnknownKey.Error() || codes["z-replay.json"] != ErrReplay.Error() ||
		codes["notes.txt"] != ErrInboxEntryInvalid.Error() || codes["subdir.json"] != ErrInboxEntryInvalid.Error() {
		t.Fatalf("unexpected rejection codes: %v", codes)
	}
	if symlinkOK && codes["d-link.json"] != ErrInboxEntryInvalid.Error() {
		t.Fatalf("symlink must be rejected unread, got %q", codes["d-link.json"])
	}
	if names := readDirNames(t, inbox); len(names) != 1 || names[0] != ".incoming.json" {
		t.Fatalf("inbox should only keep the in-progress temp file, got %v", names)
	}
	stateDir := filepath.Dir(inbox)
	processed := readDirNames(t, filepath.Join(stateDir, InboxProcessedDirName))
	rejected := readDirNames(t, filepath.Join(stateDir, InboxRejectedDirName))
	if countSuffix(processed, ".receipt.json") != 2 || len(processed) != 4 {
		t.Fatalf("processed/ should hold 2 entries + 2 receipts, got %v", processed)
	}
	if countSuffix(rejected, ".receipt.json") != wantRejected || len(rejected) != 2*wantRejected {
		t.Fatalf("rejected/ should hold %d entries + receipts, got %v", wantRejected, rejected)
	}
	st, _, err := store.LoadState()
	if err != nil || st.Floors["soc"] != 2 || len(st.ActiveDirectives) != 2 {
		t.Fatalf("unexpected state after drain: err=%v %+v", err, st)
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, InboxReceiptFileName))
	if err != nil {
		t.Fatalf("inbox receipt: %v", err)
	}
	var summary InboxDrainResult
	if err := json.Unmarshal(raw, &summary); err != nil || summary.Schema != InboxDrainSchema || summary.Applied != 2 {
		t.Fatalf("unexpected inbox receipt err=%v %+v", err, summary)
	}
	if rec, ok, err := store.ReadReceipt(); err != nil || !ok || rec.DirectiveID != "es-inbox-2" {
		t.Fatalf("store receipt.json should record the last applied directive: ok=%v err=%v %+v", ok, err, rec)
	}

	// A second drain is a no-op and never re-reads archived files.
	again, err := IngestInboxDir(ctx, opts)
	if err != nil || again.Applied != 0 || again.Rejected != 0 || again.Remaining != 1 {
		t.Fatalf("second drain should be a no-op: err=%v %+v", err, again)
	}
	// An abandoned partial write is rejected once it is stale.
	stale := opts
	stale.Now = func() time.Time { return signedTestNow.Add(time.Hour) }
	late, err := IngestInboxDir(ctx, stale)
	if err != nil || late.Rejected != 1 || len(readDirNames(t, inbox)) != 0 {
		t.Fatalf("stale partial write should be rejected: err=%v %+v", err, late)
	}
}

func TestIngestInboxDirRejectsPartialWriteAfterGrace(t *testing.T) {
	store, layout := newSignedTestStore(t, 0)
	opts := signedIngestOpts(store, nil)
	opts.PartialGrace = 50 * time.Millisecond
	partial := filepath.Join(layout.InboxDir, ".writer-tmp.json")
	writeTestFile(t, partial, []byte("{"))
	if err := os.Chtimes(partial, signedTestNow, signedTestNow); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := IngestInboxDir(context.Background(), opts)
	if err != nil || res.Rejected != 1 || res.Remaining != 0 {
		t.Fatalf("partial write should be rejected after the grace: err=%v %+v", err, res)
	}
	if time.Since(start) < opts.PartialGrace {
		t.Fatal("the drain should wait for the grace before rejecting a young partial write")
	}
	if names := readDirNames(t, layout.InboxDir); len(names) != 0 {
		t.Fatalf("the drain must leave the inbox empty (no DirectoryNotEmpty re-trigger), got %v", names)
	}
}

func TestIngestInboxDirRefuseAllStillDrains(t *testing.T) {
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}})
	store, layout := newSignedTestStore(t, 0)
	opts := signedIngestOpts(store, anchors)
	opts.RefuseAll = ErrSignedInboxDisabled
	writeTestFile(t, filepath.Join(layout.InboxDir, "one.json"), mustSign(t, signedEngage("es-off-1", "soc", 1, 0), priv, "k1"))

	res, err := IngestInboxDir(context.Background(), opts)
	if err != nil || res.Rejected != 1 || res.Applied != 0 || res.Receipts[0].Code != ErrSignedInboxDisabled.Error() {
		t.Fatalf("disabled inbox should reject and drain: err=%v %+v", err, res)
	}
	if names := readDirNames(t, layout.InboxDir); len(names) != 0 {
		t.Fatalf("inbox should be empty, got %v", names)
	}
	if _, existed, _ := store.LoadState(); existed {
		t.Fatal("a disabled inbox must not create state.json")
	}
}

func TestIngestInboxDirMissingInboxIsNoop(t *testing.T) {
	store, _ := newSignedTestStore(t, 0)
	res, err := IngestInboxDir(context.Background(), signedIngestOpts(store, nil))
	if err != nil || res.Applied+res.Rejected+res.Deferred+res.Remaining != 0 {
		t.Fatalf("missing inbox should be a no-op: err=%v %+v", err, res)
	}
}

func TestIngestInboxDirDefersOnBusyLock(t *testing.T) {
	ctx := context.Background()
	pub, priv := newEd25519Key(t)
	anchors := signedTestAnchors(t, anchorSpec{id: "k1", public: pub, purposes: []string{KeyPurposeEngage}, issuers: []string{"soc"}})
	store, layout := newSignedTestStore(t, 20*time.Millisecond)
	opts := signedIngestOpts(store, anchors)
	path := filepath.Join(layout.InboxDir, "one.json")
	writeTestFile(t, path, mustSign(t, signedEngage("es-busy-1", "soc", 1, 0), priv, "k1"))

	holder := NewFileStore(FileStoreOptions{Layout: layout, LockTimeout: 20 * time.Millisecond})
	unlock, err := holder.Lock(ctx)
	if err != nil {
		t.Fatalf("hold lock: %v", err)
	}
	res, err := IngestInboxDir(ctx, opts)
	unlock()
	if !errors.Is(err, ErrLockBusy) || res.Deferred != 1 || res.Remaining != 1 {
		t.Fatalf("busy lock should defer: err=%v %+v", err, res)
	}
	if _, serr := os.Stat(path); serr != nil {
		t.Fatalf("a deferred file must stay in the inbox: %v", serr)
	}
	res, err = IngestInboxDir(ctx, opts)
	if err != nil || res.Applied != 1 {
		t.Fatalf("drain after unlock: err=%v %+v", err, res)
	}
}

func TestErrorCodeMapsSentinels(t *testing.T) {
	for _, sentinel := range []error{ErrKeyPurpose, ErrSignatureInvalid, ErrReplay, ErrChainGap, ErrExpiredDelivery} {
		if got := ErrorCode(errors.Join(errors.New("ctx"), sentinel)); got != sentinel.Error() {
			t.Errorf("ErrorCode(%v) = %q", sentinel, got)
		}
	}
	if ErrorCode(ErrLockBusy) != "EMERGENCY_STOP_LOCK_BUSY" || ErrorCode(nil) != "" || ErrorCode(errors.New("x")) != "EMERGENCY_STOP_INGEST_FAILED" {
		t.Fatal("unexpected ErrorCode fallbacks")
	}
}
